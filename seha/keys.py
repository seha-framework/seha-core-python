"""Signing keys, PASETO v4.public and Argon2id passwords, compatible with the Go and PHP cores."""

import base64
import binascii
import hashlib
import hmac
import os
import re
import secrets
import stat
import struct
import time
import unicodedata

from . import sodium

# ── Key ring ─────────────────────────────────────────────────────────
#   <dir>/secret.key          32 random bytes (hex), HMAC derivations
#   <dir>/signing/<kid>.pem   Ed25519 PKCS#8 key; kid = UTC timestamp + random suffix
# Directories 0700, files 0600, no symbolic links. The newest key signs.

RETAIN = 7200
_KID = re.compile(r"\A[0-9]{8}T[0-9]{6}Z-[0-9a-f]{8}\Z")
_KID_FILE = re.compile(r"\A([0-9]{8}T[0-9]{6}Z)-[0-9a-f]{8}\.pem\Z")
_PKCS8_PREFIX = bytes.fromhex("302e020100300506032b657004220420")
_PEM = re.compile(r"\A-----BEGIN PRIVATE KEY-----\n([A-Za-z0-9+/=\n]+)-----END PRIVATE KEY-----\n?\Z")
NO_KEY = 'no signing key: run "./lode keys:rotate"'


class KeyError_(RuntimeError):
    pass


def _check_private(p, is_dir):
    try:
        st = os.lstat(p)
    except FileNotFoundError:
        raise KeyError_(NO_KEY) from None
    if stat.S_ISLNK(st.st_mode):
        raise KeyError_("%s: symbolic link refused" % p)
    if is_dir != stat.S_ISDIR(st.st_mode) or (not is_dir and not stat.S_ISREG(st.st_mode)):
        raise KeyError_("%s: unexpected file type" % p)
    if st.st_mode & 0o077:
        raise KeyError_("%s: permissions too open (group or others)" % p)


def _read_seed(pem, path):
    m = _PEM.match(pem)
    if not m:
        raise KeyError_("%s: PKCS#8 PEM expected" % path)
    try:
        der = base64.b64decode(m.group(1).replace("\n", ""), validate=True)
    except binascii.Error:
        der = b""
    if len(der) != 48 or not der.startswith(_PKCS8_PREFIX):
        raise KeyError_("%s: Ed25519 key expected" % path)
    return der[16:]


class Keys:
    def __init__(self, keys, secret):
        self._keys = keys
        self._secret = secret

    @classmethod
    def load(cls, d):
        for p in (d, os.path.join(d, "signing")):
            _check_private(p, True)
        sp = os.path.join(d, "secret.key")
        _check_private(sp, False)
        try:
            with open(sp) as f:
                secret = bytes.fromhex(f.read().strip())
        except ValueError:
            secret = b""
        if len(secret) != 32:
            raise KeyError_("%s: 32 hex bytes expected" % sp)
        keys = {}
        for name in sorted(os.listdir(os.path.join(d, "signing"))):
            kid = name[:-4] if name.endswith(".pem") else ""
            if not _KID.match(kid):
                raise KeyError_("signing/%s: unexpected file name" % name)
            path = os.path.join(d, "signing", name)
            _check_private(path, False)
            with open(path) as f:
                seed = _read_seed(f.read(), path)
            pk, sk = sodium.sign_seed_keypair(seed)
            keys[kid] = (sk, pk)
        if not keys:
            raise KeyError_(NO_KEY)
        return cls(dict(sorted(keys.items())), secret)

    def active(self):
        kid = next(reversed(self._keys))
        return kid, self._keys[kid][0]

    def public_key(self, kid):
        k = self._keys.get(kid)
        return k[1] if k else None

    def derive(self, label):
        return hmac.new(self._secret, ("seha/" + label).encode(), hashlib.sha256).digest()

    @classmethod
    def rotate(cls, d, now=None):
        """Creates a new active key (and the master secret when missing), then removes
        keys replaced more than RETAIN seconds ago. Returns the new kid."""
        now = int(time.time()) if now is None else now
        for p in (d, os.path.join(d, "signing")):
            os.makedirs(p, mode=0o700, exist_ok=True)
            os.chmod(p, 0o700)
            _check_private(p, True)
        sp = os.path.join(d, "secret.key")
        if not os.path.lexists(sp):
            _write_private(sp, secrets.token_bytes(32).hex() + "\n")
        existing = {}
        for name in os.listdir(os.path.join(d, "signing")):
            m = _KID_FILE.match(name)
            if m:
                existing[name] = _parse_stamp(m.group(1))
        stamp = now
        if existing and stamp <= max(existing.values()):
            stamp = max(existing.values()) + 1
        kid = time.strftime("%Y%m%dT%H%M%SZ", time.gmtime(stamp)) + "-" + secrets.token_hex(4)
        b64 = base64.b64encode(_PKCS8_PREFIX + secrets.token_bytes(32)).decode()
        pem = "-----BEGIN PRIVATE KEY-----\n" + "".join(b64[i:i + 64] + "\n" for i in range(0, len(b64), 64)) \
            + "-----END PRIVATE KEY-----\n"
        _write_private(os.path.join(d, "signing", kid + ".pem"), pem)
        existing[kid + ".pem"] = stamp
        names = sorted(existing, key=lambda n: (existing[n], n))
        for i in range(len(names) - 1):
            if now - existing[names[i + 1]] > RETAIN:
                os.unlink(os.path.join(d, "signing", names[i]))
        cls.load(d)
        return kid


def _parse_stamp(s):
    import calendar
    return calendar.timegm(time.strptime(s, "%Y%m%dT%H%M%SZ"))


def _write_private(p, data):
    fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(data)
    os.chmod(p, 0o600)


# ── PASETO v4.public ─────────────────────────────────────────────────

_HEADER = "v4.public."
_B64 = re.compile(r"\A[A-Za-z0-9_-]*\Z")


def pae(*pieces):
    out = struct.pack("<Q", len(pieces) & 0x7FFFFFFFFFFFFFFF)
    for p in pieces:
        out += struct.pack("<Q", len(p) & 0x7FFFFFFFFFFFFFFF) + p
    return out


def b64(raw):
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def unb64(s):
    if not _B64.match(s) or len(s) % 4 == 1:
        return None
    try:
        raw = base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))
    except (binascii.Error, ValueError):
        return None
    return raw if b64(raw) == s else None


def paseto_sign(sk, message, footer, implicit):
    sig = sodium.sign_detached(pae(_HEADER.encode(), message, footer, implicit), sk)
    tok = _HEADER + b64(message + sig)
    return tok + "." + b64(footer) if footer else tok


def paseto_footer(token, maximum):
    if not token.startswith(_HEADER):
        return None
    parts = token[len(_HEADER):].split(".")
    if len(parts) != 2 or len(parts[1]) > (maximum * 4 + 2) // 3:
        return None
    f = unb64(parts[1])
    return f or None


def paseto_verify(pk, token, implicit):
    if pk is None or len(pk) != sodium.SIGN_PUBLIC or not token.startswith(_HEADER):
        return None
    parts = token[len(_HEADER):].split(".")
    if len(parts) > 2:
        return None
    body = unb64(parts[0])
    if body is None or len(body) < sodium.SIGN_BYTES:
        return None
    footer = b""
    if len(parts) == 2:
        footer = unb64(parts[1])
        if not footer:
            return None
    msg, sig = body[:-sodium.SIGN_BYTES], body[-sodium.SIGN_BYTES:]
    return msg if sodium.verify_detached(sig, pae(_HEADER.encode(), msg, footer, implicit), pk) else None


# ── Argon2id ─────────────────────────────────────────────────────────

_PHC = re.compile(r"\A\$argon2id\$v=19\$m=([0-9]{1,8}),t=([0-9]{1,4}),p=([0-9]{1,3})\$[A-Za-z0-9+/]+\$[A-Za-z0-9+/]+\Z")
_MAX_STORED_KIB = 1 << 20
_MAX_STORED_T = 64


class Password:
    """Argon2id in the PHC format shared with the Go and PHP cores. libsodium
    hashes with parallelism 1; it verifies hashes of any parallelism."""

    def __init__(self, memory_kib, iterations, parallelism, min_length, max_length):
        if memory_kib < 1 or iterations < 1 or parallelism < 1:
            raise ValueError("incomplete Argon2id parameters")
        self.memory_kib, self.iterations = memory_kib, iterations
        self.min_length, self.max_length = min_length, max_length
        self._dummy = sodium.pwhash_str(b"\0" * 24, iterations, memory_kib)

    def check_policy(self, pw):
        if not isinstance(pw, str):
            return False
        n = len(unicodedata.normalize("NFC", pw))
        return self.min_length <= n <= self.max_length

    def hash(self, pw):
        if not self.check_policy(pw):
            raise ValueError("password: %d to %d characters" % (self.min_length, self.max_length))
        return sodium.pwhash_str(pw.encode("utf-8"), self.iterations, self.memory_kib)

    def verify(self, encoded, pw):
        """Returns (matches, needs a new hash)."""
        raw = pw.encode("utf-8", "surrogatepass") if isinstance(pw, str) else b""
        m = _PHC.match(encoded or "")
        if (not m or len(raw) > 4 * self.max_length or int(m.group(1)) > _MAX_STORED_KIB
                or int(m.group(2)) > _MAX_STORED_T):
            self.dummy(pw)
            return False, False
        if not sodium.pwhash_verify(encoded, raw):
            return False, False
        rehash = int(m.group(1)) < self.memory_kib or int(m.group(2)) < self.iterations or int(m.group(3)) != 1
        return True, rehash

    def dummy(self, pw):
        """Spends the cost of a real verification (unknown account)."""
        raw = pw.encode("utf-8", "surrogatepass") if isinstance(pw, str) else b""
        sodium.pwhash_verify(self._dummy, raw[:4 * self.max_length])
