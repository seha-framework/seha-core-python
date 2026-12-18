"""Encrypted secrets of config/vault.sealed, same format as the Go and PHP cores:
"SEHA-VAULT v1\\n" + base64(nonce || XChaCha20-Poly1305(JSON)), header as associated data."""

import base64
import binascii
import os
import re
import secrets
import stat

from . import sodium, strictjson

KEY_ENV = "SEHA_VAULT_KEY"
FILE = "config/vault.sealed"
LOCAL_KEY_FILE = "var/vault.key"
HEADER = b"SEHA-VAULT v1\n"
_NAME = re.compile(r"\A[A-Z][A-Z0-9_]{0,63}\Z")


class VaultError(RuntimeError):
    pass


def valid_name(n):
    return bool(_NAME.match(n))


def exists(root):
    return os.path.lexists(os.path.join(root, FILE))


def new_key():
    return secrets.token_bytes(sodium.AEAD_KEY)


def encode_key(k):
    return base64.urlsafe_b64encode(k).rstrip(b"=").decode()


def parse_key(s):
    s = s.strip()
    for c in (s.replace("-", "+").replace("_", "/"), s):
        try:
            b = base64.b64decode(c + "=" * (-len(c) % 4), validate=True)
        except (binascii.Error, ValueError):
            continue
        if len(b) == sodium.AEAD_KEY:
            return b
    raise VaultError("vault: key must be 32 bytes in base64")


def find_key(root, local):
    """The key from SEHA_VAULT_KEY, or in local only from var/vault.key; None when there is none."""
    v = os.environ.get(KEY_ENV, "")
    if v:
        return parse_key(v)
    if not local:
        return None
    p = os.path.join(root, LOCAL_KEY_FILE)
    if not os.path.lexists(p):
        return None
    st = os.lstat(p)
    if not stat.S_ISREG(st.st_mode) or st.st_mode & 0o077:
        raise VaultError("vault: %s must be a regular file with mode 0400 or 0600" % LOCAL_KEY_FILE)
    with open(p) as f:
        return parse_key(f.read())


def write_key_file(root, k):
    os.makedirs(os.path.join(root, "var"), mode=0o700, exist_ok=True)
    _write_atomic(os.path.join(root, LOCAL_KEY_FILE), (encode_key(k) + "\n").encode(), 0o400)


def open_vault(root, k):
    try:
        with open(os.path.join(root, FILE), "rb") as f:
            raw = f.read()
    except OSError:
        raise VaultError("vault: no " + FILE) from None
    if not raw.startswith(HEADER):
        raise VaultError("vault: unknown file format")
    try:
        blob = base64.b64decode(raw[len(HEADER):].strip(), validate=True)
    except (binascii.Error, ValueError):
        raise VaultError("vault: unknown file format") from None
    n = sodium.AEAD_NONCE
    plain = None if len(blob) < n + sodium.AEAD_TAG else sodium.aead_decrypt(blob[n:], HEADER, blob[:n], k)
    if plain is None:
        raise VaultError("vault: wrong key or altered file")
    try:
        m = strictjson.decode(plain, 1)
    except strictjson.Rejected:
        m = None
    if not isinstance(m, dict):
        raise VaultError("vault: corrupt content")
    for name, v in m.items():
        if not valid_name(name) or not isinstance(v, str):
            raise VaultError('vault: invalid name "%s"' % name)
    return dict(sorted(m.items()))


def seal(root, k, m):
    for name in m:
        if not valid_name(name):
            raise VaultError('vault: invalid name "%s" (A-Z, 0-9, _)' % name)
    plain = strictjson.encode(dict(sorted(m.items()))).encode("utf-8")
    nonce = secrets.token_bytes(sodium.AEAD_NONCE)
    blob = nonce + sodium.aead_encrypt(plain, HEADER, nonce, k)
    os.makedirs(os.path.join(root, "config"), mode=0o755, exist_ok=True)
    _write_atomic(os.path.join(root, FILE), HEADER + base64.b64encode(blob) + b"\n", 0o400)


def apply(root, local):
    """Exports the secrets as environment variables; a variable already set wins. Returns the names set."""
    if not exists(root):
        return []
    k = find_key(root, local)
    if k is None:
        raise VaultError("vault: no key (set %s)" % KEY_ENV)
    out = []
    for name, v in open_vault(root, k).items():
        if name in os.environ:
            continue
        os.environ[name] = v
        out.append(name)
    return out


def _write_atomic(path, data, mode):
    tmp = os.path.join(os.path.dirname(path), ".vault-" + secrets.token_hex(6))
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        if os.path.lexists(tmp):
            os.unlink(tmp)
        raise VaultError("vault: cannot write " + path) from None
