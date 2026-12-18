"""Bindings to the system libsodium through ctypes: Ed25519, Argon2id and
XChaCha20-Poly1305. The standard library has none of them; libsodium is the
same library PHP's sodium extension uses. Loading fails closed.

The library is looked up in SEHA_LIBSODIUM, then the system search path, then
the usual install locations.
"""

import ctypes
import ctypes.util
import os

_CANDIDATES = (
    "/opt/homebrew/lib/libsodium.dylib",
    "/usr/local/lib/libsodium.dylib",
    "/usr/lib/x86_64-linux-gnu/libsodium.so.23",
    "/usr/lib/aarch64-linux-gnu/libsodium.so.23",
    "/usr/lib/libsodium.so.23",
    "/usr/lib64/libsodium.so.23",
    "/usr/local/lib/libsodium.so",
)

SIGN_SEED = 32
SIGN_PUBLIC = 32
SIGN_SECRET = 64
SIGN_BYTES = 64
AEAD_KEY = 32
AEAD_NONCE = 24
AEAD_TAG = 16
_PWHASH_STR = 128
_ALG_ARGON2ID13 = 2


class SodiumError(RuntimeError):
    pass


_lib = None


def _load():
    global _lib
    if _lib is not None:
        return _lib
    paths = []
    if os.environ.get("SEHA_LIBSODIUM"):
        paths.append(os.environ["SEHA_LIBSODIUM"])
    found = ctypes.util.find_library("sodium")
    if found:
        paths.append(found)
    paths.extend(_CANDIDATES)
    for p in paths:
        try:
            lib = ctypes.CDLL(p)
        except OSError:
            continue
        if lib.sodium_init() < 0:
            raise SodiumError("libsodium: initialisation failed")
        c_ull, c_char_p, c_size_t = ctypes.c_ulonglong, ctypes.c_char_p, ctypes.c_size_t
        lib.crypto_pwhash_str_alg.argtypes = [c_char_p, c_char_p, c_ull, c_ull, c_size_t, ctypes.c_int]
        lib.crypto_pwhash_str_verify.argtypes = [c_char_p, c_char_p, c_ull]
        lib.crypto_pwhash_str_needs_rehash.argtypes = [c_char_p, c_ull, c_size_t]
        lib.crypto_sign_detached.argtypes = [c_char_p, ctypes.POINTER(c_ull), c_char_p, c_ull, c_char_p]
        lib.crypto_sign_verify_detached.argtypes = [c_char_p, c_char_p, c_ull, c_char_p]
        lib.crypto_sign_seed_keypair.argtypes = [c_char_p, c_char_p, c_char_p]
        lib.crypto_aead_xchacha20poly1305_ietf_encrypt.argtypes = [
            c_char_p, ctypes.POINTER(c_ull), c_char_p, c_ull, c_char_p, c_ull, c_char_p, c_char_p, c_char_p]
        lib.crypto_aead_xchacha20poly1305_ietf_decrypt.argtypes = [
            c_char_p, ctypes.POINTER(c_ull), c_char_p, c_char_p, c_ull, c_char_p, c_ull, c_char_p, c_char_p]
        _lib = lib
        return lib
    raise SodiumError("libsodium not found: install it (apt install libsodium23, brew install libsodium) "
                      "or set SEHA_LIBSODIUM")


def available():
    try:
        _load()
        return True
    except SodiumError:
        return False


# ── Ed25519 ──────────────────────────────────────────────────────────

def sign_seed_keypair(seed):
    """Returns (public key, secret key) for a 32-byte seed."""
    if len(seed) != SIGN_SEED:
        raise ValueError("Ed25519 seed must be 32 bytes")
    pk, sk = ctypes.create_string_buffer(SIGN_PUBLIC), ctypes.create_string_buffer(SIGN_SECRET)
    if _load().crypto_sign_seed_keypair(pk, sk, seed) != 0:
        raise SodiumError("crypto_sign_seed_keypair failed")
    return pk.raw, sk.raw


def sign_detached(message, secret_key):
    if len(secret_key) != SIGN_SECRET:
        raise ValueError("Ed25519 secret key must be 64 bytes")
    sig = ctypes.create_string_buffer(SIGN_BYTES)
    if _load().crypto_sign_detached(sig, None, message, len(message), secret_key) != 0:
        raise SodiumError("crypto_sign_detached failed")
    return sig.raw


def verify_detached(sig, message, public_key):
    if len(sig) != SIGN_BYTES or len(public_key) != SIGN_PUBLIC:
        return False
    return _load().crypto_sign_verify_detached(sig, message, len(message), public_key) == 0


# ── Argon2id ─────────────────────────────────────────────────────────

def pwhash_str(password, iterations, memory_kib):
    """Argon2id in PHC form, 16-byte salt, 32-byte hash, parallelism 1."""
    out = ctypes.create_string_buffer(_PWHASH_STR)
    if _load().crypto_pwhash_str_alg(out, password, len(password), iterations, memory_kib * 1024,
                                      _ALG_ARGON2ID13) != 0:
        raise SodiumError("crypto_pwhash_str_alg failed (out of memory?)")
    return out.value.decode("ascii")


def pwhash_verify(encoded, password):
    return _load().crypto_pwhash_str_verify(encoded.encode("ascii"), password, len(password)) == 0


def pwhash_needs_rehash(encoded, iterations, memory_kib):
    return _load().crypto_pwhash_str_needs_rehash(encoded.encode("ascii"), iterations, memory_kib * 1024) != 0


# ── XChaCha20-Poly1305 ───────────────────────────────────────────────

def aead_encrypt(plain, ad, nonce, key):
    if len(key) != AEAD_KEY or len(nonce) != AEAD_NONCE:
        raise ValueError("XChaCha20-Poly1305: 32-byte key and 24-byte nonce expected")
    out = ctypes.create_string_buffer(len(plain) + AEAD_TAG)
    n = ctypes.c_ulonglong(0)
    if _load().crypto_aead_xchacha20poly1305_ietf_encrypt(out, ctypes.byref(n), plain, len(plain), ad, len(ad),
                                                          None, nonce, key) != 0:
        raise SodiumError("encryption failed")
    return out.raw[:n.value]


def aead_decrypt(cipher, ad, nonce, key):
    """Returns the plain text, or None when the key or the data is wrong."""
    if len(key) != AEAD_KEY or len(nonce) != AEAD_NONCE or len(cipher) < AEAD_TAG:
        return None
    out = ctypes.create_string_buffer(max(1, len(cipher) - AEAD_TAG))
    n = ctypes.c_ulonglong(0)
    if _load().crypto_aead_xchacha20poly1305_ietf_decrypt(out, ctypes.byref(n), None, cipher, len(cipher),
                                                          ad, len(ad), nonce, key) != 0:
        return None
    return out.raw[:n.value]
