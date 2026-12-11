"""Vetted cryptographic primitives: AES-256-GCM, NonceGuard, and Ed25519 signatures."""

import ctypes
import ctypes.util
import hashlib
import os
import secrets
import subprocess
import tempfile
import threading
from typing import Dict, Set, Tuple

try:
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM  # type: ignore

    _HAS_CRYPTOGRAPHY = True
except ImportError:
    AESGCM = None
    _HAS_CRYPTOGRAPHY = False


class CryptoSecurityError(Exception):
    """Raised on cryptographic verification failure, nonce reuse, or key policy violation."""


def _load_libcrypto() -> ctypes.CDLL:
    candidates = [
        "/opt/homebrew/opt/openssl/lib/libcrypto.dylib",
        "/opt/homebrew/opt/openssl@3/lib/libcrypto.dylib",
        ctypes.util.find_library("crypto") or "",
    ]
    for path in candidates:
        if path and os.path.exists(path):
            lib = ctypes.CDLL(path)
            lib.EVP_CIPHER_CTX_new.restype = ctypes.c_void_p
            lib.EVP_CIPHER_CTX_free.argtypes = [ctypes.c_void_p]
            lib.EVP_aes_256_gcm.restype = ctypes.c_void_p
            lib.EVP_EncryptInit_ex.argtypes = [
                ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p
            ]
            lib.EVP_EncryptUpdate.argtypes = [
                ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_int), ctypes.c_char_p, ctypes.c_int
            ]
            lib.EVP_EncryptFinal_ex.argtypes = [
                ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_int)
            ]
            lib.EVP_DecryptInit_ex.argtypes = [
                ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p
            ]
            lib.EVP_DecryptUpdate.argtypes = [
                ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_int), ctypes.c_char_p, ctypes.c_int
            ]
            lib.EVP_DecryptFinal_ex.argtypes = [
                ctypes.c_void_p, ctypes.c_void_p, ctypes.POINTER(ctypes.c_int)
            ]
            lib.EVP_CIPHER_CTX_ctrl.argtypes = [
                ctypes.c_void_p, ctypes.c_int, ctypes.c_int, ctypes.c_void_p
            ]
            return lib
    raise RuntimeError("OpenSSL libcrypto shared library not found")


_LIBCRYPTO = None if _HAS_CRYPTOGRAPHY else _load_libcrypto()
_EVP_CTRL_GCM_SET_IVLEN = 0x09
_EVP_CTRL_GCM_GET_TAG = 0x10
_EVP_CTRL_GCM_SET_TAG = 0x11


class NonceGuard:
    """Tracks used nonces per AES-GCM key identifier to prevent catastrophic nonce reuse."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._seen: Dict[str, Set[bytes]] = {}

    def register_nonce(self, key_id: str, nonce: bytes) -> None:
        if len(nonce) != 12:
            raise CryptoSecurityError("AES-256-GCM requires a 96-bit (12-byte) nonce")
        with self._lock:
            bucket = self._seen.setdefault(key_id, set())
            if nonce in bucket:
                raise CryptoSecurityError(f"Nonce reuse detected for key {key_id}")
            bucket.add(nonce)


def aes_256_gcm_encrypt(
    key_32: bytes,
    plaintext: bytes,
    aad: bytes,
    nonce: bytes | None = None,
    nonce_guard: NonceGuard | None = None,
    key_id: str = "ephemeral",
) -> Tuple[bytes, bytes, bytes]:
    """Encrypt with AES-256-GCM (12-byte nonce, 16-byte tag) via cryptography or OpenSSL libcrypto."""
    if len(key_32) != 32:
        raise CryptoSecurityError("AES-256-GCM requires a 32-byte key")
    iv = nonce if nonce is not None else secrets.token_bytes(12)
    if nonce_guard is not None:
        nonce_guard.register_nonce(key_id, iv)
    elif len(iv) != 12:
        raise CryptoSecurityError("AES-256-GCM requires a 12-byte nonce")

    if _HAS_CRYPTOGRAPHY:
        ct_and_tag = AESGCM(key_32).encrypt(iv, plaintext, aad)
        return iv, ct_and_tag[:-16], ct_and_tag[-16:]

    ctx = _LIBCRYPTO.EVP_CIPHER_CTX_new()
    if not ctx:
        raise CryptoSecurityError("Failed to allocate OpenSSL EVP_CIPHER_CTX")
    try:
        if _LIBCRYPTO.EVP_EncryptInit_ex(ctx, _LIBCRYPTO.EVP_aes_256_gcm(), None, None, None) != 1:
            raise CryptoSecurityError("EVP_EncryptInit_ex cipher failed")
        if _LIBCRYPTO.EVP_CIPHER_CTX_ctrl(ctx, _EVP_CTRL_GCM_SET_IVLEN, len(iv), None) != 1:
            raise CryptoSecurityError("Failed to set GCM IV length")
        if _LIBCRYPTO.EVP_EncryptInit_ex(ctx, None, None, key_32, iv) != 1:
            raise CryptoSecurityError("EVP_EncryptInit_ex key/iv failed")

        out_len = ctypes.c_int(0)
        if aad:
            if _LIBCRYPTO.EVP_EncryptUpdate(ctx, None, ctypes.byref(out_len), aad, len(aad)) != 1:
                raise CryptoSecurityError("EVP_EncryptUpdate AAD failed")

        out_buf = ctypes.create_string_buffer(len(plaintext) + 16)
        if plaintext:
            if _LIBCRYPTO.EVP_EncryptUpdate(ctx, out_buf, ctypes.byref(out_len), plaintext, len(plaintext)) != 1:
                raise CryptoSecurityError("EVP_EncryptUpdate plaintext failed")
            written = out_len.value
        else:
            written = 0

        final_buf = ctypes.create_string_buffer(16)
        final_len = ctypes.c_int(0)
        if _LIBCRYPTO.EVP_EncryptFinal_ex(ctx, final_buf, ctypes.byref(final_len)) != 1:
            raise CryptoSecurityError("EVP_EncryptFinal_ex failed")
        ciphertext = out_buf.raw[:written] + final_buf.raw[: final_len.value]

        tag_buf = ctypes.create_string_buffer(16)
        if _LIBCRYPTO.EVP_CIPHER_CTX_ctrl(ctx, _EVP_CTRL_GCM_GET_TAG, 16, tag_buf) != 1:
            raise CryptoSecurityError("Failed to extract GCM tag")
        return iv, ciphertext, tag_buf.raw
    finally:
        _LIBCRYPTO.EVP_CIPHER_CTX_free(ctx)


def aes_256_gcm_decrypt(
    key_32: bytes,
    iv: bytes,
    ciphertext: bytes,
    tag: bytes,
    aad: bytes,
) -> bytes:
    """Decrypt and verify AES-256-GCM ciphertext and AAD; raises CryptoSecurityError on tampering."""
    if len(key_32) != 32 or len(iv) != 12 or len(tag) != 16:
        raise CryptoSecurityError("Invalid AES-256-GCM key, nonce, or tag length")

    if _HAS_CRYPTOGRAPHY:
        try:
            return AESGCM(key_32).decrypt(iv, ciphertext + tag, aad)
        except Exception as exc:
            raise CryptoSecurityError("AES-256-GCM authentication failed") from exc

    ctx = _LIBCRYPTO.EVP_CIPHER_CTX_new()
    if not ctx:
        raise CryptoSecurityError("Failed to allocate OpenSSL EVP_CIPHER_CTX")
    try:
        if _LIBCRYPTO.EVP_DecryptInit_ex(ctx, _LIBCRYPTO.EVP_aes_256_gcm(), None, None, None) != 1:
            raise CryptoSecurityError("EVP_DecryptInit_ex cipher failed")
        if _LIBCRYPTO.EVP_CIPHER_CTX_ctrl(ctx, _EVP_CTRL_GCM_SET_IVLEN, len(iv), None) != 1:
            raise CryptoSecurityError("Failed to set GCM IV length")
        if _LIBCRYPTO.EVP_DecryptInit_ex(ctx, None, None, key_32, iv) != 1:
            raise CryptoSecurityError("EVP_DecryptInit_ex key/iv failed")

        out_len = ctypes.c_int(0)
        if aad:
            if _LIBCRYPTO.EVP_DecryptUpdate(ctx, None, ctypes.byref(out_len), aad, len(aad)) != 1:
                raise CryptoSecurityError("EVP_DecryptUpdate AAD failed")

        out_buf = ctypes.create_string_buffer(len(ciphertext) + 16)
        if ciphertext:
            if _LIBCRYPTO.EVP_DecryptUpdate(ctx, out_buf, ctypes.byref(out_len), ciphertext, len(ciphertext)) != 1:
                raise CryptoSecurityError("EVP_DecryptUpdate ciphertext failed")
            written = out_len.value
        else:
            written = 0

        tag_buf = ctypes.create_string_buffer(tag, 16)
        if _LIBCRYPTO.EVP_CIPHER_CTX_ctrl(ctx, _EVP_CTRL_GCM_SET_TAG, 16, tag_buf) != 1:
            raise CryptoSecurityError("Failed to set expected GCM tag")

        final_buf = ctypes.create_string_buffer(16)
        final_len = ctypes.c_int(0)
        if _LIBCRYPTO.EVP_DecryptFinal_ex(ctx, final_buf, ctypes.byref(final_len)) != 1:
            raise CryptoSecurityError("AES-256-GCM authentication tag verification failed")
        return out_buf.raw[:written] + final_buf.raw[: final_len.value]
    finally:
        _LIBCRYPTO.EVP_CIPHER_CTX_free(ctx)


def generate_ed25519_keypair() -> Tuple[bytes, bytes]:
    """Generate an Ed25519 (private_pem, public_pem) keypair using OpenSSL."""
    with tempfile.TemporaryDirectory() as tmpdir:
        priv_path = os.path.join(tmpdir, "priv.pem")
        pub_path = os.path.join(tmpdir, "pub.pem")
        subprocess.run(
            ["openssl", "genpkey", "-algorithm", "ed25519", "-out", priv_path],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        subprocess.run(
            ["openssl", "pkey", "-in", priv_path, "-pubout", "-out", pub_path],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        with open(priv_path, "rb") as f1, open(pub_path, "rb") as f2:
            return f1.read(), f2.read()


def ed25519_sign(private_pem: bytes, domain: str, message: bytes) -> bytes:
    """Sign a domain-separated message using Ed25519 via OpenSSL pkeyutl."""
    framed = hashlib.sha256(domain.encode("utf-8") + b"\x00" + message).digest()
    with tempfile.TemporaryDirectory() as tmpdir:
        priv_path = os.path.join(tmpdir, "priv.pem")
        msg_path = os.path.join(tmpdir, "msg.bin")
        sig_path = os.path.join(tmpdir, "sig.bin")
        with open(priv_path, "wb") as f1:
            f1.write(private_pem)
        with open(msg_path, "wb") as f2:
            f2.write(framed)
        subprocess.run(
            ["openssl", "pkeyutl", "-sign", "-inkey", priv_path, "-rawin", "-in", msg_path, "-out", sig_path],
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        with open(sig_path, "rb") as f3:
            return f3.read()


def ed25519_verify(public_pem: bytes, domain: str, message: bytes, signature: bytes) -> bool:
    """Verify an Ed25519 signature over a domain-separated message via OpenSSL pkeyutl."""
    framed = hashlib.sha256(domain.encode("utf-8") + b"\x00" + message).digest()
    with tempfile.TemporaryDirectory() as tmpdir:
        pub_path = os.path.join(tmpdir, "pub.pem")
        msg_path = os.path.join(tmpdir, "msg.bin")
        sig_path = os.path.join(tmpdir, "sig.bin")
        with open(pub_path, "wb") as f1:
            f1.write(public_pem)
        with open(msg_path, "wb") as f2:
            f2.write(framed)
        with open(sig_path, "wb") as f3:
            f3.write(signature)
        proc = subprocess.run(
            ["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", pub_path, "-rawin", "-in", msg_path, "-sigfile", sig_path],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        return proc.returncode == 0
