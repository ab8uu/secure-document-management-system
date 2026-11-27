"""Cryptographic primitives used by SDMS.

Nothing here implements an algorithm itself. Every primitive comes from:
  * pyca/cryptography  - AES-256-GCM, X25519, Ed25519, HKDF, HMAC, SHA-256
  * argon2-cffi        - Argon2id password hashing and key derivation

Key hierarchy
-------------
password --Argon2id--> KEK (key-encryption key, never stored)
KEK --AES-GCM--> user's X25519 + Ed25519 private keys (stored encrypted)
X25519 public key --ECIES (X25519 + HKDF + AES-GCM)--> wrapped DEK per user per document
DEK (random 256-bit, one per document) --AES-GCM--> document ciphertext on disk
"""
import hashlib
import hmac
import os

from argon2 import PasswordHasher
from argon2.exceptions import VerificationError, InvalidHashError
from argon2.low_level import Type, hash_secret_raw
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

NONCE_LEN = 12
KEY_LEN = 32

# Argon2id parameters (RFC 9106 "second recommended" profile: 64 MiB, t=3, p=4).
_password_hasher = PasswordHasher(time_cost=3, memory_cost=64 * 1024, parallelism=4)


class IntegrityError(Exception):
    """Raised when ciphertext, a signature or a wrapped key fails verification."""


# ---------------------------------------------------------------- passwords
def hash_password(password: str) -> str:
    return _password_hasher.hash(password)


def verify_password(stored_hash: str, password: str) -> bool:
    try:
        return _password_hasher.verify(stored_hash, password)
    except (VerificationError, InvalidHashError):
        return False


def derive_kek(secret: str, salt: bytes) -> bytes:
    """Derive a 256-bit key-encryption key from a password or recovery key."""
    return hash_secret_raw(
        secret.encode("utf-8"),
        salt,
        time_cost=3,
        memory_cost=64 * 1024,
        parallelism=4,
        hash_len=KEY_LEN,
        type=Type.ID,
    )


# ---------------------------------------------------------------- AES-GCM
def aead_encrypt(key: bytes, plaintext: bytes, aad: bytes) -> bytes:
    """Return nonce || ciphertext || tag. A fresh random nonce is used every call."""
    nonce = os.urandom(NONCE_LEN)
    return nonce + AESGCM(key).encrypt(nonce, plaintext, aad)


def aead_decrypt(key: bytes, blob: bytes, aad: bytes) -> bytes:
    try:
        return AESGCM(key).decrypt(blob[:NONCE_LEN], blob[NONCE_LEN:], aad)
    except (InvalidTag, ValueError) as exc:
        raise IntegrityError("authenticated decryption failed") from exc


def new_dek() -> bytes:
    return AESGCM.generate_key(bit_length=256)


# ---------------------------------------------------------------- user key pairs
def generate_user_keys():
    """Return (x25519_private, ed25519_private) objects."""
    return X25519PrivateKey.generate(), Ed25519PrivateKey.generate()


def raw_private(key) -> bytes:
    return key.private_bytes(
        serialization.Encoding.Raw,
        serialization.PrivateFormat.Raw,
        serialization.NoEncryption(),
    )


def raw_public(key) -> bytes:
    return key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )


def seal_private_keys(kek: bytes, x_priv: bytes, sign_priv: bytes, user_id: str) -> bytes:
    return aead_encrypt(kek, x_priv + sign_priv, b"user-keys|" + user_id.encode())


def open_private_keys(kek: bytes, sealed: bytes, user_id: str):
    raw = aead_decrypt(kek, sealed, b"user-keys|" + user_id.encode())
    return raw[:32], raw[32:]


# ---------------------------------------------------------------- key wrapping (ECIES)
def _wrap_key(shared: bytes, info: bytes) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=KEY_LEN, salt=None, info=info).derive(shared)


def wrap_dek(recipient_x_pub: bytes, dek: bytes, doc_id: str, user_id: str) -> bytes:
    """Encrypt a DEK so only the holder of the recipient's X25519 private key can open it."""
    eph = X25519PrivateKey.generate()
    shared = eph.exchange(X25519PublicKey.from_public_bytes(recipient_x_pub))
    eph_pub = raw_public(eph)
    info = b"sdms-wrap|" + doc_id.encode() + b"|" + user_id.encode()
    kek = _wrap_key(shared, info + eph_pub)
    return eph_pub + aead_encrypt(kek, dek, info)


def unwrap_dek(x_priv: bytes, wrapped: bytes, doc_id: str, user_id: str) -> bytes:
    eph_pub, rest = wrapped[:32], wrapped[32:]
    shared = X25519PrivateKey.from_private_bytes(x_priv).exchange(
        X25519PublicKey.from_public_bytes(eph_pub)
    )
    info = b"sdms-wrap|" + doc_id.encode() + b"|" + user_id.encode()
    kek = _wrap_key(shared, info + eph_pub)
    return aead_decrypt(kek, rest, info)


# ---------------------------------------------------------------- signatures / hashing
def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def signing_message(doc_id: str, version: int, pt_hash: str) -> bytes:
    # Signed over the plaintext hash so the signature survives DEK rotation
    # (re-encryption changes the ciphertext but not the content the uploader vouched for).
    return f"sdms-doc|{doc_id}|{version}|{pt_hash}".encode()


def sign(sign_priv: bytes, message: bytes) -> bytes:
    return Ed25519PrivateKey.from_private_bytes(sign_priv).sign(message)


def verify_signature(sign_pub: bytes, signature: bytes, message: bytes) -> bool:
    try:
        Ed25519PublicKey.from_public_bytes(sign_pub).verify(signature, message)
        return True
    except InvalidSignature:
        return False


def hmac_sha256(key: bytes, data: bytes) -> str:
    return hmac.new(key, data, hashlib.sha256).hexdigest()


def constant_time_eq(a: str, b: str) -> bool:
    return hmac.compare_digest(a, b)
