"""Sealing for locators and engram payloads — AES-256-GCM.

Locator format: ``sidmem/v1:<b64url(nonce)>.<b64url(ciphertext)>``.
The SID draft stores this string verbatim; without the boundary key it is
opaque, so no private locator is published even though a locator is
recorded (§27: do not publish private memory locators).
"""
from __future__ import annotations

import base64
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

PREFIX = "sidmem/v1"
_NONCE_BYTES = 12


class SealError(RuntimeError):
    """Fail-closed: wrong key, tampered ciphertext or malformed locator."""


def _b64e(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")


def _b64d(text: str) -> bytes:
    padded = text + "=" * (-len(text) % 4)
    try:
        return base64.urlsafe_b64decode(padded.encode("ascii"))
    except Exception as exc:  # noqa: BLE001 - fail closed on any malformation
        raise SealError("malformed base64 in sealed blob") from exc


def seal(key: bytes, plaintext: bytes, aad: bytes) -> str:
    """Encrypt under AES-256-GCM; ``aad`` binds the blob to its context."""
    if len(key) != 32:
        raise SealError("sealing key must be 32 bytes")
    nonce = os.urandom(_NONCE_BYTES)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, aad)
    return f"{_b64e(nonce)}.{_b64e(ciphertext)}"


def open_seal(key: bytes, blob: str, aad: bytes) -> bytes:
    """Decrypt a sealed blob; raises :class:`SealError` on any failure."""
    if len(key) != 32:
        raise SealError("sealing key must be 32 bytes")
    try:
        nonce_b64, ct_b64 = blob.split(".", 1)
    except ValueError as exc:
        raise SealError("malformed sealed blob") from exc
    nonce, ciphertext = _b64d(nonce_b64), _b64d(ct_b64)
    try:
        return AESGCM(key).decrypt(nonce, ciphertext, aad)
    except (InvalidTag, Exception) as exc:  # noqa: BLE001 - fail closed
        raise SealError("sealed blob failed authentication") from exc


def wrap_locator(blob: str) -> str:
    return f"{PREFIX}:{blob}"


def unwrap_locator(payload: str) -> str:
    if not isinstance(payload, str) or not payload.startswith(PREFIX + ":"):
        raise SealError("not a sidmem/v1 locator")
    inner = payload[len(PREFIX) + 1 :]
    if not inner:
        raise SealError("empty locator payload")
    return inner
