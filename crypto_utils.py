from __future__ import annotations

import base64
import hashlib
import os
from datetime import datetime, timezone

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa, utils
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def b64e(value: bytes) -> str:
    return base64.b64encode(value).decode("ascii")


def b64d(value: str) -> bytes:
    return base64.b64decode(value.encode("ascii"), validate=True)


def generate_and_save_keys(username: str, password: bytes):
    """Generate a 2048-bit RSA key pair; encrypt the private PEM with password."""
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_key = private_key.public_key()
    with open(f"{username}_private.pem", "wb") as file:
        file.write(private_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.BestAvailableEncryption(password),
        ))
    with open(f"{username}_public.pem", "wb") as file:
        file.write(public_key.public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        ))
    return private_key, public_key


def load_or_create_keys(username: str, password: bytes):
    private_path = f"{username}_private.pem"
    public_path = f"{username}_public.pem"
    if os.path.exists(private_path) and os.path.exists(public_path):
        with open(private_path, "rb") as file:
            private_key = serialization.load_pem_private_key(file.read(), password=password)
        with open(public_path, "rb") as file:
            public_key = serialization.load_pem_public_key(file.read())
        return private_key, public_key
    return generate_and_save_keys(username, password)


def public_key_pem(public_key) -> str:
    return public_key.public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")


def load_public_key(pem: str):
    return serialization.load_pem_public_key(pem.encode("ascii"))


def key_fingerprint(public_key) -> str:
    der = public_key.public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return hashlib.sha256(der).hexdigest()


def _oaep():
    return padding.OAEP(
        mgf=padding.MGF1(algorithm=hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=None,
    )


def _pss():
    return padding.PSS(
        mgf=padding.MGF1(hashes.SHA256()),
        salt_length=padding.PSS.MAX_LENGTH,
    )


def _aad(sender: str, recipient: str, number: int, timestamp: str) -> bytes:
    return f"{sender}|{recipient}|{number}|{timestamp}".encode("utf-8")


def _signature_input(packet: dict) -> bytes:
    """Canonical, deterministic bytes covered by the sender's RSA signature."""
    fields = (
        packet["sender"], packet["recipient"], str(packet["message_number"]),
        packet["timestamp"], packet["encrypted_key"], packet["nonce"],
        packet["ciphertext"],
    )
    return "|".join(fields).encode("utf-8")


def encrypt_and_sign(message: str, sender: str, recipient: str,
                     message_number: int, recipient_public_key,
                     sender_private_key) -> dict:
    timestamp = datetime.now(timezone.utc).isoformat()
    aes_key = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(12)
    ciphertext = AESGCM(aes_key).encrypt(
        nonce, message.encode("utf-8"), _aad(sender, recipient, message_number, timestamp)
    )
    encrypted_key = recipient_public_key.encrypt(aes_key, _oaep())
    packet = {
        "type": "CHAT",
        "sender": sender,
        "recipient": recipient,
        "message_number": message_number,
        "timestamp": timestamp,
        "encrypted_key": b64e(encrypted_key),
        "nonce": b64e(nonce),
        "ciphertext": b64e(ciphertext),
    }
    digest = hashlib.sha256(_signature_input(packet)).digest()
    signature = sender_private_key.sign(digest, _pss(), utils.Prehashed(hashes.SHA256()))
    packet["signature"] = b64e(signature)
    return packet


def verify_then_decrypt(packet: dict, recipient: str, recipient_private_key,
                        sender_public_key) -> str:
    """Verify every signed field first; only then decrypt and return plaintext."""
    try:
        digest = hashlib.sha256(_signature_input(packet)).digest()
        sender_public_key.verify(
            b64d(packet["signature"]), digest, _pss(), utils.Prehashed(hashes.SHA256())
        )
    except (InvalidSignature, KeyError, ValueError, TypeError) as error:
        raise ValueError("signature invalid or signed fields malformed") from error

    if packet["recipient"] != recipient:
        raise ValueError("message was addressed to a different recipient")
    try:
        aes_key = recipient_private_key.decrypt(b64d(packet["encrypted_key"]), _oaep())
        plaintext = AESGCM(aes_key).decrypt(
            b64d(packet["nonce"]), b64d(packet["ciphertext"]),
            _aad(packet["sender"], packet["recipient"],
                 int(packet["message_number"]), packet["timestamp"]),
        )
        return plaintext.decode("utf-8")
    except (InvalidTag, ValueError, KeyError, TypeError) as error:
        raise ValueError("decryption failed (wrong key or corrupted packet)") from error
