import base64
import os

from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC


def _derive_fernet(password: str = "") -> Fernet:
    salt = os.environ.get("FERNET_SALT", "shrednoted-salt").encode("utf-8")
    password_bytes = password.encode("utf-8") if password else os.environ.get("FERNET_PASSWORD", "shrednoted-default").encode("utf-8")
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=100_000)
    key = base64.urlsafe_b64encode(kdf.derive(password_bytes))
    return Fernet(key)


def encrypt_secret(plaintext: str, password: str = "") -> str:
    if isinstance(plaintext, str):
        payload = plaintext.encode("utf-8")
    else:
        payload = plaintext
    return _derive_fernet(password).encrypt(payload).decode("utf-8")


def decrypt_secret(encoded_data: str, password: str = "") -> str:
    try:
        plaintext = _derive_fernet(password).decrypt(encoded_data.encode("utf-8"))
    except Exception as exc:
        raise ValueError("Incorrect password or corrupted data") from exc
    return plaintext.decode("utf-8")