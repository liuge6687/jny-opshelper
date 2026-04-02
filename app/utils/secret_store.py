import base64
import hashlib
from typing import Optional

from cryptography.fernet import Fernet, InvalidToken
from flask import current_app


def _derive_key(raw_secret: str) -> bytes:
    digest = hashlib.sha256(raw_secret.encode('utf-8')).digest()
    return base64.urlsafe_b64encode(digest)


def get_fernet() -> Fernet:
    configured = (current_app.config.get('SECRET_ENCRYPTION_KEY') or '').strip()
    base_secret = configured or current_app.config.get('SECRET_KEY', 'dev-secret-key-change-in-production')
    return Fernet(_derive_key(base_secret))


def encrypt_text(value: Optional[str]) -> str:
    text = (value or '').strip()
    if not text:
        return ''
    return get_fernet().encrypt(text.encode('utf-8')).decode('utf-8')


def decrypt_text(value: Optional[str]) -> str:
    token = (value or '').strip()
    if not token:
        return ''
    try:
        return get_fernet().decrypt(token.encode('utf-8')).decode('utf-8')
    except InvalidToken as exc:
        raise ValueError('Encrypted secret is invalid or uses a different key.') from exc


def mask_secret(value: Optional[str], prefix: int = 6, suffix: int = 4) -> str:
    text = (value or '').strip()
    if not text:
        return ''
    if len(text) <= prefix + suffix:
        return '*' * len(text)
    return f'{text[:prefix]}***{text[-suffix:]}'
