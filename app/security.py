"""
Primitivas criptográficas usadas pelo sistema de login.

| Técnica                 | Algoritmo            | Finalidade                                   |
|-------------------------|----------------------|----------------------------------------------|
| Hash de passwords       | Argon2id (+ salt)    | Guardar passwords de forma irreversível      |
| Assinatura de tokens    | HMAC-SHA256 (JWT)    | Autenticidade/integridade do access token    |
| Cifra simétrica (AEAD)  | AES-256-GCM          | Confidencialidade do segredo TOTP em repouso |
| Hash de tokens          | SHA-256              | Refresh tokens nunca guardados em claro      |
| 2FA                     | TOTP (HMAC-SHA1)     | Segundo fator de autenticação (RFC 6238)     |
| Aleatoriedade           | CSPRNG (`secrets`)   | Salts, nonces, tokens, identificadores       |
| Comparação              | Tempo constante      | Evitar ataques de temporização               |
"""
import hashlib
import hmac
import os
import secrets
import time
import uuid

import jwt
import pyotp
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from . import config

# ---------------------------------------------------------------------------
# 1. Hash de passwords — Argon2id
# ---------------------------------------------------------------------------
# Argon2id (vencedor da Password Hashing Competition, recomendado pela OWASP) é
# "memory-hard": dificulta ataques de força bruta com GPU/ASIC. Cada hash inclui
# um salt aleatório de 16 bytes e os parâmetros usados, no formato PHC:
#   $argon2id$v=19$m=65536,t=3,p=4$<salt>$<hash>
_ph = PasswordHasher(time_cost=3, memory_cost=64 * 1024, parallelism=4, hash_len=32, salt_len=16)

# Hash "falso" usado quando o utilizador não existe, para que o tempo de resposta
# seja igual ao de um utilizador real (evita enumeração de utilizadores).
_DUMMY_HASH = _ph.hash(secrets.token_urlsafe(32))


def hash_password(password: str) -> str:
    return _ph.hash(password)


def verify_password(password_hash: str | None, password: str) -> bool:
    try:
        return _ph.verify(password_hash or _DUMMY_HASH, password) and password_hash is not None
    except (VerifyMismatchError, VerificationError, InvalidHashError):
        return False


def password_needs_rehash(password_hash: str) -> bool:
    """True se os parâmetros do Argon2 foram reforçados desde que o hash foi criado."""
    return _ph.check_needs_rehash(password_hash)


# ---------------------------------------------------------------------------
# 2. Cifra autenticada — AES-256-GCM
# ---------------------------------------------------------------------------
# Usado para cifrar o segredo TOTP de cada utilizador. O GCM garante
# confidencialidade E integridade (tag de 128 bits). O ID do utilizador é usado
# como "Associated Data": um criptograma copiado para outro utilizador falha a
# verificação.
_NONCE_SIZE = 12  # 96 bits, tamanho recomendado para GCM


def encrypt(plaintext: bytes, associated_data: bytes) -> bytes:
    nonce = os.urandom(_NONCE_SIZE)  # nonce único por cifragem — nunca reutilizar
    ct = AESGCM(config.DATA_ENCRYPTION_KEY).encrypt(nonce, plaintext, associated_data)
    return nonce + ct


def decrypt(blob: bytes, associated_data: bytes) -> bytes:
    nonce, ct = blob[:_NONCE_SIZE], blob[_NONCE_SIZE:]
    try:
        return AESGCM(config.DATA_ENCRYPTION_KEY).decrypt(nonce, ct, associated_data)
    except InvalidTag as exc:
        raise ValueError("Dados cifrados adulterados ou chave incorreta") from exc


# ---------------------------------------------------------------------------
# 3. Tokens de acesso — JWT assinado com HMAC-SHA256
# ---------------------------------------------------------------------------
def create_access_token(user_id: int, token_version: int) -> str:
    now = int(time.time())
    payload = {
        "sub": str(user_id),
        "iss": config.JWT_ISSUER,
        "iat": now,
        "nbf": now,
        "exp": now + config.ACCESS_TOKEN_TTL_SECONDS,
        "jti": uuid.uuid4().hex,
        "type": "access",
        "ver": token_version,  # incrementado ao mudar a password → invalida tokens antigos
    }
    return jwt.encode(payload, config.JWT_SECRET, algorithm=config.JWT_ALGORITHM)


def decode_access_token(token: str) -> dict:
    """Valida assinatura, expiração e emissor. Lança jwt.PyJWTError se inválido."""
    payload = jwt.decode(
        token,
        config.JWT_SECRET,
        algorithms=[config.JWT_ALGORITHM],  # lista fixa: impede o ataque "alg=none"
        issuer=config.JWT_ISSUER,
        options={"require": ["exp", "iat", "sub", "jti", "type"]},
    )
    if payload.get("type") != "access":
        raise jwt.InvalidTokenError("Tipo de token inválido")
    return payload


# ---------------------------------------------------------------------------
# 4. Refresh tokens — aleatórios, guardados apenas como SHA-256
# ---------------------------------------------------------------------------
def generate_refresh_token() -> tuple[str, str]:
    """Devolve (token_em_claro, hash_sha256). Só o hash vai para a base de dados."""
    token = secrets.token_urlsafe(48)  # 384 bits de entropia
    return token, hash_token(token)


def hash_token(token: str) -> str:
    # SHA-256 simples é suficiente aqui: o token tem entropia alta (não é uma password).
    return hashlib.sha256(token.encode()).hexdigest()


# ---------------------------------------------------------------------------
# 5. TOTP — autenticação de dois fatores (RFC 6238)
# ---------------------------------------------------------------------------
TOTP_INTERVAL = 30


def generate_totp_secret() -> str:
    return pyotp.random_base32()  # 160 bits


def totp_provisioning_uri(secret: str, username: str) -> str:
    return pyotp.TOTP(secret).provisioning_uri(name=username, issuer_name=config.TOTP_ISSUER)


def totp_qr_svg_data_uri(uri: str) -> str:
    """Gera o QR code (SVG) do URI TOTP como data URI, para mostrar no frontend."""
    import base64
    import io

    import qrcode
    import qrcode.image.svg

    buf = io.BytesIO()
    qrcode.make(uri, image_factory=qrcode.image.svg.SvgPathFillImage, box_size=10, border=2).save(buf)
    return "data:image/svg+xml;base64," + base64.b64encode(buf.getvalue()).decode()


def verify_totp(secret: str, code: str, last_used_counter: int) -> int | None:
    """
    Verifica o código TOTP aceitando ±1 janela (tolerância de relógio).
    Devolve o contador usado (para impedir reutilização/replay) ou None.
    """
    if not code.isdigit() or len(code) != 6:
        return None
    totp = pyotp.TOTP(secret, interval=TOTP_INTERVAL)
    current = int(time.time()) // TOTP_INTERVAL
    for counter in (current - 1, current, current + 1):
        expected = totp.at(counter * TOTP_INTERVAL)
        if hmac.compare_digest(expected, code):  # comparação em tempo constante
            return counter if counter > last_used_counter else None
    return None
