"""Modelos Pydantic: validação de entrada e formato das respostas."""
import re

from pydantic import BaseModel, EmailStr, Field, field_validator

USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,32}$")


def _check_password_strength(v: str) -> str:
    errors = []
    if len(v) < 12:
        errors.append("pelo menos 12 caracteres")
    if not re.search(r"[a-z]", v):
        errors.append("uma letra minúscula")
    if not re.search(r"[A-Z]", v):
        errors.append("uma letra maiúscula")
    if not re.search(r"\d", v):
        errors.append("um dígito")
    if not re.search(r"[^A-Za-z0-9]", v):
        errors.append("um símbolo")
    if errors:
        raise ValueError("A password precisa de: " + ", ".join(errors))
    return v


class RegisterIn(BaseModel):
    username: str
    email: EmailStr
    # max_length evita DoS com passwords gigantes no Argon2
    password: str = Field(max_length=128)

    @field_validator("username")
    @classmethod
    def valid_username(cls, v: str) -> str:
        if not USERNAME_RE.match(v):
            raise ValueError("Username: 3-32 caracteres (letras, dígitos, _ . -)")
        return v

    @field_validator("password")
    @classmethod
    def strong_password(cls, v: str) -> str:
        return _check_password_strength(v)


class LoginIn(BaseModel):
    username: str = Field(max_length=254)
    password: str = Field(max_length=128)
    totp_code: str | None = Field(default=None, max_length=6)


class RefreshIn(BaseModel):
    refresh_token: str = Field(max_length=128)


class ChangePasswordIn(BaseModel):
    current_password: str = Field(max_length=128)
    new_password: str = Field(max_length=128)

    @field_validator("new_password")
    @classmethod
    def strong_password(cls, v: str) -> str:
        return _check_password_strength(v)


class TotpCodeIn(BaseModel):
    code: str = Field(min_length=6, max_length=6)


class TokenOut(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"
    expires_in: int


class UserOut(BaseModel):
    id: int
    username: str
    email: str
    totp_enabled: bool
    created_at: int


class TotpSetupOut(BaseModel):
    secret: str
    provisioning_uri: str
    qr_code: str  # data URI SVG


class MessageOut(BaseModel):
    detail: str
