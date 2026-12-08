"""
API FastAPI do sistema de login seguro.

Executar:  uvicorn app.main:app --reload
Frontend:  http://127.0.0.1:8000/   (build React em frontend/dist)
Docs:      http://127.0.0.1:8000/docs
"""
import sqlite3
import time
import uuid
from contextlib import asynccontextmanager
from pathlib import Path

import jwt
from fastapi import Depends, FastAPI, HTTPException, Request, status
from fastapi.responses import FileResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from fastapi.staticfiles import StaticFiles

from . import config, security
from .database import audit, get_db, init_db
from .schemas import (
    ChangePasswordIn,
    LoginIn,
    MessageOut,
    RefreshIn,
    RegisterIn,
    TokenOut,
    TotpCodeIn,
    TotpSetupOut,
    UserOut,
)


@asynccontextmanager
async def lifespan(_: FastAPI):
    init_db()
    yield


app = FastAPI(title="Sistema de Login Seguro", version="1.0.0", lifespan=lifespan)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Strict-Transport-Security"] = "max-age=63072000; includeSubDomains"
    if not request.url.path.startswith(("/docs", "/redoc", "/openapi")):
        # CSP: só scripts/estilos do próprio servidor (sem inline) → mitiga XSS
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; img-src 'self' data:; object-src 'none'; "
            "base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
        )
    if request.url.path.startswith("/auth") or request.url.path.startswith("/users"):
        response.headers["Cache-Control"] = "no-store"  # tokens nunca em cache
    return response


# ---------------------------------------------------------------------------
# Auxiliares
# ---------------------------------------------------------------------------
INVALID_CREDENTIALS = HTTPException(status.HTTP_401_UNAUTHORIZED, "Credenciais inválidas")


def _ip(request: Request) -> str | None:
    return request.client.host if request.client else None


def _issue_tokens(db: sqlite3.Connection, user: sqlite3.Row, family_id: str | None = None) -> TokenOut:
    access = security.create_access_token(user["id"], user["token_version"])
    refresh, refresh_hash = security.generate_refresh_token()
    db.execute(
        "INSERT INTO refresh_tokens (user_id, token_hash, family_id, expires_at) VALUES (?, ?, ?, ?)",
        (user["id"], refresh_hash, family_id or uuid.uuid4().hex,
         int(time.time()) + config.REFRESH_TOKEN_TTL_SECONDS),
    )
    return TokenOut(access_token=access, refresh_token=refresh, expires_in=config.ACCESS_TOKEN_TTL_SECONDS)


def _register_failure(db: sqlite3.Connection, user: sqlite3.Row, ip: str | None) -> None:
    attempts = user["failed_attempts"] + 1
    if attempts >= config.MAX_FAILED_ATTEMPTS:
        db.execute(
            "UPDATE users SET failed_attempts = 0, locked_until = ? WHERE id = ?",
            (int(time.time()) + config.LOCKOUT_SECONDS, user["id"]),
        )
        audit(db, "account_locked", user["id"], ip)
    else:
        db.execute("UPDATE users SET failed_attempts = ? WHERE id = ?", (attempts, user["id"]))
    audit(db, "login_failed", user["id"], ip)


def _get_totp_secret(user: sqlite3.Row) -> str:
    return security.decrypt(user["totp_secret_enc"], str(user["id"]).encode()).decode()


bearer = HTTPBearer(auto_error=False)


def get_current_user(
    creds: HTTPAuthorizationCredentials | None = Depends(bearer),
    db: sqlite3.Connection = Depends(get_db),
) -> sqlite3.Row:
    unauthorized = HTTPException(
        status.HTTP_401_UNAUTHORIZED, "Token inválido ou expirado", headers={"WWW-Authenticate": "Bearer"}
    )
    if creds is None:
        raise unauthorized
    try:
        payload = security.decode_access_token(creds.credentials)
    except jwt.PyJWTError:
        raise unauthorized
    user = db.execute("SELECT * FROM users WHERE id = ?", (int(payload["sub"]),)).fetchone()
    if user is None or payload.get("ver") != user["token_version"]:
        raise unauthorized
    return user


def _user_out(user: sqlite3.Row) -> UserOut:
    return UserOut(id=user["id"], username=user["username"], email=user["email"],
                   totp_enabled=bool(user["totp_enabled"]), created_at=user["created_at"])


# ---------------------------------------------------------------------------
# Autenticação
# ---------------------------------------------------------------------------
@app.post("/auth/register", response_model=UserOut, status_code=status.HTTP_201_CREATED, tags=["auth"])
def register(data: RegisterIn, request: Request, db: sqlite3.Connection = Depends(get_db)):
    pwd_hash = security.hash_password(data.password)
    try:
        cur = db.execute(
            "INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)",
            (data.username, data.email.lower(), pwd_hash),
        )
    except sqlite3.IntegrityError:
        raise HTTPException(status.HTTP_409_CONFLICT, "Username ou email já registado")
    audit(db, "register", cur.lastrowid, _ip(request))
    user = db.execute("SELECT * FROM users WHERE id = ?", (cur.lastrowid,)).fetchone()
    return _user_out(user)


@app.post("/auth/login", response_model=TokenOut, tags=["auth"])
def login(data: LoginIn, request: Request, db: sqlite3.Connection = Depends(get_db)):
    ip = _ip(request)
    now = int(time.time())
    db.execute("BEGIN IMMEDIATE")
    try:
        user = db.execute(
            "SELECT * FROM users WHERE username = ? OR email = ?", (data.username, data.username.lower())
        ).fetchone()

        if user and user["locked_until"] > now:
            raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS,
                                "Conta temporariamente bloqueada. Tente mais tarde.")

        # Verifica SEMPRE um hash (real ou fictício) → tempo de resposta constante
        if not security.verify_password(user["password_hash"] if user else None, data.password):
            if user:
                _register_failure(db, user, ip)
            db.execute("COMMIT")
            raise INVALID_CREDENTIALS

        # Segundo fator (TOTP), se ativo
        if user["totp_enabled"]:
            if not data.totp_code:
                db.execute("COMMIT")
                raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Código 2FA necessário",
                                    headers={"X-MFA-Required": "totp"})
            counter = security.verify_totp(_get_totp_secret(user), data.totp_code, user["last_totp_counter"])
            if counter is None:
                _register_failure(db, user, ip)
                db.execute("COMMIT")
                raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Código 2FA inválido")
            db.execute("UPDATE users SET last_totp_counter = ? WHERE id = ?", (counter, user["id"]))

        # Sucesso: limpa contadores e atualiza o hash se os parâmetros mudaram
        db.execute("UPDATE users SET failed_attempts = 0, locked_until = 0 WHERE id = ?", (user["id"],))
        if security.password_needs_rehash(user["password_hash"]):
            db.execute("UPDATE users SET password_hash = ? WHERE id = ?",
                       (security.hash_password(data.password), user["id"]))
        tokens = _issue_tokens(db, user)
        audit(db, "login_success", user["id"], ip)
        db.execute("COMMIT")
        return tokens
    except Exception:
        if db.in_transaction:
            db.execute("ROLLBACK")
        raise


@app.post("/auth/refresh", response_model=TokenOut, tags=["auth"])
def refresh(data: RefreshIn, request: Request, db: sqlite3.Connection = Depends(get_db)):
    """Rotação de refresh tokens com deteção de reutilização."""
    invalid = HTTPException(status.HTTP_401_UNAUTHORIZED, "Refresh token inválido")
    db.execute("BEGIN IMMEDIATE")
    try:
        row = db.execute("SELECT * FROM refresh_tokens WHERE token_hash = ?",
                         (security.hash_token(data.refresh_token),)).fetchone()
        if row is None:
            raise invalid
        if row["revoked"]:
            # Um token já usado voltou a aparecer → provável roubo. Revoga toda a família.
            db.execute("UPDATE refresh_tokens SET revoked = 1 WHERE family_id = ?", (row["family_id"],))
            audit(db, "refresh_token_reuse_detected", row["user_id"], _ip(request))
            db.execute("COMMIT")
            raise invalid
        if row["expires_at"] < int(time.time()):
            raise invalid

        db.execute("UPDATE refresh_tokens SET revoked = 1 WHERE id = ?", (row["id"],))
        user = db.execute("SELECT * FROM users WHERE id = ?", (row["user_id"],)).fetchone()
        tokens = _issue_tokens(db, user, family_id=row["family_id"])
        db.execute("COMMIT")
        return tokens
    except Exception:
        if db.in_transaction:
            db.execute("ROLLBACK")
        raise


@app.post("/auth/logout", response_model=MessageOut, tags=["auth"])
def logout(data: RefreshIn, request: Request, db: sqlite3.Connection = Depends(get_db)):
    row = db.execute("SELECT user_id, family_id FROM refresh_tokens WHERE token_hash = ?",
                     (security.hash_token(data.refresh_token),)).fetchone()
    if row:
        db.execute("UPDATE refresh_tokens SET revoked = 1 WHERE family_id = ?", (row["family_id"],))
        audit(db, "logout", row["user_id"], _ip(request))
    return MessageOut(detail="Sessão terminada")


# ---------------------------------------------------------------------------
# Utilizador autenticado
# ---------------------------------------------------------------------------
@app.get("/users/me", response_model=UserOut, tags=["users"])
def me(user: sqlite3.Row = Depends(get_current_user)):
    return _user_out(user)


@app.get("/users/me/activity", tags=["users"])
def my_activity(user: sqlite3.Row = Depends(get_current_user), db: sqlite3.Connection = Depends(get_db)):
    """Últimos eventos de segurança da conta (registo de auditoria)."""
    rows = db.execute(
        "SELECT event, ip, created_at FROM audit_log WHERE user_id = ? ORDER BY id DESC LIMIT 20",
        (user["id"],),
    ).fetchall()
    return [dict(r) for r in rows]


@app.post("/users/me/password", response_model=MessageOut, tags=["users"])
def change_password(data: ChangePasswordIn, request: Request,
                    user: sqlite3.Row = Depends(get_current_user),
                    db: sqlite3.Connection = Depends(get_db)):
    if not security.verify_password(user["password_hash"], data.current_password):
        raise INVALID_CREDENTIALS
    db.execute("BEGIN IMMEDIATE")
    db.execute("UPDATE users SET password_hash = ?, token_version = token_version + 1 WHERE id = ?",
               (security.hash_password(data.new_password), user["id"]))
    db.execute("UPDATE refresh_tokens SET revoked = 1 WHERE user_id = ?", (user["id"],))
    audit(db, "password_changed", user["id"], _ip(request))
    db.execute("COMMIT")
    return MessageOut(detail="Password alterada. Todas as sessões foram terminadas.")


# ---------------------------------------------------------------------------
# Autenticação de dois fatores (TOTP)
# ---------------------------------------------------------------------------
@app.post("/2fa/setup", response_model=TotpSetupOut, tags=["2fa"])
def totp_setup(user: sqlite3.Row = Depends(get_current_user), db: sqlite3.Connection = Depends(get_db)):
    if user["totp_enabled"]:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "2FA já está ativo")
    secret = security.generate_totp_secret()
    enc = security.encrypt(secret.encode(), str(user["id"]).encode())
    db.execute("UPDATE users SET totp_secret_enc = ? WHERE id = ?", (enc, user["id"]))
    uri = security.totp_provisioning_uri(secret, user["username"])
    return TotpSetupOut(secret=secret, provisioning_uri=uri, qr_code=security.totp_qr_svg_data_uri(uri))


@app.post("/2fa/enable", response_model=MessageOut, tags=["2fa"])
def totp_enable(data: TotpCodeIn, request: Request, user: sqlite3.Row = Depends(get_current_user),
                db: sqlite3.Connection = Depends(get_db)):
    if user["totp_enabled"] or user["totp_secret_enc"] is None:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Execute primeiro /2fa/setup")
    counter = security.verify_totp(_get_totp_secret(user), data.code, user["last_totp_counter"])
    if counter is None:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Código inválido")
    db.execute("UPDATE users SET totp_enabled = 1, last_totp_counter = ? WHERE id = ?", (counter, user["id"]))
    audit(db, "2fa_enabled", user["id"], _ip(request))
    return MessageOut(detail="2FA ativado")


@app.post("/2fa/disable", response_model=MessageOut, tags=["2fa"])
def totp_disable(data: TotpCodeIn, request: Request, user: sqlite3.Row = Depends(get_current_user),
                 db: sqlite3.Connection = Depends(get_db)):
    if not user["totp_enabled"]:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "2FA não está ativo")
    if security.verify_totp(_get_totp_secret(user), data.code, user["last_totp_counter"]) is None:
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "Código inválido")
    db.execute("UPDATE users SET totp_enabled = 0, totp_secret_enc = NULL, last_totp_counter = 0 WHERE id = ?",
               (user["id"],))
    audit(db, "2fa_disabled", user["id"], _ip(request))
    return MessageOut(detail="2FA desativado")


# ---------------------------------------------------------------------------
# Frontend React (build de produção em frontend/dist)
# ---------------------------------------------------------------------------
FRONTEND_DIST = Path(__file__).resolve().parent.parent / "frontend" / "dist"

if (FRONTEND_DIST / "index.html").exists():
    app.mount("/assets", StaticFiles(directory=FRONTEND_DIST / "assets"), name="assets")

    @app.get("/", include_in_schema=False)
    def index():
        return FileResponse(FRONTEND_DIST / "index.html")
