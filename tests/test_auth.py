import os
import tempfile
import time
from pathlib import Path

import pyotp
import pytest

# Configura um ambiente isolado ANTES de importar a aplicação
_tmp = Path(tempfile.mkdtemp())
os.environ["DB_PATH"] = str(_tmp / "test.db")
os.environ["ENV_FILE"] = str(_tmp / ".env")

from fastapi.testclient import TestClient  # noqa: E402

from app import config, security  # noqa: E402
from app.main import app  # noqa: E402

PASSWORD = "Sup3r-Segura!2026"


@pytest.fixture(scope="module")
def client():
    with TestClient(app) as c:
        yield c


def register(client, username, password=PASSWORD):
    return client.post("/auth/register",
                       json={"username": username, "email": f"{username}@ex.com", "password": password})


def login(client, username, password=PASSWORD, **extra):
    return client.post("/auth/login", json={"username": username, "password": password, **extra})


def auth(token):
    return {"Authorization": f"Bearer {token}"}


# --- Primitivas criptográficas ----------------------------------------------
def test_argon2_hash_is_salted_and_verifiable():
    h1, h2 = security.hash_password("abc"), security.hash_password("abc")
    assert h1 != h2 and h1.startswith("$argon2id$")
    assert security.verify_password(h1, "abc")
    assert not security.verify_password(h1, "abd")
    assert not security.verify_password(None, "abc")


def test_aes_gcm_detects_tampering_and_wrong_aad():
    blob = security.encrypt(b"segredo", b"1")
    assert security.decrypt(blob, b"1") == b"segredo"
    with pytest.raises(ValueError):
        security.decrypt(blob, b"2")  # AAD diferente (outro utilizador)
    tampered = blob[:-1] + bytes([blob[-1] ^ 1])
    with pytest.raises(ValueError):
        security.decrypt(tampered, b"1")


def test_jwt_rejects_tampered_and_alg_none():
    import jwt
    token = security.create_access_token(1, 0)
    assert security.decode_access_token(token)["sub"] == "1"
    with pytest.raises(jwt.PyJWTError):
        security.decode_access_token(token[:-2] + ("AA" if token[-2:] != "AA" else "BB"))
    none_token = jwt.encode({"sub": "1", "type": "access"}, key=None, algorithm="none")
    with pytest.raises(jwt.PyJWTError):
        security.decode_access_token(none_token)


# --- Fluxos da API ----------------------------------------------------------
def test_register_rejects_weak_password(client):
    assert register(client, "fraco", "123456").status_code == 422


def test_register_login_me(client):
    assert register(client, "alice").status_code == 201
    assert register(client, "alice").status_code == 409
    r = login(client, "alice")
    assert r.status_code == 200
    me = client.get("/users/me", headers=auth(r.json()["access_token"]))
    assert me.status_code == 200 and me.json()["username"] == "alice"
    assert "password_hash" not in me.json()


def test_wrong_password_and_unknown_user_same_error(client):
    a = login(client, "alice", "Errada-Password1!")
    b = login(client, "naoexiste", "Errada-Password1!")
    assert a.status_code == b.status_code == 401
    assert a.json() == b.json()


def test_refresh_rotation_and_reuse_detection(client):
    register(client, "bob")
    t1 = login(client, "bob").json()["refresh_token"]
    r = client.post("/auth/refresh", json={"refresh_token": t1})
    assert r.status_code == 200
    t2 = r.json()["refresh_token"]
    # Reutilizar t1 → deteção de roubo → família revogada (t2 também deixa de funcionar)
    assert client.post("/auth/refresh", json={"refresh_token": t1}).status_code == 401
    assert client.post("/auth/refresh", json={"refresh_token": t2}).status_code == 401


def test_refresh_token_not_stored_in_plaintext(client):
    import sqlite3
    register(client, "carol")
    token = login(client, "carol").json()["refresh_token"]
    conn = sqlite3.connect(config.DB_PATH)
    rows = [r[0] for r in conn.execute("SELECT token_hash FROM refresh_tokens")]
    conn.close()
    assert token not in rows and security.hash_token(token) in rows


def test_account_lockout(client):
    register(client, "dave")
    for _ in range(config.MAX_FAILED_ATTEMPTS):
        assert login(client, "dave", "Errada-Password1!").status_code == 401
    assert login(client, "dave").status_code == 429  # mesmo com password certa


def test_change_password_invalidates_sessions(client):
    register(client, "erin")
    tokens = login(client, "erin").json()
    new = "Outra-Password#99"
    r = client.post("/users/me/password", headers=auth(tokens["access_token"]),
                    json={"current_password": PASSWORD, "new_password": new})
    assert r.status_code == 200
    assert client.get("/users/me", headers=auth(tokens["access_token"])).status_code == 401
    assert client.post("/auth/refresh", json={"refresh_token": tokens["refresh_token"]}).status_code == 401
    assert login(client, "erin", new).status_code == 200


def test_totp_flow_and_replay_protection(client):
    import sqlite3
    register(client, "frank")
    access = login(client, "frank").json()["access_token"]
    secret = client.post("/2fa/setup", headers=auth(access)).json()["secret"]

    # Segredo TOTP guardado cifrado (não aparece em claro na BD)
    conn = sqlite3.connect(config.DB_PATH)
    enc = conn.execute("SELECT totp_secret_enc FROM users WHERE username='frank'").fetchone()[0]
    conn.close()
    assert secret.encode() not in enc

    totp = pyotp.TOTP(secret)
    prev_code = totp.at(time.time() - 30)
    assert client.post("/2fa/enable", headers=auth(access), json={"code": prev_code}).status_code == 200

    r = login(client, "frank")
    assert r.status_code == 401 and r.headers.get("X-MFA-Required") == "totp"
    assert login(client, "frank", totp_code="000000").status_code == 401
    code = totp.now()
    assert login(client, "frank", totp_code=code).status_code == 200
    # Replay do mesmo código é rejeitado
    assert login(client, "frank", totp_code=code).status_code == 401


def test_security_headers(client):
    r = client.get("/users/me")
    assert r.headers["X-Content-Type-Options"] == "nosniff"
    assert r.headers["Cache-Control"] == "no-store"
    assert "default-src 'self'" in r.headers["Content-Security-Policy"]


def test_totp_setup_returns_qr_and_activity_is_logged(client):
    register(client, "gina")
    access = login(client, "gina").json()["access_token"]
    setup = client.post("/2fa/setup", headers=auth(access)).json()
    assert setup["qr_code"].startswith("data:image/svg+xml;base64,")
    events = [e["event"] for e in client.get("/users/me/activity", headers=auth(access)).json()]
    assert events[:2] == ["login_success", "register"]
