"""
Camada de acesso à base de dados SQLite.

Todas as queries usam parâmetros (`?`), nunca concatenação de strings, o que
previne injeção de SQL.
"""
import sqlite3
from collections.abc import Iterator

from . import config

SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    username          TEXT    NOT NULL UNIQUE COLLATE NOCASE,
    email             TEXT    NOT NULL UNIQUE COLLATE NOCASE,
    password_hash     TEXT    NOT NULL,              -- Argon2id (PHC string, inclui salt)
    totp_secret_enc   BLOB,                          -- AES-256-GCM (nonce || ciphertext || tag)
    totp_enabled      INTEGER NOT NULL DEFAULT 0,
    last_totp_counter INTEGER NOT NULL DEFAULT 0,    -- anti-replay de códigos TOTP
    failed_attempts   INTEGER NOT NULL DEFAULT 0,
    locked_until      INTEGER NOT NULL DEFAULT 0,    -- epoch; bloqueio por força bruta
    token_version     INTEGER NOT NULL DEFAULT 0,    -- invalida access tokens antigos
    created_at        INTEGER NOT NULL DEFAULT (strftime('%s','now'))
);

CREATE TABLE IF NOT EXISTS refresh_tokens (
    id          INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_hash  TEXT    NOT NULL UNIQUE,             -- SHA-256 do token (nunca em claro)
    family_id   TEXT    NOT NULL,                    -- cadeia de rotação (deteção de reutilização)
    expires_at  INTEGER NOT NULL,
    revoked     INTEGER NOT NULL DEFAULT 0,
    created_at  INTEGER NOT NULL DEFAULT (strftime('%s','now'))
);
CREATE INDEX IF NOT EXISTS idx_refresh_user ON refresh_tokens(user_id);

CREATE TABLE IF NOT EXISTS audit_log (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id    INTEGER,
    event      TEXT    NOT NULL,
    ip         TEXT,
    created_at INTEGER NOT NULL DEFAULT (strftime('%s','now'))
);
"""


def connect() -> sqlite3.Connection:
    conn = sqlite3.connect(config.DB_PATH, isolation_level=None)  # autocommit; transações explícitas
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")
    return conn


def init_db() -> None:
    conn = connect()
    try:
        conn.executescript(SCHEMA)
    finally:
        conn.close()


def get_db() -> Iterator[sqlite3.Connection]:
    """Dependência FastAPI: uma ligação por pedido."""
    conn = connect()
    try:
        yield conn
    finally:
        conn.close()


def audit(conn: sqlite3.Connection, event: str, user_id: int | None, ip: str | None) -> None:
    conn.execute("INSERT INTO audit_log (user_id, event, ip) VALUES (?, ?, ?)", (user_id, event, ip))
