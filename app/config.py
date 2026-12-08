"""
Configuração da aplicação e gestão de chaves criptográficas.

As chaves secretas NUNCA devem estar no código-fonte. São lidas de variáveis de
ambiente; se não existirem (ambiente de desenvolvimento), são geradas com um
CSPRNG (módulo `secrets`) e guardadas num ficheiro `.env` local.
"""
import base64
import os
import secrets
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
ENV_FILE = Path(os.getenv("ENV_FILE", BASE_DIR / ".env"))


def _load_env_file() -> None:
    """Carrega pares CHAVE=VALOR do ficheiro .env para os.environ (sem sobrepor)."""
    if not ENV_FILE.exists():
        return
    for line in ENV_FILE.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip())


def _ensure_secret(name: str, nbytes: int = 32) -> str:
    """Devolve o segredo `name`; se não existir, gera um novo (256 bits) e persiste-o."""
    value = os.getenv(name)
    if value:
        return value
    value = base64.urlsafe_b64encode(secrets.token_bytes(nbytes)).decode()
    with ENV_FILE.open("a", encoding="utf-8") as f:
        f.write(f"{name}={value}\n")
    os.environ[name] = value
    return value


_load_env_file()

# --- Chaves ------------------------------------------------------------------
# Chave HMAC usada para assinar os JWT (HS256).
JWT_SECRET: str = _ensure_secret("JWT_SECRET")
# Chave AES-256 usada para cifrar dados sensíveis em repouso (segredos TOTP).
DATA_ENCRYPTION_KEY: bytes = base64.urlsafe_b64decode(_ensure_secret("DATA_ENCRYPTION_KEY"))
if len(DATA_ENCRYPTION_KEY) != 32:
    raise RuntimeError("DATA_ENCRYPTION_KEY tem de ter exatamente 32 bytes (AES-256).")

# --- Parâmetros --------------------------------------------------------------
DB_PATH: str = os.getenv("DB_PATH", str(BASE_DIR / "auth.db"))

JWT_ALGORITHM = "HS256"
JWT_ISSUER = "loginsystem"
ACCESS_TOKEN_TTL_SECONDS = 15 * 60          # 15 minutos
REFRESH_TOKEN_TTL_SECONDS = 7 * 24 * 3600   # 7 dias

MAX_FAILED_ATTEMPTS = 5                      # tentativas antes do bloqueio
LOCKOUT_SECONDS = 15 * 60                    # duração do bloqueio

TOTP_ISSUER = "LoginSystem"
