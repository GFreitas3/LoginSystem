# Sistema de Login Seguro (FastAPI + SQLite + React)

API de autenticação construída à volta de várias técnicas criptográficas, com um frontend React para testar tudo.

## Como executar (Windows)

1. cria o ambiente virtual Python (`.venv`) e instala as dependências (FastAPI, PyJWT, Argon2, cryptography…);
2. instala as dependências do React e compila o frontend;
3. arranca o servidor e abre http://127.0.0.1:8000.

Só é preciso ter o **Python 3.11+** e o **Node.js 18+** instalados. As bibliotecas ficam todas dentro do projeto, não no sistema.

### Manualmente

```powershell
python -m venv .venv
.\.venv\Scripts\pip install -r requirements.txt
cd frontend; npm install; npm run build; cd ..
.\.venv\Scripts\uvicorn app.main:app --reload
```

- Frontend: http://127.0.0.1:8000/
- API (Swagger): http://127.0.0.1:8000/docs
- Testes: `.\.venv\Scripts\python -m pytest -q`

**Modo de desenvolvimento do React** (recarrega a página ao gravar): com o backend a correr na porta 8000, execute `cd frontend; npm run dev` e abra http://localhost:5173.

> **VS Code:** se aparecer *"Import fastapi could not be resolved"*, escolha o interpretador `.venv` (Ctrl+Shift+P → *Python: Select Interpreter*). O ficheiro `.vscode/settings.json` já o define por omissão.

No primeiro arranque são geradas as chaves `JWT_SECRET` e `DATA_ENCRYPTION_KEY`
(256 bits, CSPRNG), que ficam guardadas no `.env`. Em produção, defina-as como
variáveis de ambiente ou num cofre de segredos. **Nunca as coloque no Git.**

## Técnicas criptográficas

| Técnica | Onde | Para que serve |
|---|---|---|
| **Argon2id** com salt aleatório (16 B), m=64 MiB, t=3, p=4 | `security.hash_password` | As passwords nunca são guardadas em claro nem cifradas, só como hash *memory-hard*, o que torna os ataques com GPU/ASIC muito caros. O hash é refeito automaticamente se os parâmetros forem reforçados. |
| **HMAC-SHA256 (JWT HS256)** | `create_access_token` | Garante a autenticidade e a integridade do access token (15 min). O algoritmo está fixo, o que bloqueia o ataque `alg=none`. |
| **AES-256-GCM** (AEAD), nonce de 96 bits | `security.encrypt` | Cifra o segredo TOTP guardado na BD. O ID do utilizador entra como *associated data*, por isso o criptograma não pode ser copiado para outra conta. |
| **SHA-256** | `hash_token` | Os refresh tokens (384 bits de entropia) só são guardados como hash. Uma fuga da BD não expõe sessões. |
| **TOTP (RFC 6238)** | `/2fa/*` | Autenticação de dois fatores, compatível com Google Authenticator/Authy. Inclui proteção contra *replay* do mesmo código. |
| **CSPRNG** (`secrets`, `os.urandom`) | todo o lado | Salts, nonces, tokens e chaves. |
| **Comparação em tempo constante** | `hmac.compare_digest`, Argon2 | Evita ataques de temporização. |

## Outras medidas de segurança

- **Anti-enumeração:** utilizador inexistente e password errada devolvem a mesma resposta, e é sempre verificado um hash (fictício, se preciso) para o tempo de resposta ser igual.
- **Bloqueio por força bruta:** 5 falhas bloqueiam a conta durante 15 min.
- **Rotação de refresh tokens com deteção de reutilização:** se alguém reutilizar um token já usado (sinal de roubo), toda a cadeia de sessão é revogada.
- **Mudar a password** incrementa `token_version`, o que invalida todos os access tokens e refresh tokens existentes.
- **Política de passwords:** ≥ 12 caracteres, com maiúscula, minúscula, dígito e símbolo. Máximo de 128, para evitar DoS no Argon2.
- **Queries parametrizadas**, o que impede SQL injection.
- **Cabeçalhos de segurança** (`nosniff`, `X-Frame-Options`, HSTS, `Cache-Control: no-store`).
- **Registo de auditoria** (`audit_log`) de logins, falhas, bloqueios e alterações.

## Endpoints

| Método | Rota | Descrição |
|---|---|---|
| POST | `/auth/register` | Criar conta |
| POST | `/auth/login` | Login (`totp_code` obrigatório se o 2FA estiver ativo) |
| POST | `/auth/refresh` | Novo par de tokens (rotação) |
| POST | `/auth/logout` | Revogar a sessão |
| GET | `/users/me` | Dados do utilizador (Bearer) |
| GET | `/users/me/activity` | Últimos eventos de segurança (audit log) |
| POST | `/users/me/password` | Mudar a password |
| POST | `/2fa/setup` | Gerar o segredo TOTP e o QR code |
| POST | `/2fa/enable` / `/2fa/disable` | Ativar ou desativar o 2FA com um código |

## Estrutura

```
app/
  config.py    # chaves e parâmetros
  security.py  # primitivas criptográficas
  database.py  # esquema SQLite e ligação
  schemas.py   # validação (Pydantic)
  main.py      # rotas FastAPI (+ serve o build do React)
frontend/      # React + Vite
  src/api.js               # cliente HTTP (tokens, renovação automática)
  src/components/Login.jsx, Register.jsx, Dashboard.jsx
tests/test_auth.py
start.bat      # instala tudo e arranca
```

### Segurança no frontend
- O access token fica **só em memória**. O refresh token fica em `sessionStorage`, que é apagado ao fechar o separador.
- Num 401, o cliente renova os tokens uma vez (rotação) e repete o pedido.
- O backend envia uma **Content-Security-Policy** restritiva (sem scripts inline nem de terceiros).
- Em produção, o ideal é guardar o refresh token num cookie `HttpOnly; Secure; SameSite=Strict`.

> Em produção, sirva sempre a API por **HTTPS (TLS)**: sem isso, as passwords e os tokens passam em claro na rede.
