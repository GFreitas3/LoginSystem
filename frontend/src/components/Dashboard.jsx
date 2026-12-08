import { useCallback, useEffect, useState } from 'react'
import { api, getAccessToken } from '../api.js'
import { Alert, Field, PasswordField, PasswordRules, passwordIsStrong } from './ui.jsx'

const EVENT_LABELS = {
  register: 'Conta criada',
  login_success: 'Login com sucesso',
  login_failed: 'Tentativa de login falhada',
  account_locked: 'Conta bloqueada (força bruta)',
  logout: 'Sessão terminada',
  password_changed: 'Password alterada',
  '2fa_enabled': '2FA ativado',
  '2fa_disabled': '2FA desativado',
  refresh_token_reuse_detected: '⚠ Reutilização de refresh token detetada',
}

const fmtDate = (epoch) => new Date(epoch * 1000).toLocaleString('pt-PT')

export default function Dashboard({ user, setUser, onLogout }) {
  const [activity, setActivity] = useState([])

  const reload = useCallback(async () => {
    const [u, a] = await Promise.all([api.me(), api.activity()])
    setUser(u)
    setActivity(a)
  }, [setUser])

  useEffect(() => {
    api.activity().then(setActivity).catch(() => {})
  }, [])

  const logout = async () => {
    await api.logout()
    onLogout('Sessão terminada com sucesso.')
  }

  return (
    <div className="grid">
      <section className="card">
        <div className="row between">
          <h2>Olá, {user.username} 👋</h2>
          <button className="secondary" onClick={logout}>Terminar sessão</button>
        </div>
        <dl className="info">
          <dt>ID</dt><dd>{user.id}</dd>
          <dt>Email</dt><dd>{user.email}</dd>
          <dt>Conta criada</dt><dd>{fmtDate(user.created_at)}</dd>
          <dt>2FA</dt>
          <dd><span className={`badge ${user.totp_enabled ? 'on' : 'off'}`}>{user.totp_enabled ? 'Ativo' : 'Inativo'}</span></dd>
        </dl>
      </section>

      <TwoFactor user={user} onChange={reload} />
      <ChangePassword onDone={() => onLogout('Password alterada. Todas as sessões foram terminadas — entra com a nova password.')} />
      <TokenInspector />

      <section className="card wide">
        <div className="row between">
          <h3>Atividade recente (audit_log)</h3>
          <button className="ghost" onClick={reload}>Atualizar</button>
        </div>
        <ul className="activity">
          {activity.map((a, i) => (
            <li key={i} className={a.event.includes('fail') || a.event.includes('locked') || a.event.includes('reuse') ? 'bad' : ''}>
              <span>{EVENT_LABELS[a.event] ?? a.event}</span>
              <small>{fmtDate(a.created_at)} · {a.ip ?? '—'}</small>
            </li>
          ))}
          {activity.length === 0 && <li>Sem eventos.</li>}
        </ul>
      </section>
    </div>
  )
}

function TwoFactor({ user, onChange }) {
  const [setup, setSetup] = useState(null)
  const [code, setCode] = useState('')
  const [msg, setMsg] = useState(null)
  const [error, setError] = useState(null)
  const [busy, setBusy] = useState(false)

  const run = async (fn) => {
    setError(null)
    setMsg(null)
    setBusy(true)
    try {
      await fn()
    } catch (e) {
      setError(e.message)
    } finally {
      setBusy(false)
    }
  }

  const start = () => run(async () => setSetup(await api.totpSetup()))
  const enable = (e) => {
    e.preventDefault()
    run(async () => {
      await api.totpEnable(code)
      setSetup(null)
      setCode('')
      setMsg('2FA ativado! A partir de agora o login pede o código.')
      await onChange()
    })
  }
  const disable = (e) => {
    e.preventDefault()
    run(async () => {
      await api.totpDisable(code)
      setCode('')
      setMsg('2FA desativado.')
      await onChange()
    })
  }

  const codeField = (
    <Field label="Código de 6 dígitos" value={code} inputMode="numeric" autoComplete="one-time-code"
      placeholder="123456" required
      onChange={(e) => setCode(e.target.value.replace(/\D/g, '').slice(0, 6))} />
  )

  return (
    <section className="card">
      <h3>Autenticação de dois fatores</h3>
      <Alert type="success">{msg}</Alert>
      <Alert>{error}</Alert>

      {user.totp_enabled ? (
        <form onSubmit={disable}>
          <p className="muted">O 2FA está ativo. Para o desativar, introduz um código atual.</p>
          {codeField}
          <button className="danger" disabled={busy || code.length !== 6}>Desativar 2FA</button>
        </form>
      ) : setup ? (
        <form onSubmit={enable}>
          <p className="muted">
            Lê o QR code com o Google Authenticator, Authy ou Microsoft Authenticator e introduz o código gerado.
          </p>
          <img className="qr" src={setup.qr_code} alt="QR code TOTP" />
          <p className="secret">Chave manual: <code>{setup.secret}</code></p>
          {codeField}
          <button className="primary" disabled={busy || code.length !== 6}>Ativar 2FA</button>
        </form>
      ) : (
        <>
          <p className="muted">
            Protege a conta com um código TOTP (RFC 6238). O segredo é guardado cifrado com AES-256-GCM.
          </p>
          <button className="primary" onClick={start} disabled={busy}>Configurar 2FA</button>
        </>
      )}
    </section>
  )
}

function ChangePassword({ onDone }) {
  const [current, setCurrent] = useState('')
  const [next, setNext] = useState('')
  const [error, setError] = useState(null)
  const [busy, setBusy] = useState(false)

  async function submit(e) {
    e.preventDefault()
    setError(null)
    setBusy(true)
    try {
      await api.changePassword(current, next)
      await api.logout()
      onDone()
    } catch (err) {
      setError(err.message)
      setBusy(false)
    }
  }

  return (
    <form className="card" onSubmit={submit}>
      <h3>Alterar password</h3>
      <Alert>{error}</Alert>
      <PasswordField label="Password atual" value={current} onChange={(e) => setCurrent(e.target.value)}
        autoComplete="current-password" required />
      <PasswordField label="Nova password" value={next} onChange={(e) => setNext(e.target.value)}
        autoComplete="new-password" maxLength={128} required />
      {next && <PasswordRules password={next} />}
      <button className="primary" disabled={busy || !passwordIsStrong(next)}>Alterar password</button>
    </form>
  )
}

/** Mostra o conteúdo (não secreto) do JWT atual — útil para perceber a estrutura do token. */
function TokenInspector() {
  const [open, setOpen] = useState(false)
  const token = getAccessToken()
  if (!token) return null
  const [h, p, s] = token.split('.')
  const decode = (part) => {
    const json = atob(part.replace(/-/g, '+').replace(/_/g, '/'))
    return JSON.stringify(JSON.parse(json), null, 2)
  }
  const payload = JSON.parse(decode(p))

  return (
    <section className="card">
      <div className="row between">
        <h3>Access token (JWT)</h3>
        <button className="ghost" onClick={() => setOpen(!open)}>{open ? 'Ocultar' : 'Inspecionar'}</button>
      </div>
      <p className="muted">
        Assinado com HMAC-SHA256. Expira às {new Date(payload.exp * 1000).toLocaleTimeString('pt-PT')} e é
        renovado automaticamente com o refresh token (rotação).
      </p>
      {open && (
        <div className="jwt">
          <label>Header</label><pre>{decode(h)}</pre>
          <label>Payload</label><pre>{decode(p)}</pre>
          <label>Assinatura (HMAC)</label><pre className="sig">{s}</pre>
        </div>
      )}
    </section>
  )
}
