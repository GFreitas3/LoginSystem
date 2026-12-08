import { useState } from 'react'
import { api } from '../api.js'
import { Alert, Field, PasswordField } from './ui.jsx'

export default function Login({ notice, onSuccess, onGoRegister }) {
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [totp, setTotp] = useState('')
  const [needsTotp, setNeedsTotp] = useState(false)
  const [error, setError] = useState(null)
  const [busy, setBusy] = useState(false)

  async function submit(e) {
    e.preventDefault()
    setError(null)
    setBusy(true)
    try {
      await api.login(username.trim(), password, needsTotp ? totp : undefined)
      await onSuccess()
    } catch (err) {
      if (err.status === 401 && err.headers?.get('X-MFA-Required') === 'totp') {
        setNeedsTotp(true)
        setError(null)
      } else {
        setError(err.message)
        if (needsTotp) setTotp('')
      }
    } finally {
      setBusy(false)
    }
  }

  return (
    <form className="card" onSubmit={submit}>
      <h2>Entrar</h2>
      <Alert type="success">{notice}</Alert>
      <Alert>{error}</Alert>

      <Field
        label="Username ou email"
        value={username}
        onChange={(e) => setUsername(e.target.value)}
        autoComplete="username"
        required
        autoFocus
        disabled={needsTotp}
      />
      <PasswordField
        label="Password"
        value={password}
        onChange={(e) => setPassword(e.target.value)}
        autoComplete="current-password"
        required
        disabled={needsTotp}
      />

      {needsTotp && (
        <>
          <Alert type="info">Esta conta tem 2FA ativo. Introduz o código da tua app autenticadora.</Alert>
          <Field
            label="Código 2FA (6 dígitos)"
            value={totp}
            onChange={(e) => setTotp(e.target.value.replace(/\D/g, '').slice(0, 6))}
            inputMode="numeric"
            autoComplete="one-time-code"
            placeholder="123456"
            required
            autoFocus
          />
        </>
      )}

      <button className="primary" disabled={busy}>
        {busy ? 'A verificar…' : needsTotp ? 'Confirmar código' : 'Entrar'}
      </button>

      {needsTotp ? (
        <button type="button" className="link" onClick={() => { setNeedsTotp(false); setTotp('') }}>
          ← Voltar
        </button>
      ) : (
        <p className="switch">
          Não tens conta?{' '}
          <button type="button" className="link" onClick={onGoRegister}>Criar conta</button>
        </p>
      )}
    </form>
  )
}
