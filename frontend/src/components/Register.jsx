import { useState } from 'react'
import { api } from '../api.js'
import { Alert, Field, PasswordField, PasswordRules, passwordIsStrong } from './ui.jsx'

export default function Register({ onSuccess, onGoLogin }) {
  const [form, setForm] = useState({ username: '', email: '', password: '', confirm: '' })
  const [error, setError] = useState(null)
  const [busy, setBusy] = useState(false)
  const set = (k) => (e) => setForm({ ...form, [k]: e.target.value })

  const mismatch = form.confirm && form.password !== form.confirm
  const canSubmit = passwordIsStrong(form.password) && form.password === form.confirm && !busy

  async function submit(e) {
    e.preventDefault()
    setError(null)
    setBusy(true)
    try {
      const user = await api.register(form.username.trim(), form.email.trim(), form.password)
      onSuccess(user)
    } catch (err) {
      setError(err.message)
    } finally {
      setBusy(false)
    }
  }

  return (
    <form className="card" onSubmit={submit}>
      <h2>Criar conta</h2>
      <Alert>{error}</Alert>

      <Field label="Username" value={form.username} onChange={set('username')}
        autoComplete="username" pattern="[A-Za-z0-9_.\-]{3,32}"
        hint="3-32 caracteres: letras, dígitos, _ . -" required autoFocus />
      <Field label="Email" type="email" value={form.email} onChange={set('email')} autoComplete="email" required />
      <PasswordField label="Password" value={form.password} onChange={set('password')}
        autoComplete="new-password" maxLength={128} required />
      <PasswordRules password={form.password} />
      <PasswordField label="Confirmar password" value={form.confirm} onChange={set('confirm')}
        autoComplete="new-password" maxLength={128} required />
      {mismatch && <Alert>As passwords não coincidem.</Alert>}

      <button className="primary" disabled={!canSubmit}>{busy ? 'A criar…' : 'Criar conta'}</button>
      <p className="switch">
        Já tens conta?{' '}
        <button type="button" className="link" onClick={onGoLogin}>Entrar</button>
      </p>
    </form>
  )
}
