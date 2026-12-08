import { useState } from 'react'

export function Alert({ type = 'error', children }) {
  if (!children) return null
  return <div className={`alert ${type}`} role={type === 'error' ? 'alert' : 'status'}>{children}</div>
}

export function Field({ label, hint, ...props }) {
  return (
    <label className="field">
      <span>{label}</span>
      <input {...props} />
      {hint && <small>{hint}</small>}
    </label>
  )
}

export function PasswordField({ label, ...props }) {
  const [show, setShow] = useStateToggle()
  return (
    <label className="field">
      <span>{label}</span>
      <div className="pw">
        <input type={show ? 'text' : 'password'} {...props} />
        <button type="button" className="ghost" onClick={setShow} aria-label="Mostrar password">
          {show ? 'Ocultar' : 'Mostrar'}
        </button>
      </div>
    </label>
  )
}

function useStateToggle() {
  const [v, setV] = useState(false)
  return [v, () => setV((x) => !x)]
}

/** Requisitos da password (espelham a validação do backend). */
export const PASSWORD_RULES = [
  { test: (p) => p.length >= 12, label: 'Pelo menos 12 caracteres' },
  { test: (p) => /[a-z]/.test(p), label: 'Uma letra minúscula' },
  { test: (p) => /[A-Z]/.test(p), label: 'Uma letra maiúscula' },
  { test: (p) => /\d/.test(p), label: 'Um dígito' },
  { test: (p) => /[^A-Za-z0-9]/.test(p), label: 'Um símbolo' },
]

export function PasswordRules({ password }) {
  const passed = PASSWORD_RULES.filter((r) => r.test(password)).length
  return (
    <div className="rules">
      <div className="meter">
        <div className={`bar s${passed}`} />
      </div>
      <ul>
        {PASSWORD_RULES.map((r) => (
          <li key={r.label} className={r.test(password) ? 'ok' : ''}>
            {r.test(password) ? '✓' : '○'} {r.label}
          </li>
        ))}
      </ul>
    </div>
  )
}

export const passwordIsStrong = (p) => PASSWORD_RULES.every((r) => r.test(p))
