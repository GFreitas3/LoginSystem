import { useEffect, useState } from 'react'
import { api, hasSession } from './api.js'
import Login from './components/Login.jsx'
import Register from './components/Register.jsx'
import Dashboard from './components/Dashboard.jsx'

export default function App() {
  const [view, setView] = useState('loading') // loading | login | register | dashboard
  const [user, setUser] = useState(null)
  const [notice, setNotice] = useState(null)

  // Ao abrir a página, tenta retomar a sessão com o refresh token
  useEffect(() => {
    if (!hasSession()) return setView('login')
    api
      .me()
      .then((u) => {
        setUser(u)
        setView('dashboard')
      })
      .catch(() => setView('login'))
  }, [])

  const goLogin = (msg) => {
    setUser(null)
    setNotice(msg ?? null)
    setView('login')
  }

  const onLoggedIn = async () => {
    setUser(await api.me())
    setNotice(null)
    setView('dashboard')
  }

  return (
    <div className="page">
      <header className="brand">
        <div>
          <h1>Sistema de Comunicação Segura</h1>
        </div>
      </header>

      {view === 'loading' && <div className="card center">A carregar…</div>}
      {view === 'login' && (
        <Login notice={notice} onSuccess={onLoggedIn} onGoRegister={() => { setNotice(null); setView('register') }} />
      )}
      {view === 'register' && (
        <Register onSuccess={(u) => goLogin(`Conta "${u.username}" criada. Já podes entrar.`)} onGoLogin={() => goLogin()} />
      )}
      {view === 'dashboard' && user && (
        <Dashboard user={user} setUser={setUser} onLogout={goLogin} />
      )}
    </div>
  )
}
