import { type FormEvent, useState } from 'react'
import { api } from '../api'
import { Icon, Notice } from '../ui'

export function Login() {
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [err, setErr] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  async function submit(e: FormEvent) {
    e.preventDefault()
    setErr(null)
    setBusy(true)
    try {
      await api.login(username, password) // fires AUTH_EVENT → App re-renders
    } catch (e2) {
      setErr(String(e2 instanceof Error ? e2.message : e2))
    } finally {
      setBusy(false)
    }
  }

  return (
    <div className="login-screen">
      <form className="login-card" onSubmit={submit}>
        <div className="login-brand">
          <span className="logo"><Icon.scan /></span>
          <div><b>NovaScan</b><span>web application scanner</span></div>
        </div>
        <h2>Sign in</h2>
        <p className="muted" style={{ marginTop: 0 }}>Enter your credentials to access the console.</p>
        <Notice error={err} />
        <label className="fld">Username</label>
        <input type="text" autoFocus autoComplete="username" value={username}
          onChange={(e) => setUsername(e.target.value)} placeholder="admin" />
        <label className="fld">Password</label>
        <input type="password" autoComplete="current-password" value={password}
          onChange={(e) => setPassword(e.target.value)} placeholder="••••••••" />
        <button type="submit" disabled={busy || !username || !password} style={{ marginTop: 16, width: '100%' }}>
          {busy ? <><span className="spinner" /> Signing in…</> : 'Sign in'}
        </button>
        <p className="login-foot">Authorized security testing only.</p>
      </form>
    </div>
  )
}
