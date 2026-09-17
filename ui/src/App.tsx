import { useEffect, useState } from 'react'
import { Navigate, NavLink, Route, Routes, useLocation } from 'react-router-dom'
import { api, AUTH_EVENT, getUsername, hasRole, isAuthed, logout, type LicenseStatus } from './api'
import { Icon } from './ui'
import { Admin } from './views/Admin'
import { Login } from './views/Login'
import { Overview } from './views/Overview'
import { NewScan } from './views/NewScan'
import { Scans } from './views/Scans'
import { ScanDetail } from './views/ScanDetail'
import { Issues } from './views/Issues'
import { Organization } from './views/Organization'
import { Schedules } from './views/Schedules'

const TITLES: Record<string, string> = {
  '/': 'Overview',
  '/new': 'New scan',
  '/scans': 'Scans',
  '/issues': 'Issues',
  '/schedules': 'Schedules',
  '/org': 'Organization',
  '/admin': 'Administration',
}

function UserMenu() {
  const name = getUsername() || 'account'
  return (
    <div style={{ position: 'relative', display: 'inline-flex', alignItems: 'center', gap: 8 }}>
      <span className="muted" style={{ fontSize: 13 }}>{name}</span>
      <button className="icon sm" title="Sign out" onClick={() => logout()}>Sign out</button>
    </div>
  )
}

function LicenseBanner() {
  const [lic, setLic] = useState<LicenseStatus | null>(null)
  useEffect(() => {
    let alive = true
    api.license().then((l) => alive && setLic(l)).catch(() => {})
    return () => { alive = false }
  }, [])
  // Nothing to show when licensing is off or the license is healthy.
  if (!lic || !lic.enforced) return null
  if (lic.ok && !lic.expiring_soon) return null

  const expired = !lic.ok
  const days = lic.days_remaining ?? 0
  const msg = expired
    ? `License expired — scanning is disabled. Contact your vendor for a renewed license.`
    : `License expires in ${days < 1 ? 'less than a day' : `${Math.ceil(days)} day(s)`} — renew to avoid interruption.`
  return (
    <div
      role="alert"
      style={{
        padding: '8px 16px', fontSize: 13, fontWeight: 500, textAlign: 'center',
        color: '#fff', background: expired ? '#b42318' : '#b54708',
      }}
    >
      {msg}
    </div>
  )
}

function ThemeToggle() {
  const [t, setT] = useState(document.documentElement.getAttribute('data-theme') || '')
  const toggle = () => {
    const next = t === 'light' ? 'dark' : 'light'
    document.documentElement.setAttribute('data-theme', next)
    localStorage.setItem('dast_theme', next)
    setT(next)
  }
  return <button className="icon" title="Toggle theme" onClick={toggle}><Icon.moon /></button>
}

export default function App() {
  const loc = useLocation()
  const [authed, setAuthed] = useState(isAuthed())
  useEffect(() => {
    const sync = () => setAuthed(isAuthed())
    window.addEventListener(AUTH_EVENT, sync)
    window.addEventListener('storage', sync) // reflect login/logout across tabs
    return () => {
      window.removeEventListener(AUTH_EVENT, sync)
      window.removeEventListener('storage', sync)
    }
  }, [])

  if (!authed) return <Login />

  const title = TITLES[loc.pathname] ?? (loc.pathname.startsWith('/scans/') ? 'Scan detail' : 'NovaScan')
  return (
    <div className="app">
      <aside className="sidebar">
        <div className="brand">
          <span className="logo"><Icon.scan /></span>
          <div><b>NovaScan</b><span>web app scanner</span></div>
        </div>
        <nav className="nav">
          <NavLink to="/" end><Icon.overview /> Overview</NavLink>
          {hasRole('operator') && <NavLink to="/new"><Icon.scan /> New scan</NavLink>}
          <NavLink to="/scans"><Icon.list /> Scans</NavLink>
          <NavLink to="/issues"><Icon.bug /> Issues</NavLink>
          <NavLink to="/schedules"><Icon.clock /> Schedules</NavLink>
          {hasRole('operator') && <NavLink to="/org"><Icon.org /> Organization</NavLink>}
          {hasRole('admin') && <NavLink to="/admin"><Icon.report /> Administration</NavLink>}
        </nav>
        <div className="spacer" />
        <div className="foot">Authorized security testing only.</div>
      </aside>

      <div className="main">
        <LicenseBanner />
        <header className="topbar">
          <h1>{title}</h1>
          <div className="grow" />
          {hasRole('operator') && <NavLink to="/new"><button className="sm"><Icon.scan /> New scan</button></NavLink>}
          <ThemeToggle />
          <UserMenu />
        </header>
        <div className="content">
          <Routes>
            <Route path="/" element={<Overview />} />
            <Route path="/new" element={hasRole('operator') ? <NewScan /> : <Navigate to="/" replace />} />
            <Route path="/scans" element={<Scans />} />
            {/* The intuitive URL for the form. Without this it matched /scans/:id and
                showed "scan not found". */}
            <Route path="/scans/new" element={<Navigate to="/new" replace />} />
            <Route path="/scans/:id" element={<ScanDetail />} />
            <Route path="/issues" element={<Issues />} />
            <Route path="/schedules" element={<Schedules />} />
            <Route path="/org" element={hasRole('operator') ? <Organization /> : <Navigate to="/" replace />} />
            <Route path="/admin" element={hasRole('admin') ? <Admin /> : <Navigate to="/" replace />} />
          </Routes>
        </div>
      </div>
    </div>
  )
}
