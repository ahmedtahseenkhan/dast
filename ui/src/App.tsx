import { useState } from 'react'
import { NavLink, Route, Routes, useLocation } from 'react-router-dom'
import { getToken, setToken } from './api'
import { Icon } from './ui'
import { Overview } from './views/Overview'
import { NewScan } from './views/NewScan'
import { Scans } from './views/Scans'
import { ScanDetail } from './views/ScanDetail'
import { Issues } from './views/Issues'

const TITLES: Record<string, string> = {
  '/': 'Overview',
  '/new': 'New scan',
  '/scans': 'Scans',
  '/issues': 'Issues',
}

function TokenControl() {
  const [open, setOpen] = useState(false)
  const [value, setValue] = useState(getToken())
  const set = getToken().length > 0
  return (
    <div style={{ position: 'relative' }}>
      <button className="icon" title="API token" onClick={() => setOpen((o) => !o)}>
        <span className="dot" style={{ background: set ? 'var(--ok)' : 'var(--ink-3)' }} /> token
      </button>
      {open && (
        <div
          style={{
            position: 'absolute', right: 0, top: 40, width: 300, zIndex: 20,
            background: 'var(--panel)', border: '1px solid var(--line)', borderRadius: 10,
            boxShadow: 'var(--shadow-lg)', padding: 14,
          }}
        >
          <label className="fld">API token (only if auth is enabled)</label>
          <input
            type="password" value={value} placeholder="dast_…"
            onChange={(e) => setValue(e.target.value)}
          />
          <button style={{ marginTop: 10, width: '100%' }} onClick={() => { setToken(value); setOpen(false) }}>
            Save token
          </button>
        </div>
      )}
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
  const title = TITLES[loc.pathname] ?? (loc.pathname.startsWith('/scans/') ? 'Scan detail' : 'DAST')
  return (
    <div className="app">
      <aside className="sidebar">
        <div className="brand">
          <span className="logo"><Icon.scan /></span>
          <div><b>Sentinel DAST</b><span>web app scanner</span></div>
        </div>
        <nav className="nav">
          <NavLink to="/" end><Icon.overview /> Overview</NavLink>
          <NavLink to="/new"><Icon.scan /> New scan</NavLink>
          <NavLink to="/scans"><Icon.list /> Scans</NavLink>
          <NavLink to="/issues"><Icon.bug /> Issues</NavLink>
        </nav>
        <div className="spacer" />
        <div className="foot">Authorized security testing only.</div>
      </aside>

      <div className="main">
        <header className="topbar">
          <h1>{title}</h1>
          <div className="grow" />
          <NavLink to="/new"><button className="sm"><Icon.scan /> New scan</button></NavLink>
          <ThemeToggle />
          <TokenControl />
        </header>
        <div className="content">
          <Routes>
            <Route path="/" element={<Overview />} />
            <Route path="/new" element={<NewScan />} />
            <Route path="/scans" element={<Scans />} />
            <Route path="/scans/:id" element={<ScanDetail />} />
            <Route path="/issues" element={<Issues />} />
          </Routes>
        </div>
      </div>
    </div>
  )
}
