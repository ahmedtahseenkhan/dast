import { useEffect, useRef, useState } from 'react'
import { Link, Navigate, NavLink, Route, Routes, useLocation } from 'react-router-dom'
import {
  api, AUTH_EVENT, getExpiresAt, getRole, getUsername, hasRole, isAuthed, isMfaEnrollmentRequired, logout,
  MFA_ENROLL_EVENT, setMfaEnrollmentRequired, signOut, type LicenseStatus,
} from './api'
import { Icon } from './ui'
import { Account } from './views/Account'
import { Admin } from './views/Admin'
import { Login } from './views/Login'
import { MfaEnrollScreen } from './views/MfaEnroll'
import { Overview } from './views/Overview'
import { NewScan } from './views/NewScan'
import { MobileScan } from './views/MobileScan'
import { Scans } from './views/Scans'
import { ScanDetail } from './views/ScanDetail'
import { Issues } from './views/Issues'
import { Organization } from './views/Organization'
import { Schedules } from './views/Schedules'
import { Policies } from './views/Policies'
import { Discovery } from './views/Discovery'
import { SignInProfiles } from './views/SignInProfiles'
import { Targets } from './views/Targets'
import { Technologies } from './views/Technologies'
import { GroupScans } from './views/GroupScans'

const TITLES: Record<string, string> = {
  '/': 'Overview',
  '/new': 'New scan',
  '/mobile': 'Mobile app scan',
  '/scans': 'Scans',
  '/targets': 'Targets',
  '/technologies': 'Technologies',
  '/groups': 'Group scans',
  '/issues': 'Issues',
  '/schedules': 'Schedules',
  '/policies': 'Scan policies',
  '/discovery': 'Discovery',
  '/sign-in-profiles': 'Sign-in profiles',
  '/org': 'Organization',
  '/admin': 'Administration',
  '/account': 'Account',
}

function UserMenu() {
  const name = getUsername() || 'account'
  const role = getRole()
  const [open, setOpen] = useState(false)
  const [busy, setBusy] = useState(false)
  const wrap = useRef<HTMLDivElement>(null)
  const btn = useRef<HTMLButtonElement>(null)
  const loc = useLocation()
  useEffect(() => { setOpen(false) }, [loc.pathname])
  useEffect(() => {
    if (!open) return
    const onDown = (e: MouseEvent) => { if (!wrap.current?.contains(e.target as Node)) setOpen(false) }
    const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') { setOpen(false); btn.current?.focus() } }
    document.addEventListener('mousedown', onDown)
    document.addEventListener('keydown', onKey)
    return () => { document.removeEventListener('mousedown', onDown); document.removeEventListener('keydown', onKey) }
  }, [open])
  return (
    <div className="usermenu" ref={wrap}>
      <button ref={btn} type="button" className="usermenu-btn" aria-haspopup="true" aria-expanded={open}
        aria-controls="usermenu-pop" onClick={() => setOpen(!open)}>
        {name} <span aria-hidden="true">▾</span>
      </button>
      {open && (
        <div className="usermenu-pop" id="usermenu-pop">
          <div className="who"><b>{name}</b>{role || 'signed in'}</div>
          <Link to="/account">Account</Link>
          <button type="button" disabled={busy} onClick={async () => { setBusy(true); await signOut() }}>
            {busy ? 'Signing out…' : 'Sign out'}
          </button>
        </div>
      )}
    </div>
  )
}

/** Sign out locally the moment the stored session's expires_at passes. */
function useSessionExpiry(authed: boolean, tick: number) {
  useEffect(() => {
    if (!authed) return
    const at = getExpiresAt()
    if (at === null) return
    const expire = () => logout('expired')
    const ms = at - Date.now()
    if (ms <= 0) { expire(); return }
    // setTimeout overflows past ~24.8 days; re-check daily instead.
    const t = window.setTimeout(() => {
      if ((getExpiresAt() ?? Infinity) <= Date.now()) expire()
      else window.dispatchEvent(new Event(AUTH_EVENT))
    }, Math.min(ms + 250, 86_400_000))
    return () => window.clearTimeout(t)
  }, [authed, tick])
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
  const [enroll, setEnroll] = useState(isMfaEnrollmentRequired())
  // Bumped on every auth change so the expiry timer re-arms for a new session.
  const [authTick, setAuthTick] = useState(0)
  useEffect(() => {
    const sync = () => { setAuthed(isAuthed()); setEnroll(isMfaEnrollmentRequired()); setAuthTick((n) => n + 1) }
    const syncEnroll = () => setEnroll(isMfaEnrollmentRequired())
    window.addEventListener(AUTH_EVENT, sync)
    window.addEventListener(MFA_ENROLL_EVENT, syncEnroll)
    window.addEventListener('storage', sync) // reflect login/logout across tabs
    return () => {
      window.removeEventListener(AUTH_EVENT, sync)
      window.removeEventListener(MFA_ENROLL_EVENT, syncEnroll)
      window.removeEventListener('storage', sync)
    }
  }, [])
  useSessionExpiry(authed, authTick)

  // A session restored from storage may have been narrowed to MFA enrollment (or
  // released from it in another tab): ask the server once per session.
  useEffect(() => {
    if (!authed) return
    let alive = true
    api.me()
      .then((me) => { if (alive && me.mfa_enrollment_required !== isMfaEnrollmentRequired()) setMfaEnrollmentRequired(me.mfa_enrollment_required) })
      .catch(() => { /* 401 already signs out; anything else leaves the flag as is */ })
    return () => { alive = false }
  }, [authed, authTick])

  // Already signed in when an SSO redirect lands: drop the fragment rather than leave
  // a single-use code in the address bar and history.
  if (authed && /(^#|&)sso_(code|error)=/.test(window.location.hash))
    window.history.replaceState(window.history.state, '', window.location.pathname + window.location.search)

  if (!authed) return <Login />
  if (enroll) return <MfaEnrollScreen />

  const title = TITLES[loc.pathname] ?? (loc.pathname.startsWith('/scans/') ? 'Scan detail' : 'NovaScan')
  return (
    <div className="app">
      <aside className="sidebar">
        <div className="brand">
          <span className="logo"><Icon.scan /></span>
          <div><b>NovaScan</b><span>Web &amp; API scanner</span></div>
        </div>
        <nav className="nav" aria-label="Main">
          <NavLink to="/" end><Icon.overview /> Overview</NavLink>
          <NavLink to="/issues"><Icon.bug /> Issues</NavLink>
          <NavLink to="/scans"><Icon.list /> Scans</NavLink>
          {hasRole('operator') && (
            <>
              <div className="nav-group" aria-hidden="true">Scan</div>
              <NavLink to="/new"><Icon.scan /> New scan</NavLink>
              <NavLink to="/mobile"><Icon.phone /> Mobile app scan</NavLink>
            </>
          )}
          <div className="nav-group" aria-hidden="true">Manage</div>
          <NavLink to="/targets"><Icon.target /> Targets</NavLink>
          <NavLink to="/technologies"><Icon.stack /> Technologies</NavLink>
          <NavLink to="/discovery"><Icon.target /> Discovery</NavLink>
          <NavLink to="/schedules"><Icon.clock /> Schedules</NavLink>
          <NavLink to="/policies"><Icon.sliders /> Scan policies</NavLink>
          <NavLink to="/sign-in-profiles"><Icon.key /> Sign-in profiles</NavLink>
          {hasRole('operator') && <NavLink to="/org"><Icon.org /> Organization</NavLink>}
          {hasRole('admin') && <NavLink to="/admin"><Icon.sliders /> Administration</NavLink>}
        </nav>
        <div className="spacer" />
        <div className="foot">Authorized security testing only.</div>
      </aside>

      <div className="main">
        <LicenseBanner />
        <header className="topbar">
          <h1>{title}</h1>
          <div className="grow" />
          {/* Not on the form itself: a button to the page you are on is noise. */}
          {hasRole('operator') && loc.pathname !== '/new' && <NavLink to="/new"><button className="sm"><Icon.scan /> New scan</button></NavLink>}
          <ThemeToggle />
          <UserMenu />
        </header>
        <div className="content">
          <Routes>
            <Route path="/" element={<Overview />} />
            <Route path="/new" element={hasRole('operator') ? <NewScan /> : <Navigate to="/" replace />} />
            <Route path="/mobile" element={hasRole('operator') ? <MobileScan /> : <Navigate to="/" replace />} />
            <Route path="/scans" element={<Scans />} />
            {/* The intuitive URL for the form. Without this it matched /scans/:id and
                showed "scan not found". */}
            <Route path="/scans/new" element={<Navigate to="/new" replace />} />
            <Route path="/scans/:id" element={<ScanDetail />} />
            <Route path="/issues" element={<Issues />} />
            <Route path="/schedules" element={<Schedules />} />
            <Route path="/policies" element={<Policies />} />
            <Route path="/discovery" element={<Discovery />} />
            <Route path="/sign-in-profiles" element={<SignInProfiles />} />
            <Route path="/targets" element={<Targets />} />
            <Route path="/technologies" element={<Technologies />} />
            <Route path="/groups" element={<GroupScans />} />
            <Route path="/org" element={hasRole('operator') ? <Organization /> : <Navigate to="/" replace />} />
            <Route path="/admin" element={hasRole('admin') ? <Admin /> : <Navigate to="/" replace />} />
            <Route path="/account" element={<Account />} />
          </Routes>
        </div>
      </div>
    </div>
  )
}
