import { type ChangeEvent, useState } from 'react'
import { useLocation, useNavigate } from 'react-router-dom'
import { api } from '../api'
import type { LoginConfig, ScanPrefill } from '../types'
import { Card, Icon, Notice } from '../ui'

const LOCAL = /^https?:\/\/(localhost|127\.0\.0\.1)(:|\/|$)/i

export function NewScan() {
  const nav = useNavigate()
  const pre = (useLocation().state as { prefill?: ScanPrefill } | null)?.prefill
  const [url, setUrl] = useState(pre?.url ?? '')
  const [authBy, setAuthBy] = useState('')
  const [confirm, setConfirm] = useState(false)
  const [depth, setDepth] = useState(pre?.depth ?? 2)
  const [pages, setPages] = useState(pre?.pages ?? 50)
  const [active, setActive] = useState(pre?.active ?? true)
  const [dynamic, setDynamic] = useState(pre?.dynamic ?? false)

  const [useLogin, setUseLogin] = useState(false)
  const [authMode, setAuthMode] = useState<'form' | 'cookie'>('form')
  const [sessionCookie, setSessionCookie] = useState('')
  const [login, setLogin] = useState<LoginConfig>({
    login_url: '', username_field: 'username', password_field: 'password',
    username: '', password: '', csrf_field: '', cookies: {}, verify_url: '', success_contains: '',
  })
  const [cookiesStr, setCookiesStr] = useState('')
  const [extraStr, setExtraStr] = useState('')

  const [err, setErr] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  function parseKv(s: string): Record<string, string> {
    const out: Record<string, string> = {}
    s.split(/[,\n]/).map((p) => p.trim()).filter(Boolean).forEach((p) => {
      const i = p.indexOf('=')
      if (i > 0) out[p.slice(0, i).trim()] = p.slice(i + 1).trim()
    })
    return out
  }

  async function start() {
    setErr(null)
    if (!/^https?:\/\//i.test(url.trim())) { setErr('Enter a full URL, e.g. https://example.com'); return }
    if (!confirm) { setErr('You must confirm you are authorized to test this target.'); return }
    if (!authBy.trim()) { setErr('Enter who is authorizing this scan.'); return }
    setBusy(true)
    try {
      const body = {
        target_url: url.trim(), authorized_by: authBy.trim(), confirm,
        max_depth: depth, max_pages: pages, active, dynamic,
        login: !useLogin
          ? null
          : authMode === 'cookie'
            ? {
                ...login, login_url: '', username: '', password: '',
                session_cookie: sessionCookie.trim(),
                verify_url: login.verify_url || null,
                success_contains: login.success_contains || null,
              }
            : {
                ...login,
                csrf_field: login.csrf_field || null,
                verify_url: login.verify_url || null,
                success_contains: login.success_contains || null,
                cookies: parseKv(cookiesStr),
                extra_fields: parseKv(extraStr),
              },
      }
      const scan = await api.quickscan(body)
      nav(`/scans/${scan.id}`)
    } catch (e) {
      setErr(String(e instanceof Error ? e.message : e))
    } finally {
      setBusy(false)
    }
  }

  const set = (k: keyof LoginConfig) => (e: ChangeEvent<HTMLInputElement>) =>
    setLogin({ ...login, [k]: e.target.value })

  return (
    <>
      <div className="page-head">
        <h2>{pre ? 'Edit & re-run' : 'New scan'}</h2>
        <p>{pre
          ? 'Pre-filled from a previous scan. Adjust anything (add a login, change depth), then start.'
          : 'Paste a target URL — scope and authorization are derived automatically. Active checks send real payloads, so only scan systems you own or are permitted to test.'}</p>
      </div>

      <div className="grid" style={{ maxWidth: 720 }}>
        <Card title="Target">
          <label className="fld">Target URL</label>
          <input type="text" value={url} placeholder="https://staging.example.com/"
            onChange={(e) => setUrl(e.target.value)} />
          {LOCAL.test(url.trim()) && (
            <p className="hint">Running in Docker: <code>localhost</code> is mapped to your
              machine automatically, so this reaches a service on your host.</p>
          )}

          <div className="row" style={{ marginTop: 14 }}>
            <div>
              <label className="fld">Crawl depth</label>
              <input type="number" min={0} max={10} value={depth}
                onChange={(e) => setDepth(Number(e.target.value))} />
            </div>
            <div>
              <label className="fld">Max pages</label>
              <input type="number" min={1} max={2000} value={pages}
                onChange={(e) => setPages(Number(e.target.value))} />
            </div>
            <div>
              <label className="fld">Checks</label>
              <label className="check" style={{ height: 38 }}>
                <input type="checkbox" checked={active} onChange={(e) => setActive(e.target.checked)} />
                Active (send payloads)
              </label>
            </div>
            <div>
              <label className="fld">Rendering</label>
              <label className="check" style={{ height: 38 }}>
                <input type="checkbox" checked={dynamic} onChange={(e) => setDynamic(e.target.checked)} />
                JS / SPA (browser)
              </label>
            </div>
          </div>
        </Card>

        <Card title="Authorization">
          <label className="fld">Authorized by</label>
          <input type="text" value={authBy} placeholder="you@example.com"
            onChange={(e) => setAuthBy(e.target.value)} />
          <label className="check" style={{ marginTop: 12 }}>
            <input type="checkbox" checked={confirm} onChange={(e) => setConfirm(e.target.checked)} />
            I confirm I am authorized to security-test this target.
          </label>
        </Card>

        <Card title={<label className="check" style={{ margin: 0, fontWeight: 600 }}>
          <input type="checkbox" checked={useLogin} onChange={(e) => setUseLogin(e.target.checked)} />
          Authenticated scan (log in first)
        </label>}>
          {!useLogin ? (
            <p className="muted" style={{ margin: 0 }}>
              Enable to scan pages behind a login. Handles CSRF tokens and session cookies.
            </p>
          ) : (
            <>
              <div className="seg" style={{ marginBottom: 14 }}>
                <button type="button" className={authMode === 'form' ? 'on' : ''}
                  onClick={() => setAuthMode('form')}>Username &amp; password</button>
                <button type="button" className={authMode === 'cookie' ? 'on' : ''}
                  onClick={() => setAuthMode('cookie')}>Session cookie (OTP / 2FA / SSO)</button>
              </div>

              {authMode === 'cookie' ? (
                <>
                  <p className="muted" style={{ marginTop: 0 }}>
                    Log in on your site in the browser, open DevTools → Application → Cookies,
                    copy the cookie(s), and paste the whole <code>name=value; name2=value2</code>
                    {' '}string. The scanner reuses that session — the only way to get past OTP/2FA/SSO.
                  </p>
                  <label className="fld">Session cookie header</label>
                  <textarea rows={3} value={sessionCookie}
                    placeholder="laravel_session=eyJ…; XSRF-TOKEN=…"
                    style={{ fontFamily: 'ui-monospace, monospace', fontSize: 12 }}
                    onChange={(e) => setSessionCookie(e.target.value)} />
                  <div className="row" style={{ marginTop: 12 }}>
                    <div><label className="fld">Verify URL (a page that needs login)</label>
                      <input type="text" value={login.verify_url || ''} placeholder="https://…/dashboard"
                        onChange={set('verify_url')} /></div>
                    <div><label className="fld">Success text on that page</label>
                      <input type="text" value={login.success_contains || ''} placeholder="Logout / your name"
                        onChange={set('success_contains')} /></div>
                  </div>
                </>
              ) : (
                <>
              <label className="fld">Login URL</label>
              <input type="text" value={login.login_url} placeholder="https://…/login"
                onChange={set('login_url')} />
              <div className="row" style={{ marginTop: 12 }}>
                <div><label className="fld">Username</label>
                  <input type="text" value={login.username} onChange={set('username')} /></div>
                <div><label className="fld">Password</label>
                  <input type="password" value={login.password} onChange={set('password')} /></div>
              </div>
              <div className="row" style={{ marginTop: 12 }}>
                <div><label className="fld">Username field name</label>
                  <input type="text" value={login.username_field} onChange={set('username_field')} /></div>
                <div><label className="fld">Password field name</label>
                  <input type="text" value={login.password_field} onChange={set('password_field')} /></div>
              </div>
              <details className="adv" style={{ marginTop: 12 }}>
                <summary>Advanced (CSRF token, cookies, verification)</summary>
                <div className="row" style={{ marginTop: 10 }}>
                  <div><label className="fld">CSRF field name</label>
                    <input type="text" value={login.csrf_field || ''} placeholder="user_token" onChange={set('csrf_field')} /></div>
                  <div><label className="fld">Verify URL (protected page)</label>
                    <input type="text" value={login.verify_url || ''} placeholder="https://…/dashboard" onChange={set('verify_url')} /></div>
                </div>
                <label className="fld">Success text (on the verify page)</label>
                <input type="text" value={login.success_contains || ''} placeholder="Logout" onChange={set('success_contains')} />
                <label className="fld">Pre-login cookies (name=value, comma-sep)</label>
                <input type="text" value={cookiesStr} placeholder="security=low" onChange={(e) => setCookiesStr(e.target.value)} />
                <label className="fld">Extra form fields (name=value, comma-sep)</label>
                <input type="text" value={extraStr} placeholder="Login=Login" onChange={(e) => setExtraStr(e.target.value)} />
              </details>
                </>
              )}
            </>
          )}
        </Card>

        <Notice error={err} />
        <div>
          <button onClick={start} disabled={busy}>
            {busy ? <><span className="spinner" /> Starting…</> : <><Icon.scan /> Start scan</>}
          </button>
        </div>
      </div>
    </>
  )
}
