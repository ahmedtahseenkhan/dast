import { type ChangeEvent, useEffect, useState } from 'react'
import { useLocation, useNavigate } from 'react-router-dom'
import { api, hasRole } from '../api'
import type { LoginConfig, QuickScanBody, ScanPrefill, Workspace } from '../types'
import { Card, Icon, Notice } from '../ui'

const LOCAL = /^https?:\/\/(localhost|127\.0\.0\.1)(:|\/|$)/i

export function NewScan() {
  const nav = useNavigate()
  const pre = (useLocation().state as { prefill?: ScanPrefill } | null)?.prefill
  const [url, setUrl] = useState(pre?.url ?? '')
  const [authBy, setAuthBy] = useState(pre?.authorized_by ?? '')
  // Never pre-ticked: re-running against a target is a fresh authorization decision,
  // so the operator re-attests every time even when everything else is pre-filled.
  const [confirm, setConfirm] = useState(false)
  const [depth, setDepth] = useState(pre?.depth ?? 2)
  const [pages, setPages] = useState(pre?.pages ?? 50)
  const [active, setActive] = useState(pre?.active ?? true)
  const [dynamic, setDynamic] = useState(pre?.dynamic ?? false)
  const [profile, setProfile] = useState<'light' | 'deep'>(pre?.profile === 'light' ? 'light' : 'deep')
  const [browserAvailable, setBrowserAvailable] = useState<boolean | null>(null)

  // JS/SPA rendering defaults ON wherever the server can actually do it. Off by
  // default, a single-page app crawls as one page and every active check has
  // nothing to test — the scan looks finished and is empty.
  useEffect(() => {
    api.health().then((h) => {
      const ok = Boolean(h.browser_available)
      setBrowserAvailable(ok)
      if (ok && pre?.dynamic === undefined) setDynamic(true)
    }).catch(() => setBrowserAvailable(null))
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  const preLogin = pre?.login ?? null
  const [useLogin, setUseLogin] = useState(Boolean(preLogin))
  const [authMode, setAuthMode] = useState<'form' | 'cookie' | 'token' | 'digest'>(preLogin?.mode ?? 'form')
  const [sessionCookie, setSessionCookie] = useState('')
  const [headerName, setHeaderName] = useState('Authorization')
  const [headerValue, setHeaderValue] = useState('')
  const [login, setLogin] = useState<LoginConfig>({
    login_url: preLogin?.login_url ?? '',
    username_field: preLogin?.username_field ?? 'username',
    password_field: preLogin?.password_field ?? 'password',
    username: preLogin?.username ?? '',
    password: '', // secrets are never sent to the browser — re-enter it
    csrf_field: preLogin?.csrf_field ?? '',
    cookies: {},
    verify_url: preLogin?.verify_url ?? '',
    success_contains: preLogin?.success_contains ?? '',
  })
  const kvToStr = (kv?: Record<string, string> | null) =>
    Object.entries(kv ?? {}).map(([k, v]) => `${k}=${v}`).join(', ')
  const [cookiesStr, setCookiesStr] = useState(kvToStr(preLogin?.cookies))
  const [extraStr, setExtraStr] = useState(kvToStr(preLogin?.extra_fields))

  const [err, setErr] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  // Advanced: tenancy, pacing, exclusions, and the admin verification override.
  const isAdmin = hasRole('admin')
  const [workspaces, setWorkspaces] = useState<Workspace[]>([])
  const [workspaceId, setWorkspaceId] = useState(pre?.workspace_id ?? '')
  const [rateLimit, setRateLimit] = useState(pre?.rate_limit_rps != null ? String(pre.rate_limit_rps) : '')
  const [excludeText, setExcludeText] = useState((pre?.exclude_paths ?? []).join('\n'))
  const advancedPrefilled = Boolean(pre?.workspace_id || pre?.rate_limit_rps != null || pre?.exclude_paths?.length)
  const [verifyDetail, setVerifyDetail] = useState<string | null>(null)
  const [overrideVerification, setOverrideVerification] = useState(false)
  useEffect(() => {
    api.listWorkspaces().then(setWorkspaces).catch(() => setWorkspaces([]))
  }, [])
  const excludePaths = excludeText.split('\n').map((l) => l.trim()).filter(Boolean)

  function parseKv(s: string): Record<string, string> {
    const out: Record<string, string> = {}
    s.split(/[,\n]/).map((p) => p.trim()).filter(Boolean).forEach((p) => {
      const i = p.indexOf('=')
      if (i > 0) out[p.slice(0, i).trim()] = p.slice(i + 1).trim()
    })
    return out
  }

  // Pasting a bare JWT into an `Authorization` header is the most common mistake —
  // it must be sent as `Bearer <token>`. Add the scheme when it's clearly missing,
  // but never touch a custom header (X-API-Key etc.) or a value that already has one.
  function authHeader(): Record<string, string> {
    const name = headerName.trim() || 'Authorization'
    let value = headerValue.trim()
    if (name.toLowerCase() === 'authorization' && !/^(bearer|basic|token|digest)\s/i.test(value)) {
      value = `Bearer ${value}`
    }
    return { [name]: value }
  }

  async function start() {
    setErr(null)
    if (!/^https?:\/\//i.test(url.trim())) { setErr('Enter a full URL, e.g. https://example.com'); return }
    if (!confirm) { setErr('You must confirm you are authorized to test this target.'); return }
    if (!authBy.trim()) { setErr('Enter who is authorizing this scan.'); return }
    const tokenMode = useLogin && authMode === 'token'
    if (tokenMode && !headerValue.trim()) { setErr('Paste the API token to send.'); return }
    if (useLogin && authMode === 'digest' && !login.login_url.trim()) { setErr('Enter the URL that requires HTTP Digest authentication.'); return }
    let rps: number | undefined
    if (rateLimit.trim()) {
      rps = Number(rateLimit)
      if (!Number.isFinite(rps) || rps <= 0 || rps > 100) { setErr('Rate limit must be a number above 0 and at most 100 requests/second.'); return }
    }
    setBusy(true)
    try {
      const body: QuickScanBody = {
        target_url: url.trim(), authorized_by: authBy.trim(), confirm,
        max_depth: depth, max_pages: pages, active, dynamic, profile,
        auth_headers: tokenMode ? authHeader() : null,
        // Token auth needs no login step — the header alone authenticates every request.
        login: !useLogin || tokenMode
          ? null
          : authMode === 'cookie'
            ? {
                ...login, login_url: '', username: '', password: '',
                session_cookie: sessionCookie.trim(),
                verify_url: login.verify_url || null,
                success_contains: login.success_contains || null,
              }
            : authMode === 'digest'
              ? {
                  mode: 'digest' as const,
                  login_url: login.login_url,
                  username: login.username,
                  password: login.password,
                  username_field: login.username_field,
                  password_field: login.password_field,
                  success_contains: login.success_contains || null,
                  failure_contains: login.failure_contains || null,
                }
              : {
                ...login,
                csrf_field: login.csrf_field || null,
                verify_url: login.verify_url || null,
                success_contains: login.success_contains || null,
                cookies: parseKv(cookiesStr),
                extra_fields: parseKv(extraStr),
              },
        ...(workspaceId ? { workspace_id: workspaceId } : {}),
        ...(rps !== undefined ? { rate_limit_rps: rps } : {}),
        ...(excludePaths.length ? { exclude_paths: excludePaths } : {}),
        ...(isAdmin && verifyDetail && overrideVerification ? { override_verification: true } : {}),
      }
      const scan = await api.quickscan(body)
      nav(`/scans/${scan.id}`)
    } catch (e) {
      const msg = String(e instanceof Error ? e.message : e)
      // 422 from DAST_REQUIRE_TARGET_VERIFICATION: keep the steps readable and, for
      // admins, offer the audited override.
      if (/has not been verified|REQUIRE_TARGET_VERIFICATION/i.test(msg)) {
        setVerifyDetail(msg.replace(/\. To verify: /, '.\n\nTo verify: ').replace(/, then POST/, ',\nthen POST'))
      } else {
        setVerifyDetail(null)
        setErr(msg)
      }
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
            onChange={(e) => { setUrl(e.target.value); setVerifyDetail(null); setOverrideVerification(false) }} />
          {LOCAL.test(url.trim()) && (
            <p className="hint">Running in Docker: <code>localhost</code> is mapped to your
              machine automatically, so this reaches a service on your host.</p>
          )}

          <div style={{ marginTop: 14 }}>
            <label className="fld">Profile</label>
            <div className="seg" style={{ display: 'inline-flex' }}>
              <button type="button" className={profile === 'deep' ? 'on' : ''} onClick={() => setProfile('deep')}>Deep</button>
              <button type="button" className={profile === 'light' ? 'on' : ''} onClick={() => setProfile('light')}>Light</button>
            </div>
            <div className="hint">
              {profile === 'deep'
                ? 'Full check catalog: crawl, input discovery, active injection and authorization tests.'
                : 'Recon, configuration and passive disclosure only — fast and non-intrusive.'}
            </div>
          </div>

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
              {browserAvailable === false && (
                <div className="hint">No browser on this server — SPAs will crawl as one page. Install the browser extra to enable.</div>
              )}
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
              {preLogin && (
                <div className="notice" style={{ marginTop: 0 }}>
                  Login settings were carried over from the previous scan. For security the{' '}
                  {preLogin.mode === 'cookie' ? 'session cookie is' : 'password is'} never
                  sent back to the browser — re-enter it below.
                </div>
              )}
              <div className="seg" style={{ marginBottom: 14 }}>
                <button type="button" className={authMode === 'form' ? 'on' : ''}
                  onClick={() => setAuthMode('form')}>Username &amp; password</button>
                <button type="button" className={authMode === 'cookie' ? 'on' : ''}
                  onClick={() => setAuthMode('cookie')}>Session cookie (OTP / 2FA / SSO)</button>
                <button type="button" className={authMode === 'token' ? 'on' : ''}
                  onClick={() => setAuthMode('token')}>API token (Bearer / JWT)</button>
                <button type="button" className={authMode === 'digest' ? 'on' : ''}
                  onClick={() => setAuthMode('digest')}>HTTP Digest</button>
              </div>

              {authMode === 'token' ? (
                <>
                  <p className="muted" style={{ marginTop: 0 }}>
                    For apps that keep a token instead of a session cookie — React / Angular /
                    Vue front-ends on a JSON API. Log in on your site, open DevTools →
                    Application → Local Storage, and copy the token value. The scanner sends it
                    on every request, so it reaches everything behind the login.
                  </p>
                  <div className="row">
                    <div style={{ flex: '0 0 200px' }}>
                      <label className="fld">Header name</label>
                      <input type="text" value={headerName} placeholder="Authorization"
                        onChange={(e) => setHeaderName(e.target.value)} />
                    </div>
                    <div>
                      <label className="fld">Token</label>
                      <input type="password" value={headerValue} placeholder="eyJhbGciOiJIUzI1NiIs…"
                        onChange={(e) => setHeaderValue(e.target.value)} />
                    </div>
                  </div>
                  <p className="hint">
                    Paste the token on its own — <code>Bearer </code> is added automatically for
                    the <code>Authorization</code> header. For an API key, change the header name
                    (e.g. <code>X-API-Key</code>) and the value is sent verbatim.
                  </p>
                  <div className="notice" style={{ marginTop: 12 }}>
                    Tokens expire. If yours has, the scan still runs but every page comes back
                    401 and the findings will be thin — grab a fresh token and re-run.
                  </div>
                </>
              ) : authMode === 'cookie' ? (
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
              ) : authMode === 'digest' ? (
                <>
                  <p className="muted" style={{ marginTop: 0 }}>
                    For sites protected by HTTP Digest access authentication (the browser&apos;s
                    native username/password dialog, <code>WWW-Authenticate: Digest</code>). The
                    scanner performs the digest handshake against the URL below and reuses those
                    credentials on every request.
                  </p>
                  <label className="fld">URL requiring Digest auth</label>
                  <input type="text" value={login.login_url} placeholder="https://…/protected"
                    onChange={set('login_url')} />
                  <div className="row" style={{ marginTop: 12 }}>
                    <div><label className="fld">Username</label>
                      <input type="text" value={login.username} onChange={set('username')} /></div>
                    <div><label className="fld">Password</label>
                      <input type="password" value={login.password} onChange={set('password')} /></div>
                  </div>
                  <details className="adv" style={{ marginTop: 12 }}>
                    <summary>Advanced (refine the success check)</summary>
                    <label className="fld">Success text (a string the protected page contains)</label>
                    <input type="text" value={login.success_contains || ''} placeholder="Logout / your name" onChange={set('success_contains')} />
                    <label className="fld">Failure text (shown when the credentials are wrong)</label>
                    <input type="text" value={login.failure_contains || ''} placeholder="Unauthorized" onChange={set('failure_contains')} />
                  </details>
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

        <Card title="Advanced">
          <details className="adv" open={advancedPrefilled || undefined}>
            <summary>Workspace, rate limit and excluded paths</summary>
            {workspaces.length > 0 && (
              <>
                <label className="fld" htmlFor="scan-workspace">Workspace</label>
                <select id="scan-workspace" value={workspaceId} onChange={(e) => setWorkspaceId(e.target.value)}>
                  <option value="">No workspace (personal)</option>
                  {workspaces.map((w) => <option key={w.id} value={w.id}>{w.name}</option>)}
                </select>
              </>
            )}
            <label className="fld" htmlFor="scan-rps">Rate limit (requests/second)</label>
            <input id="scan-rps" type="number" min={0.1} max={100} step="any" value={rateLimit}
              placeholder="blank = server default" onChange={(e) => setRateLimit(e.target.value)} style={{ maxWidth: 240 }} />
            <label className="fld" htmlFor="scan-exclude">Exclude paths (one regex per line)</label>
            <textarea id="scan-exclude" rows={3} value={excludeText} placeholder={'^/logout\n^/admin/delete'}
              style={{ fontFamily: 'ui-monospace, monospace', fontSize: 12 }}
              onChange={(e) => setExcludeText(e.target.value)} />
            <p className="hint">Matched against the URL path. They are saved to this host's scope, so later scans of the host skip them too.</p>
          </details>
        </Card>

        {verifyDetail && (
          <div role="alert">
            <Notice error={verifyDetail} preWrap />
            <p className="hint">Verify the host under <a href="/org?tab=verification" onClick={(e) => { e.preventDefault(); nav('/org?tab=verification') }}>Organization → Ownership verification</a>, then start the scan again.</p>
            {isAdmin && (
              <label className="check" style={{ marginTop: 6 }}>
                <input type="checkbox" checked={overrideVerification} onChange={(e) => setOverrideVerification(e.target.checked)} />
                Override ownership verification for this scan (admin; recorded in the audit log)
              </label>
            )}
          </div>
        )}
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
