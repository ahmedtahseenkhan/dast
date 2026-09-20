import { type FormEvent, useEffect, useRef, useState } from 'react'
import { ApiError, api, takeLogoutReason } from '../api'
import type { SsoProviders } from '../types'
import { errText, Icon, Notice } from '../ui'

const MFA_TOKEN_TTL_MS = 5 * 60 * 1000

/** Readable text for the `#sso_error=` reason codes the API sends back. */
function ssoErrorMessage(reason: string): string {
  switch (reason) {
    case 'invalid_state':
    case 'unknown_or_replayed_request':
    case 'in_response_to_mismatch':
    case 'relay_state_mismatch':
    case 'expired':
      return 'That single sign-on attempt expired or was already used. Please try again.'
    case 'idp_error':
      return 'Your identity provider reported an error and did not sign you in.'
    case 'not_enabled':
      return 'Single sign-on is not enabled on this server.'
    case 'missing_code':
    case 'malformed_response':
    case 'malformed':
      return 'The identity provider sent an incomplete response. Please try again.'
    case 'domain_not_allowed':
      return 'Your email domain is not allowed to sign in here.'
    case 'not_provisioned':
      return 'You do not have a NovaScan account yet. Ask an administrator to give you access.'
    case 'account_disabled':
      return 'Your NovaScan account is disabled. Contact an administrator.'
    case 'local_account_conflict':
    case 'ambiguous_account':
    case 'username_conflict':
      return 'Your identity matches an existing account that cannot be linked automatically. Contact an administrator.'
    case 'discovery_failed':
    case 'jwks_failed':
    case 'token_exchange_failed':
      return 'NovaScan could not reach your identity provider. Try again shortly.'
    default:
      return `Single sign-on failed (${reason.replace(/[^\w.-]/g, '') || 'unknown error'}). Try again or contact an administrator.`
  }
}

/** The `#sso_code=` / `#sso_error=` fragment, read once per page load and removed
 *  from the address bar so the single-use code is never replayed (React StrictMode
 *  runs effects twice in development). */
let fragmentRead = false
function consumeSsoFragment(): { code?: string; error?: string } | null {
  if (fragmentRead) return null
  fragmentRead = true
  const hash = window.location.hash.replace(/^#/, '')
  if (!hash) return null
  const params = new URLSearchParams(hash)
  const code = params.get('sso_code') ?? undefined
  const error = params.get('sso_error') ?? undefined
  if (!code && !error) return null
  window.history.replaceState(window.history.state, '', window.location.pathname + window.location.search)
  return { code, error }
}

function lockoutText(e: unknown): string {
  if (e instanceof ApiError && e.retryAfter) {
    const mins = Math.max(1, Math.ceil(e.retryAfter / 60))
    return `Too many failed attempts. This account is locked; try again in ${mins} minute${mins === 1 ? '' : 's'}.`
  }
  return errText(e)
}

function fmtCountdown(ms: number): string {
  const s = Math.max(0, Math.ceil(ms / 1000))
  return `${Math.floor(s / 60)}:${String(s % 60).padStart(2, '0')}`
}

export function Login() {
  const [providers, setProviders] = useState<SsoProviders | null>(null)
  const [step, setStep] = useState<'password' | 'mfa'>('password')
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [err, setErr] = useState<string | null>(null)
  const [info, setInfo] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const [exchanging, setExchanging] = useState(false)

  // MFA step
  const [mfaToken, setMfaToken] = useState<string | null>(null)
  const [mfaDeadline, setMfaDeadline] = useState(0)
  const [now, setNow] = useState(Date.now())
  const [useRecovery, setUseRecovery] = useState(false)
  const [code, setCode] = useState('')
  const [recovery, setRecovery] = useState('')
  const [codeInvalid, setCodeInvalid] = useState(false)
  const codeRef = useRef<HTMLInputElement>(null)

  useEffect(() => {
    let alive = true
    api.ssoProviders()
      .then((p) => alive && setProviders(p))
      .catch(() => alive && setProviders({ providers: [], password_login_enabled: true }))
    return () => { alive = false }
  }, [])

  useEffect(() => {
    if (takeLogoutReason() === 'expired') setInfo('Your session expired. Please sign in again.')
    const frag = consumeSsoFragment()
    if (!frag) return
    if (frag.error) { setErr(ssoErrorMessage(frag.error)); return }
    if (frag.code) {
      setExchanging(true)
      api.ssoExchange(frag.code)
        .then((r) => { if (!r.token) setErr('Single sign-on did not return a session. Please try again.') })
        .catch((e) => setErr(`Single sign-on failed: ${errText(e)}`))
        .finally(() => setExchanging(false))
    }
  }, [])

  // Countdown for the single-use, five-minute mfa_token.
  useEffect(() => {
    if (step !== 'mfa') return
    const t = window.setInterval(() => setNow(Date.now()), 1000)
    return () => window.clearInterval(t)
  }, [step])
  const remaining = mfaDeadline - now
  useEffect(() => {
    if (step === 'mfa' && remaining <= 0) restart('The verification step timed out. Enter your password again.')
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [step, remaining])

  function restart(message: string, isError = false) {
    setStep('password')
    setMfaToken(null)
    setPassword('')
    setCode(''); setRecovery(''); setUseRecovery(false); setCodeInvalid(false)
    if (isError) { setErr(message); setInfo(null) } else { setInfo(message); setErr(null) }
  }

  async function submitPassword(e: FormEvent) {
    e.preventDefault()
    setErr(null); setInfo(null)
    setBusy(true)
    try {
      const r = await api.login(username, password) // with a token: fires AUTH_EVENT → App re-renders
      if (r.mfa_required && r.mfa_token) {
        setMfaToken(r.mfa_token)
        setMfaDeadline(Date.now() + MFA_TOKEN_TTL_MS)
        setNow(Date.now())
        setStep('mfa')
        setPassword('')
      } else if (!r.token) {
        setErr('Sign-in did not return a session. Please try again.')
      }
    } catch (e2) {
      setErr(lockoutText(e2))
    } finally {
      setBusy(false)
    }
  }

  async function submitSecond(value: string, kind: 'code' | 'recovery') {
    if (!mfaToken || busy) return
    setErr(null); setInfo(null); setCodeInvalid(false)
    setBusy(true)
    try {
      const r = await api.loginMfa(mfaToken, kind === 'code' ? { code: value } : { recovery_code: value.trim() })
      if (!r.token) setErr('Sign-in did not return a session. Please try again.')
    } catch (e2) {
      if (e2 instanceof ApiError && e2.retryAfter) {
        restart(lockoutText(e2), true) // a lockout also burns the challenge
      } else if (e2 instanceof ApiError && /expired|start again/i.test(e2.message)) {
        restart('The verification step expired. Enter your password again.', true)
      } else {
        setErr(errText(e2))
        setCodeInvalid(true)
        setCode('')
        codeRef.current?.focus()
      }
    } finally {
      setBusy(false)
    }
  }

  const onCodeChange = (raw: string) => {
    const digits = raw.replace(/\D/g, '').slice(0, 6)
    setCode(digits)
    setCodeInvalid(false)
    if (digits.length === 6) submitSecond(digits, 'code')
  }

  const ssoList = providers?.providers ?? []
  const passwordEnabled = providers?.password_login_enabled ?? true
  const redirectPath = window.location.pathname + window.location.search

  return (
    <div className="login-screen">
      <main className="login-card">
        <div className="login-brand">
          <span className="logo"><Icon.scan /></span>
          <div><b>NovaScan</b><span>web application scanner</span></div>
        </div>

        {exchanging ? (
          <div role="status" aria-live="polite" style={{ marginTop: 18 }}>
            <span className="spinner" /> Completing single sign-on…
          </div>
        ) : step === 'password' ? (
          <>
            <h2>Sign in</h2>
            <p className="muted" style={{ marginTop: 0 }}>
              {passwordEnabled ? 'Enter your credentials to access the console.' : 'Use your organization’s single sign-on.'}
            </p>
            <div aria-live="polite">
              <Notice error={err} ok={info} />
            </div>
            {ssoList.length > 0 && (
              <div style={{ marginTop: 10 }}>
                {ssoList.map((p) => (
                  <button key={`${p.kind}-${p.login_url}`} type="button" className="sso-btn"
                    onClick={() => window.location.assign(api.ssoLoginHref(p.login_url, redirectPath))}>
                    Sign in with {p.name}
                  </button>
                ))}
              </div>
            )}
            {passwordEnabled ? (
              <form onSubmit={submitPassword}>
                {ssoList.length > 0 && <div className="divider">or use a password</div>}
                <label className="fld" htmlFor="login-username">Username</label>
                <input id="login-username" type="text" autoFocus={ssoList.length === 0} autoComplete="username" value={username}
                  onChange={(e) => setUsername(e.target.value)} placeholder="admin" />
                <label className="fld" htmlFor="login-password">Password</label>
                <input id="login-password" type="password" autoComplete="current-password" value={password}
                  onChange={(e) => setPassword(e.target.value)} placeholder="••••••••" />
                <button type="submit" disabled={busy || !username || !password} style={{ marginTop: 16, width: '100%' }}>
                  {busy ? <><span className="spinner" /> Signing in…</> : 'Sign in'}
                </button>
              </form>
            ) : providers && ssoList.length === 0 ? (
              <p className="hint">Password sign-in is disabled and no single sign-on provider is enabled. Contact an administrator.</p>
            ) : null}
          </>
        ) : (
          <form onSubmit={(e) => {
            e.preventDefault()
            if (useRecovery) submitSecond(recovery, 'recovery')
            else if (code.length === 6) submitSecond(code, 'code')
          }}>
            <h2>Verify it’s you</h2>
            <p className="muted" style={{ marginTop: 0 }}>
              {useRecovery
                ? 'Enter one of the recovery codes you saved when you set up multi-factor authentication. Each code works once.'
                : 'Enter the 6-digit code from your authenticator app.'}
            </p>
            <div aria-live="polite">
              <Notice error={err} ok={info} />
            </div>
            {useRecovery ? (
              <>
                <label className="fld" htmlFor="login-recovery">Recovery code</label>
                <input id="login-recovery" type="text" autoFocus autoComplete="off" spellCheck={false} value={recovery}
                  aria-invalid={codeInvalid || undefined} className="mono"
                  onChange={(e) => { setRecovery(e.target.value); setCodeInvalid(false) }} />
              </>
            ) : (
              <>
                <label className="fld" htmlFor="login-code">Verification code</label>
                <input id="login-code" ref={codeRef} type="text" inputMode="numeric" autoComplete="one-time-code" autoFocus
                  pattern="[0-9]*" maxLength={6} className="otp-input" value={code} readOnly={busy}
                  aria-invalid={codeInvalid || undefined} aria-describedby="login-code-timer"
                  onChange={(e) => onCodeChange(e.target.value)} />
              </>
            )}
            <p className="hint" id="login-code-timer">
              Time left to finish signing in: <span className="mono">{fmtCountdown(remaining)}</span>
            </p>
            <button type="submit" disabled={busy || (useRecovery ? !recovery.trim() : code.length !== 6)}
              style={{ marginTop: 10, width: '100%' }}>
              {busy ? <><span className="spinner" /> Verifying…</> : 'Verify'}
            </button>
            <div style={{ display: 'flex', justifyContent: 'space-between', marginTop: 12 }}>
              <button type="button" className="linkish" onClick={() => {
                setUseRecovery(!useRecovery); setErr(null); setCodeInvalid(false); setCode(''); setRecovery('')
              }}>
                {useRecovery ? 'Use an authenticator code' : 'Use a recovery code'}
              </button>
              <button type="button" className="linkish" onClick={() => restart('')}>Back</button>
            </div>
          </form>
        )}
        <p className="login-foot">Authorized security testing only.</p>
      </main>
    </div>
  )
}
