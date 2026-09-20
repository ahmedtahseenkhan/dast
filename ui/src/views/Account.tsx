import { type FormEvent, useCallback, useEffect, useState } from 'react'
import { ApiError, api, signOut } from '../api'
import type { Me, SessionInfo } from '../types'
import { Card, ConfirmDialog, Empty, errText, fmtDateTime, Notice, relTime, relWhen } from '../ui'
import { MfaEnrollFlow, RecoveryCodesPanel } from './MfaEnroll'

/** A wrong password or code on a re-authenticated form is 403; with Retry-After the
 *  account is locked. */
function reauthError(e: unknown): string {
  if (e instanceof ApiError && e.retryAfter) {
    const mins = Math.max(1, Math.ceil(e.retryAfter / 60))
    return `Too many failed attempts. This account is locked; try again in ${mins} minute${mins === 1 ? '' : 's'}.`
  }
  return errText(e)
}

export const AUTH_SOURCE_LABEL: Record<string, string> = {
  local: 'Password',
  oidc: 'Single sign-on (OpenID Connect)',
  saml: 'Single sign-on (SAML)',
  scim: 'Provisioned by your identity provider (SCIM)',
  api_token: 'API token',
  anonymous: 'Authentication disabled',
}

/** Your profile, password, second factor and signed-in sessions. */
export function Account() {
  const [me, setMe] = useState<Me | null>(null)
  const [err, setErr] = useState<string | null>(null)

  const load = useCallback(async () => {
    try { setMe(await api.me()); setErr(null) } catch (e) { setErr(errText(e)) }
  }, [])
  useEffect(() => { load() }, [load])

  const isUser = !!me && me.auth_source !== 'api_token' && me.auth_source !== 'anonymous'
  const hasPassword = !!me && me.auth_source === 'local' && !me.sso_only

  return (
    <>
      <div className="page-head">
        <h2>Account</h2>
        <p>Your profile, how you sign in, and where you are signed in.</p>
      </div>
      <Notice error={err} />
      {!me ? (!err && <div role="status"><span className="spinner" /> Loading…</div>) : (
        <div className="grid g-2" style={{ alignItems: 'start' }}>
          <div className="grid" style={{ alignContent: 'start' }}>
            <Card title="Profile">
              <dl className="kv" style={{ margin: 0 }}>
                <dt>Username</dt><dd>{me.username}</dd>
                <dt>Email</dt><dd>{me.email || <span className="muted">not set</span>}</dd>
                <dt>Role</dt><dd>{me.role}</dd>
                <dt>Sign-in source</dt><dd>{AUTH_SOURCE_LABEL[me.auth_source] ?? me.auth_source}</dd>
              </dl>
            </Card>
            {isUser && (hasPassword
              ? <PasswordCard />
              : (
                <Card title="Password">
                  <p className="muted" style={{ margin: 0 }}>
                    {me.auth_source === 'local'
                      ? 'Password sign-in is turned off for this account; sign in with single sign-on.'
                      : 'You sign in through your organization’s identity provider, so there is no NovaScan password to change.'}
                  </p>
                </Card>
              ))}
          </div>
          <div className="grid" style={{ alignContent: 'start' }}>
            {isUser && <MfaCard me={me} hasPassword={hasPassword} onChange={load} />}
            {isUser && <SessionsCard />}
          </div>
        </div>
      )}
    </>
  )
}

function PasswordCard() {
  const [current, setCurrent] = useState('')
  const [next, setNext] = useState('')
  const [confirm, setConfirm] = useState('')
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState<string | null>(null)
  const [errField, setErrField] = useState<'current' | 'new' | null>(null)
  const [ok, setOk] = useState<string | null>(null)
  const mismatch = confirm.length > 0 && confirm !== next

  const submit = async (e: FormEvent) => {
    e.preventDefault()
    if (mismatch) return
    setBusy(true); setErr(null); setOk(null); setErrField(null)
    try {
      await api.changePassword(current, next)
      setCurrent(''); setNext(''); setConfirm('')
      setOk('Password changed. Your other sessions were signed out; this one stays signed in.')
    } catch (e2) {
      setErr(reauthError(e2))
      setErrField(e2 instanceof ApiError && e2.status === 422 ? 'new' : e2 instanceof ApiError && e2.status === 403 ? 'current' : null)
    } finally { setBusy(false) }
  }

  return (
    <Card title="Change password">
      <form onSubmit={submit}>
        <label className="fld" htmlFor="pw-current" style={{ marginTop: 0 }}>Current password</label>
        <input id="pw-current" type="password" autoComplete="current-password" value={current}
          aria-invalid={errField === 'current' || undefined} onChange={(e) => setCurrent(e.target.value)} />
        <label className="fld" htmlFor="pw-new">New password</label>
        <input id="pw-new" type="password" autoComplete="new-password" value={next}
          aria-invalid={errField === 'new' || undefined} aria-describedby={errField === 'new' ? 'pw-error' : undefined}
          onChange={(e) => setNext(e.target.value)} />
        <label className="fld" htmlFor="pw-confirm">Confirm new password</label>
        <input id="pw-confirm" type="password" autoComplete="new-password" value={confirm}
          aria-invalid={mismatch || undefined} aria-describedby={mismatch ? 'pw-mismatch' : undefined}
          onChange={(e) => setConfirm(e.target.value)} />
        {mismatch && <p className="hint" id="pw-mismatch" style={{ color: 'var(--crit)' }}>The passwords do not match.</p>}
        <p className="hint">Changing your password signs out every other session.</p>
        <button type="submit" disabled={busy || !current || !next || next !== confirm} style={{ marginTop: 6 }}>
          {busy ? <><span className="spinner" /> Saving…</> : 'Change password'}
        </button>
      </form>
      <div aria-live="polite" id="pw-error"><Notice error={err} ok={ok} /></div>
    </Card>
  )
}

function MfaCard({ me, hasPassword, onChange }: { me: Me; hasPassword: boolean; onChange: () => void }) {
  const [mode, setMode] = useState<'view' | 'enroll' | 'disable' | 'regenerate' | 'codes'>('view')
  const [newCodes, setNewCodes] = useState<string[]>([])
  const [password, setPassword] = useState('')
  const [code, setCode] = useState('')
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState<string | null>(null)
  const [ok, setOk] = useState<string | null>(null)

  if (!hasPassword && !me.mfa_enabled) {
    return (
      <Card title="Multi-factor authentication">
        <p className="muted" style={{ margin: 0 }}>Your identity provider handles multi-factor authentication for this account.</p>
      </Card>
    )
  }

  const reauth = async (e: FormEvent) => {
    e.preventDefault()
    setBusy(true); setErr(null); setOk(null)
    try {
      if (mode === 'disable') {
        await api.mfaDisable(password, code.trim())
        setMode('view')
        setOk('Multi-factor authentication is off.')
      } else {
        const res = await api.mfaRegenerateRecoveryCodes(password, code.trim())
        setNewCodes(res.recovery_codes)
        setMode('codes')
      }
      setPassword(''); setCode('')
      onChange()
    } catch (e2) {
      setErr(e2 instanceof ApiError && e2.status === 409 ? `${e2.message}.` : reauthError(e2))
    } finally { setBusy(false) }
  }

  const left = me.recovery_codes_remaining
  return (
    <Card title="Multi-factor authentication" right={
      <span className={`chip ${me.mfa_enabled ? 'ok' : 'warn'}`}>{me.mfa_enabled ? 'On' : 'Off'}</span>
    }>
      {mode === 'enroll' ? (
        <MfaEnrollFlow onCancel={() => setMode('view')} onDone={() => { setMode('view'); setOk('Multi-factor authentication is on.'); onChange() }} />
      ) : me.mfa_enabled ? (
        <>
          <p style={{ marginTop: 0 }}>Signing in with your password also asks for a code from your authenticator app.</p>
          {left !== null && (
            <p className={left < 3 ? '' : 'muted'} style={{ margin: '6px 0' }}>
              Recovery codes remaining: <b>{left}</b> of 10
            </p>
          )}
          {left !== null && left < 3 && (
            <div className="notice err" role="alert">
              {left === 0 ? 'You have no recovery codes left.' : `Only ${left} recovery code${left === 1 ? '' : 's'} left.`}
              {' '}Use <b>Regenerate recovery codes</b> below to get a fresh set of 10.
            </div>
          )}
          {mode === 'codes' ? (
            <div style={{ marginTop: 10 }}>
              <div className="notice ok" role="status" style={{ margin: '0 0 10px' }}>New recovery codes created. Your old codes no longer work.</div>
              <RecoveryCodesPanel codes={newCodes} doneLabel="Done" onDone={() => { setNewCodes([]); setMode('view') }} />
            </div>
          ) : mode === 'disable' || mode === 'regenerate' ? (
            <form onSubmit={reauth} style={{ marginTop: 10 }}>
              <div className="section-label" style={{ marginTop: 0 }}>
                {mode === 'disable' ? 'Turn off multi-factor authentication' : 'Regenerate recovery codes'}
              </div>
              {mode === 'regenerate' && <p className="hint">Replaces all 10 codes. Codes you saved before stop working.</p>}
              <label className="fld" htmlFor="mfa-off-password">Password</label>
              <input id="mfa-off-password" type="password" autoComplete="current-password" value={password}
                onChange={(e) => setPassword(e.target.value)} aria-invalid={!!err || undefined} />
              <label className="fld" htmlFor="mfa-off-code">Authenticator code</label>
              <input id="mfa-off-code" type="text" inputMode="numeric" autoComplete="one-time-code" maxLength={6}
                value={code} onChange={(e) => setCode(e.target.value.replace(/\D/g, '').slice(0, 6))}
                aria-invalid={!!err || undefined} />
              <div className="row" style={{ marginTop: 12 }}>
                <button type="submit" disabled={busy || !password || code.length !== 6} style={{ flex: 'none' }}>
                  {busy ? <><span className="spinner" /> Working…</> : mode === 'disable' ? 'Turn off' : 'Regenerate codes'}
                </button>
                <button type="button" className="ghost" style={{ flex: 'none' }} onClick={() => { setMode('view'); setErr(null) }}>Cancel</button>
              </div>
            </form>
          ) : (
            <div className="row" style={{ marginTop: 10 }}>
              <button type="button" className={left !== null && left < 3 ? '' : 'ghost'} style={{ flex: 'none' }}
                onClick={() => { setMode('regenerate'); setOk(null); setErr(null) }}>
                Regenerate recovery codes
              </button>
              <button type="button" className="ghost" style={{ flex: 'none' }} onClick={() => { setMode('disable'); setOk(null); setErr(null) }}>
                Turn off multi-factor authentication
              </button>
            </div>
          )}
        </>
      ) : (
        <>
          <p style={{ marginTop: 0 }}>Protect your account with a code from an authenticator app in addition to your password.</p>
          <button type="button" onClick={() => { setMode('enroll'); setOk(null); setErr(null) }}>Turn on</button>
        </>
      )}
      <div aria-live="polite"><Notice error={mode === 'enroll' ? null : err} ok={ok} /></div>
    </Card>
  )
}

function SessionsCard() {
  const [sessions, setSessions] = useState<SessionInfo[] | null>(null)
  const [err, setErr] = useState<string | null>(null)
  const [ok, setOk] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const [confirmAll, setConfirmAll] = useState(false)

  const load = useCallback(async () => {
    try { setSessions(await api.listSessions()); setErr(null) } catch (e) { setErr(errText(e)) }
  }, [])
  useEffect(() => { load() }, [load])

  const revoke = async (s: SessionInfo) => {
    if (s.current) { await signOut(); return }
    setErr(null); setOk(null)
    try { await api.revokeSession(s.id); setOk('Session signed out.'); await load() } catch (e) { setErr(errText(e)) }
  }
  const revokeOthers = async () => {
    setBusy(true); setErr(null); setOk(null)
    const others = (sessions ?? []).filter((s) => !s.current)
    const failures: string[] = []
    for (const s of others) {
      try { await api.revokeSession(s.id) } catch (e) { failures.push(`${s.prefix}…: ${errText(e)}`) }
    }
    setBusy(false); setConfirmAll(false)
    if (failures.length) setErr(`Some sessions could not be signed out. ${failures.join('; ')}`)
    else setOk(`Signed out ${others.length} other session${others.length === 1 ? '' : 's'}.`)
    await load()
  }
  const others = (sessions ?? []).filter((s) => !s.current).length

  return (
    <Card title="Sessions" pad={false} right={
      <button type="button" className="ghost sm" disabled={others === 0 || busy} onClick={() => setConfirmAll(true)}>
        Sign out everywhere else
      </button>
    }>
      <div aria-live="polite" style={{ padding: err || ok ? '0 14px 10px' : 0 }}><Notice error={err} ok={ok} /></div>
      {sessions === null ? null : sessions.length === 0 ? <Empty>No active sessions.</Empty> : (
        <SessionTable sessions={sessions} onRevoke={revoke} />
      )}
      <ConfirmDialog open={confirmAll} title="Sign out everywhere else?" confirmLabel="Sign out others" busy={busy}
        onCancel={() => setConfirmAll(false)} onConfirm={revokeOthers}>
        This ends {others} other session{others === 1 ? '' : 's'} on every browser and device. You stay signed in here.
      </ConfirmDialog>
    </Card>
  )
}

/** Sessions table shared by the account page and the admin user expander. */
export function SessionTable({ sessions, onRevoke, currentLabel = 'This browser' }: {
  sessions: SessionInfo[]; onRevoke: (s: SessionInfo) => void; currentLabel?: string
}) {
  return (
    <table className="tbl">
      <thead><tr><th>Session</th><th>Started</th><th>Last used</th><th>Expires</th><th><span className="sr-only">Actions</span></th></tr></thead>
      <tbody>
        {sessions.map((s) => (
          <tr key={s.id}>
            <td>
              <span className="mono">{s.prefix}…</span>
              {s.current && <span className="chip ok" style={{ marginLeft: 6 }}>{currentLabel}</span>}
              {s.restricted && <span className="chip warn" style={{ marginLeft: 6 }} title="Limited to setting up multi-factor authentication">MFA setup only</span>}
            </td>
            <td className="muted" title={fmtDateTime(s.created_at)}>{relTime(s.created_at)}</td>
            <td className="muted" title={fmtDateTime(s.last_used_at)}>{relTime(s.last_used_at)}</td>
            <td className="muted" title={fmtDateTime(s.expires_at)}>{s.expires_at ? relWhen(s.expires_at) : 'never'}</td>
            <td style={{ textAlign: 'right' }}>
              <button type="button" className="ghost sm" onClick={() => onRevoke(s)}
                aria-label={`Sign out session ${s.prefix}${s.current ? ' (this browser)' : ''}`}>
                Sign out
              </button>
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  )
}
