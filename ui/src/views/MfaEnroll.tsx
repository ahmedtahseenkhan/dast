import { type FormEvent, useState } from 'react'
import { ApiError, api, getUsername, setMfaEnrollmentRequired, signOut } from '../api'
import { CopyButton, errText, Icon, Notice } from '../ui'
import type { MfaEnrollment } from '../types'

/** The base32 secret in groups of four, as authenticator apps display it. */
export function groupSecret(secret: string): string {
  return secret.replace(/\s+/g, '').replace(/(.{4})/g, '$1 ').trim()
}

/** Save recovery codes as a text file (a Blob; nothing leaves the browser). */
function downloadCodes(codes: string[]) {
  const who = getUsername() || 'account'
  const text = [
    `NovaScan recovery codes for ${who}`,
    `Generated ${new Date().toLocaleString()}`,
    'Each code works once. Keep them somewhere safe.',
    '',
    ...codes,
    '',
  ].join('\n')
  const url = URL.createObjectURL(new Blob([text], { type: 'text/plain' }))
  const a = document.createElement('a')
  a.href = url
  a.download = `novascan-recovery-codes-${who}.txt`
  document.body.appendChild(a)
  a.click()
  a.remove()
  setTimeout(() => URL.revokeObjectURL(url), 10_000)
}

/** Show-once recovery codes: copy, download, and an explicit "saved" confirmation
 *  before `onDone`. */
export function RecoveryCodesPanel({ codes, onDone, doneLabel = 'Continue' }: {
  codes: string[]; onDone: () => void; doneLabel?: string
}) {
  const [saved, setSaved] = useState(false)
  return (
    <div>
      <p style={{ marginTop: 0 }}>
        Save these recovery codes. Each one signs you in once if you lose your device.
        <b> They are shown only now.</b>
      </p>
      <ul className="recovery-codes" aria-label="Recovery codes">
        {codes.map((c) => <li key={c}>{c}</li>)}
      </ul>
      <div className="row" style={{ marginTop: 8, alignItems: 'center' }}>
        <span style={{ flex: 'none' }}><CopyButton text={codes.join('\n')} label="Copy all" /></span>
        <button type="button" className="ghost sm" style={{ flex: 'none' }} onClick={() => downloadCodes(codes)}>
          <Icon.download /> Download as .txt
        </button>
      </div>
      <label className="check" style={{ marginTop: 14 }}>
        <input type="checkbox" checked={saved} onChange={(e) => setSaved(e.target.checked)} />
        I have saved these recovery codes
      </label>
      <div style={{ marginTop: 12 }}>
        <button type="button" disabled={!saved} onClick={onDone}>{doneLabel}</button>
      </div>
    </div>
  )
}

type Step = 'start' | 'scan' | 'codes'

/** Enroll an authenticator: start → add the secret → confirm a code → save the
 *  recovery codes. `onDone` runs only after the user confirms they saved the codes. */
export function MfaEnrollFlow({ onDone, onCancel }: { onDone: () => void; onCancel?: () => void }) {
  const [step, setStep] = useState<Step>('start')
  const [enrollment, setEnrollment] = useState<MfaEnrollment | null>(null)
  const [code, setCode] = useState('')
  const [codes, setCodes] = useState<string[]>([])
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState<string | null>(null)
  const [codeInvalid, setCodeInvalid] = useState(false)
  const [alreadyOn, setAlreadyOn] = useState(false)

  const begin = async () => {
    setBusy(true); setErr(null)
    try {
      setEnrollment(await api.mfaEnroll())
      setStep('scan')
    } catch (e) {
      setErr(errText(e))
      setAlreadyOn(e instanceof ApiError && e.status === 409)
    } finally { setBusy(false) }
  }

  const confirm = async (e?: FormEvent) => {
    e?.preventDefault()
    if (!/^\d{6}$/.test(code)) { setCodeInvalid(true); setErr('Enter the 6-digit code from your authenticator app.'); return }
    setBusy(true); setErr(null); setCodeInvalid(false)
    try {
      const res = await api.mfaConfirm(code)
      setCodes(res.recovery_codes)
      setStep('codes')
    } catch (e2) {
      setCodeInvalid(true)
      setErr(errText(e2))
      setCode('')
    } finally { setBusy(false) }
  }

  const steps: [Step, string][] = [['start', '1. Start'], ['scan', '2. Add to app'], ['codes', '3. Recovery codes']]
  const idx = steps.findIndex(([s]) => s === step)

  return (
    <div>
      <ol className="steps" aria-label="Enrollment progress">
        {steps.map(([s, label], i) => (
          <li key={s} className={i === idx ? 'on' : i < idx ? 'done' : ''} aria-current={i === idx ? 'step' : undefined}>{label}</li>
        ))}
      </ol>

      {step === 'start' && (
        <>
          <p style={{ marginTop: 0 }}>
            Multi-factor authentication asks for a 6-digit code from an authenticator app (for example
            Google Authenticator, Microsoft Authenticator, 1Password or Authy) each time you sign in with your password.
          </p>
          <div className="row" style={{ marginTop: 12, flex: 'none' }}>
            <button type="button" onClick={begin} disabled={busy} style={{ flex: 'none' }}>
              {busy ? <><span className="spinner" /> Starting…</> : 'Set up authenticator'}
            </button>
            {onCancel && <button type="button" className="ghost" onClick={onCancel} disabled={busy} style={{ flex: 'none' }}>Cancel</button>}
          </div>
        </>
      )}

      {step === 'scan' && enrollment && (
        <form onSubmit={confirm} noValidate>
          <p style={{ marginTop: 0 }}>
            In your authenticator app choose <b>Add account</b>, then <b>Enter a setup key</b> (sometimes
            &ldquo;manual entry&rdquo;). Use your username as the account name, paste the key below, and pick
            <b> time-based</b> if asked. No QR code is drawn, so no image service ever sees your key.
          </p>
          <div className="section-label" id="mfa-secret-label">Setup key</div>
          <div className="secret-groups" aria-labelledby="mfa-secret-label">{groupSecret(enrollment.secret)}</div>
          <div style={{ marginTop: 6 }}><CopyButton text={enrollment.secret} label="Copy key" /></div>
          <details className="adv" style={{ marginTop: 10 }}>
            <summary>Setup link (for apps that accept otpauth:// links)</summary>
            <pre className="code">{enrollment.otpauth_uri}</pre>
            <div style={{ marginTop: 6 }}><CopyButton text={enrollment.otpauth_uri} label="Copy link" /></div>
          </details>
          <label className="fld" htmlFor="mfa-confirm-code">Code shown in the app</label>
          <input id="mfa-confirm-code" type="text" inputMode="numeric" autoComplete="one-time-code" maxLength={6}
            className="otp-input" value={code} aria-invalid={codeInvalid || undefined} aria-describedby="mfa-confirm-hint"
            onChange={(e) => { setCode(e.target.value.replace(/\D/g, '').slice(0, 6)); setCodeInvalid(false) }} />
          <p className="hint" id="mfa-confirm-hint">Codes change every 30 seconds. If one is rejected, wait for the next.</p>
          <div className="row" style={{ marginTop: 10 }}>
            <button type="submit" disabled={busy || code.length !== 6} style={{ flex: 'none' }}>
              {busy ? <><span className="spinner" /> Verifying…</> : 'Verify and turn on'}
            </button>
            {onCancel && <button type="button" className="ghost" onClick={onCancel} disabled={busy} style={{ flex: 'none' }}>Cancel</button>}
          </div>
        </form>
      )}

      {step === 'codes' && (
        <>
          <div className="notice ok" role="status" style={{ marginTop: 0 }}>Multi-factor authentication is on.</div>
          <RecoveryCodesPanel codes={codes} onDone={onDone} />
        </>
      )}

      <div aria-live="polite"><Notice error={err} /></div>
      {alreadyOn && step === 'start' && (
        <button type="button" className="ghost" style={{ marginTop: 10 }} onClick={onDone}>Continue</button>
      )}
    </div>
  )
}

/** Full-screen, nav-less gate for a session that may only enroll MFA. */
export function MfaEnrollScreen() {
  return (
    <div className="login-screen">
      <main className="login-card wide">
        <div className="login-brand">
          <span className="logo"><Icon.scan /></span>
          <div><b>NovaScan</b><span>web application scanner</span></div>
        </div>
        <h2>Set up multi-factor authentication</h2>
        <p className="muted" style={{ marginTop: 0 }}>
          Your role requires a second factor. Finish setup to continue{getUsername() ? ` as ${getUsername()}` : ''}.
        </p>
        <MfaEnrollFlow onDone={() => setMfaEnrollmentRequired(false)} />
        <p className="login-foot">
          Not now? <button type="button" className="linkish" onClick={() => signOut()}>Sign out</button>
        </p>
      </main>
    </div>
  )
}
