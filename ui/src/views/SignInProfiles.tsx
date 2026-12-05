import { useEffect, useState } from 'react'
import { api, hasRole } from '../api'
import type { SignInProfile } from '../types'
import { Card, ConfirmDialog, Empty, Notice, errText, relTime } from '../ui'

/* One login for several targets: an SSO account many apps share, or the test account a
 * group scan signs in with. Each profile names the hosts it may be used for; it is
 * applied only where someone picks it. Passwords and tokens go in and never come back:
 * editing a profile's sign-in means entering it again. */

export const hostOf = (u: string): string => {
  try { return new URL(u.trim()).hostname.toLowerCase() } catch { return '' }
}

/** A host pattern as the server (fnmatch) reads it: * is any run of characters, ? one. */
function hostPattern(pat: string): RegExp {
  const esc = (t: string) => t.replace(/[.+^$(){}|[\]\\]/g, '\\$&')
  return new RegExp(`^${pat.toLowerCase().split('*').map((run) => run.split('?').map(esc).join('.')).join('.*')}$`)
}

/** Whether profile ``p`` may be used for ``url``. A URL that does not parse yet fits
 *  every profile; the server has the last word either way. */
export function profileFits(p: SignInProfile, url: string): boolean {
  const host = hostOf(url)
  return !host || p.hosts.some((pat) => hostPattern(pat).test(host))
}

type Kind = 'form' | 'header'

interface Form {
  id: string | null
  name: string
  description: string
  hosts: string
  kind: Kind
  replaceSecret: boolean
  loginUrl: string
  username: string
  password: string
  userField: string
  passField: string
  browser: boolean
  verifyUrl: string
  success: string
  totp: string
  headerName: string
  headerValue: string
}

const EMPTY: Form = {
  id: null, name: '', description: '', hosts: '', kind: 'form', replaceSecret: true, loginUrl: '',
  username: '', password: '', userField: 'username', passField: 'password', browser: true, verifyUrl: '', success: '', totp: '',
  headerName: 'Authorization', headerValue: '',
}

function formFrom(p: SignInProfile): Form {
  return {
    ...EMPTY, id: p.id, name: p.name, description: p.description, hosts: p.hosts.join('\n'),
    kind: p.auth_kinds.includes('auth_headers') ? 'header' : 'form', replaceSecret: false,
    loginUrl: p.summary.login_url ?? '', username: p.summary.username ?? '', browser: Boolean(p.summary.browser),
    headerName: p.summary.header_names?.[0] ?? 'Authorization',
  }
}

export function SignInProfiles() {
  const canEdit = hasRole('operator')
  const [profiles, setProfiles] = useState<SignInProfile[] | null>(null)
  const [form, setForm] = useState<Form | null>(null)
  const [err, setErr] = useState<string | null>(null)
  const [ok, setOk] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const [deleting, setDeleting] = useState<SignInProfile | null>(null)

  const load = () => api.listSignInProfiles().then(setProfiles).catch((e) => setErr(errText(e)))
  useEffect(() => { void load() }, [])

  async function save() {
    if (!form) return
    setErr(null); setOk(null)
    const hosts = form.hosts.split(/[\s,]+/).filter(Boolean)
    if (!form.name.trim() || !hosts.length) { setErr('Name the profile and the hosts it is for.'); return }
    const creds = !form.replaceSecret ? {} : form.kind === 'form'
      ? { login: { login_url: form.loginUrl.trim(), username: form.username.trim(), password: form.password,
          username_field: form.userField.trim() || 'username', password_field: form.passField.trim() || 'password',
          browser: form.browser,
          verify_url: form.verifyUrl.trim() || null, success_contains: form.success.trim() || null,
          totp_secret: form.totp.trim() || null } }
      : { auth_headers: { [form.headerName.trim() || 'Authorization']: form.headerValue.trim() } }
    setBusy(true)
    try {
      const body = { name: form.name.trim(), description: form.description.trim(), hosts, ...creds }
      if (form.id) await api.updateSignInProfile(form.id, body)
      else await api.createSignInProfile(body)
      setForm(null); setOk('Saved.'); await load()
    } catch (e) { setErr(errText(e)) } finally { setBusy(false) }
  }

  async function remove() {
    if (!deleting) return
    setBusy(true)
    try { await api.deleteSignInProfile(deleting.id); setDeleting(null); await load() }
    catch (e) { setErr(errText(e)); setDeleting(null) } finally { setBusy(false) }
  }

  const set = (patch: Partial<Form>) => form && setForm({ ...form, ...patch })
  return (
    <>
      <div className="page-head">
        <h2>Sign-in profiles</h2>
        <p>One login for several targets: an SSO account many apps share, or the test account a group scan signs in with.
          A profile is used only where you pick it, and only for the hosts it names. Passwords and tokens are stored
          encrypted and never shown again.</p>
      </div>
      <Notice error={err} ok={ok} />
      {canEdit && !form && (
        <div style={{ marginBottom: 16 }}><button type="button" onClick={() => setForm(EMPTY)}>New profile</button></div>
      )}
      {form && (
        <Card title={form.id ? `Edit ${form.name}` : 'New profile'} className="sip-form">
          <div className="form-grid">
            <div><label className="fld" htmlFor="sip-name">Name</label>
              <input id="sip-name" type="text" value={form.name} onChange={(e) => set({ name: e.target.value })} /></div>
            <div><label className="fld" htmlFor="sip-desc">Description</label>
              <input id="sip-desc" type="text" value={form.description} placeholder="Staff SSO test account"
                onChange={(e) => set({ description: e.target.value })} /></div>
            <div className="full"><label className="fld" htmlFor="sip-hosts">Hosts it is for (one per line, * for a subdomain)</label>
              <textarea id="sip-hosts" rows={3} value={form.hosts} placeholder={'*.example.com\napp.example.org'}
                style={{ fontFamily: 'var(--font-mono)', fontSize: 12 }} onChange={(e) => set({ hosts: e.target.value })} /></div>
            {form.id && (
              <label className="check full"><input type="checkbox" checked={form.replaceSecret}
                onChange={(e) => set({ replaceSecret: e.target.checked })} /> Replace the stored sign-in</label>
            )}
            {form.replaceSecret && (
              <>
                <div className="full">
                  <div className="seg" role="group" aria-label="Kind of sign-in">
                    <button type="button" className={form.kind === 'form' ? 'on' : ''} onClick={() => set({ kind: 'form' })}>Username &amp; password</button>
                    <button type="button" className={form.kind === 'header' ? 'on' : ''} onClick={() => set({ kind: 'header' })}>Token header</button>
                  </div>
                </div>
                {form.kind === 'form' ? (
                  <>
                    <div className="wide"><label className="fld" htmlFor="sip-login">Login page URL</label>
                      <input id="sip-login" type="text" value={form.loginUrl} placeholder="https://sso.example.com/login"
                        onChange={(e) => set({ loginUrl: e.target.value })} /></div>
                    <div><label className="fld" htmlFor="sip-user">Username</label>
                      <input id="sip-user" type="text" value={form.username} onChange={(e) => set({ username: e.target.value })} /></div>
                    <div><label className="fld" htmlFor="sip-pass">Password</label>
                      <input id="sip-pass" type="password" autoComplete="new-password" value={form.password}
                        onChange={(e) => set({ password: e.target.value })} /></div>
                    <div><label className="fld" htmlFor="sip-verify">Check page (optional)</label>
                      <input id="sip-verify" type="text" value={form.verifyUrl} placeholder="a page only signed-in users see"
                        onChange={(e) => set({ verifyUrl: e.target.value })} /></div>
                    <div><label className="fld" htmlFor="sip-ok">Text on it when signed in (optional)</label>
                      <input id="sip-ok" type="text" value={form.success} onChange={(e) => set({ success: e.target.value })} /></div>
                    <div className="wide"><label className="fld" htmlFor="sip-totp">One-time code secret (optional)</label>
                      <input id="sip-totp" type="password" autoComplete="off" value={form.totp}
                        placeholder="base32 secret or otpauth:// link" onChange={(e) => set({ totp: e.target.value })} /></div>
                    <label className="check full"><input type="checkbox" checked={form.browser}
                      onChange={(e) => set({ browser: e.target.checked })} /> Log in with a real browser (SSO pages, JavaScript logins)</label>
                    {!form.browser && (
                      <>
                        <div><label className="fld" htmlFor="sip-uf">Username field name</label>
                          <input id="sip-uf" type="text" value={form.userField} onChange={(e) => set({ userField: e.target.value })} /></div>
                        <div><label className="fld" htmlFor="sip-pf">Password field name</label>
                          <input id="sip-pf" type="text" value={form.passField} onChange={(e) => set({ passField: e.target.value })} /></div>
                      </>
                    )}
                  </>
                ) : (
                  <>
                    <div><label className="fld" htmlFor="sip-hname">Header</label>
                      <input id="sip-hname" type="text" value={form.headerName} onChange={(e) => set({ headerName: e.target.value })} /></div>
                    <div className="wide"><label className="fld" htmlFor="sip-hval">Value</label>
                      <input id="sip-hval" type="password" autoComplete="off" value={form.headerValue} placeholder="Bearer …"
                        onChange={(e) => set({ headerValue: e.target.value })} /></div>
                  </>
                )}
              </>
            )}
          </div>
          <div style={{ display: 'flex', gap: 8, marginTop: 14 }}>
            <button type="button" disabled={busy} onClick={save}>{busy ? <span className="spinner" /> : null} Save profile</button>
            <button type="button" className="ghost" disabled={busy} onClick={() => setForm(null)}>Cancel</button>
          </div>
          <p className="hint">The login page&apos;s host must be in scope and authorized when a scan uses the profile, as for any login.</p>
        </Card>
      )}
      <Card title={`Profiles (${profiles?.length ?? 0})`} pad={false}>
        {!profiles ? <p className="muted" style={{ padding: 16 }}>Loading…</p> : profiles.length === 0 ? (
          <div style={{ padding: 16 }}><Empty>No sign-in profiles yet.</Empty></div>
        ) : (
          <table className="tbl">
            <thead><tr><th>Profile</th><th>Hosts</th><th>Signs in with</th><th>Used by</th><th>Changed</th><th /></tr></thead>
            <tbody>
              {profiles.map((p) => (
                <tr key={p.id}>
                  <td><b>{p.name}</b>{p.description && <div className="hint" style={{ margin: 0 }}>{p.description}</div>}</td>
                  <td className="mono" style={{ fontSize: 12 }}>{p.hosts.join(', ')}</td>
                  <td style={{ fontSize: 13 }}>
                    {p.summary.username ? <>{p.summary.username}{p.summary.browser ? ' (browser)' : ''}{p.summary.has_totp ? ' + code' : ''}</>
                      : p.summary.header_names ? `header ${p.summary.header_names.join(', ')}` : p.auth_kinds.join(', ')}
                    {p.summary.login_url && <div className="mono muted" style={{ fontSize: 11.5 }}>{p.summary.login_url}</div>}
                  </td>
                  <td className="muted" style={{ fontSize: 13 }}>{p.used_by.length ? p.used_by.map((t) => t.name).join(', ') : '—'}</td>
                  <td className="muted" style={{ fontSize: 12.5 }}>{relTime(p.updated_at)}</td>
                  <td style={{ whiteSpace: 'nowrap', textAlign: 'right' }}>
                    {canEdit && <>
                      <button type="button" className="ghost sm" onClick={() => setForm(formFrom(p))}>Edit</button>{' '}
                      <button type="button" className="ghost sm" onClick={() => setDeleting(p)}>Delete</button>
                    </>}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Card>
      <ConfirmDialog open={Boolean(deleting)} title={`Delete ${deleting?.name ?? 'profile'}?`} confirmLabel="Delete"
        busy={busy} onConfirm={remove} onCancel={() => setDeleting(null)}>
        <p>Scans that already ran are unaffected. A profile a saved target still uses cannot be deleted.</p>
      </ConfirmDialog>
    </>
  )
}
