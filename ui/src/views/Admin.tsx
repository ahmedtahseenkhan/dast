import { type FormEvent, Fragment, useCallback, useEffect, useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import { api, ApiError } from '../api'
import type { ApiToken, AuditEvent, IntelRefreshResult, IntelSourceStatus, Role, SessionInfo, User } from '../types'
import { Card, ConfirmDialog, CopyButton, Empty, fmtDateTime, Icon, Notice, relTime, relWhen } from '../ui'
import { AUTH_SOURCE_LABEL, SessionTable } from './Account'
import { AdminBranding, LibraryCdnSettingCard, RelatedHostsSettingCard } from './AdminBranding'
import { AdminSso } from './AdminSso'
import { Integrations } from './Integrations'

const ROLES: Role[] = ['viewer', 'operator', 'admin']
const TABS = ['users', 'tokens', 'sso', 'integrations', 'branding', 'intel', 'audit'] as const
type Tab = (typeof TABS)[number]
const errText = (e: unknown) => String(e instanceof Error ? e.message : e)

/** Administration: people, API tokens, and the audit trail. Admin role only — the
 *  API refuses these routes to anyone else, and the nav hides the page. */
export function Admin() {
  const [params, setParams] = useSearchParams()
  const tab = (TABS as readonly string[]).includes(params.get('tab') ?? '') ? (params.get('tab') as Tab) : 'users'
  const setTab = (t: Tab) => setParams(t === 'users' ? {} : { tab: t }, { replace: true })
  return (
    <>
      <div className="page-head">
        <h2>Administration</h2>
        <p>Who can use NovaScan and how they sign in, the API tokens CI and scripts use, where alerts and tickets go, and what everyone did.</p>
      </div>
      <div className="seg" role="tablist" style={{ marginBottom: 16 }}>
        {TABS.map((t) => (
          <button key={t} role="tab" aria-selected={tab === t} className={tab === t ? 'on' : ''} onClick={() => setTab(t)}>
            {t === 'users' ? 'Users' : t === 'tokens' ? 'API tokens' : t === 'sso' ? 'Single sign-on' : t === 'branding' ? 'Reports & branding' : t === 'integrations' ? 'Integrations' : t === 'intel' ? 'Intel feed' : 'Audit log'}
          </button>
        ))}
      </div>
      {tab === 'users' && <Users />}
      {tab === 'tokens' && <Tokens />}
      {tab === 'sso' && <AdminSso />}
      {tab === 'branding' && <div style={{ display: 'grid', gap: 16 }}><RelatedHostsSettingCard /><LibraryCdnSettingCard /><AdminBranding /></div>}
      {tab === 'integrations' && <Integrations />}
      {tab === 'intel' && <IntelFeed />}
      {tab === 'audit' && <Audit />}
    </>
  )
}

function Users() {
  const [users, setUsers] = useState<User[]>([])
  const [err, setErr] = useState<string | null>(null)
  const [ok, setOk] = useState<string | null>(null)
  const [username, setUsername] = useState('')
  const [email, setEmail] = useState('')
  const [password, setPassword] = useState('')
  const [role, setRole] = useState<Role>('operator')
  const [busy, setBusy] = useState(false)
  const [policyErr, setPolicyErr] = useState<string | null>(null)
  const [listErr, setListErr] = useState<string | null>(null)
  const [listOk, setListOk] = useState<string | null>(null)
  const [open, setOpen] = useState<{ id: string; panel: 'edit' | 'sessions' } | null>(null)
  const [pending, setPending] = useState<{ kind: 'delete' | 'reset'; user: User } | null>(null)
  const [pendingBusy, setPendingBusy] = useState(false)
  const [pendingErr, setPendingErr] = useState<string | null>(null)

  const load = useCallback(async () => {
    try { setUsers(await api.listUsers()); setListErr(null) } catch (e) { setListErr(errText(e)) }
  }, [])
  useEffect(() => { load() }, [load])

  const create = async (e: FormEvent) => {
    e.preventDefault()
    setBusy(true); setErr(null); setOk(null); setPolicyErr(null)
    try {
      await api.createUser({ username: username.trim(), password, role, email: email.trim() || null })
      setOk(`Created ${username.trim()} (${role}).`)
      setUsername(''); setPassword(''); setEmail('')
      await load()
    } catch (e) {
      if (e instanceof ApiError && e.status === 422) setPolicyErr(e.message)
      else setErr(errText(e))
    } finally { setBusy(false) }
  }

  const unlock = async (u: User) => {
    setListErr(null); setListOk(null)
    try { await api.unlockUser(u.id); setListOk(`Unlocked ${u.username}.`); await load() } catch (e) { setListErr(errText(e)) }
  }

  const runPending = async () => {
    if (!pending) return
    setPendingBusy(true); setPendingErr(null)
    try {
      if (pending.kind === 'delete') {
        await api.deleteUser(pending.user.id)
        setListOk(`Deleted ${pending.user.username}.`)
      } else {
        await api.resetUserMfa(pending.user.id)
        setListOk(`Reset multi-factor authentication for ${pending.user.username}; they were signed out everywhere.`)
      }
      setPending(null)
      await load()
    } catch (e) { setPendingErr(errText(e)) } finally { setPendingBusy(false) }
  }

  const toggle = (id: string, panel: 'edit' | 'sessions') =>
    setOpen(open?.id === id && open.panel === panel ? null : { id, panel })

  return (
    <div className="grid">
      <Card title="Add a user">
        <form onSubmit={create}>
          <div className="row">
            <div>
              <label className="fld" htmlFor="new-username" style={{ marginTop: 0 }}>Username</label>
              <input id="new-username" type="text" autoComplete="off" value={username} onChange={(e) => setUsername(e.target.value)} />
            </div>
            <div>
              <label className="fld" htmlFor="new-email" style={{ marginTop: 0 }}>Email <span className="muted">(optional)</span></label>
              <input id="new-email" type="email" autoComplete="off" value={email} onChange={(e) => setEmail(e.target.value)} />
            </div>
            <div>
              <label className="fld" htmlFor="new-password" style={{ marginTop: 0 }}>Password</label>
              <input id="new-password" type="password" autoComplete="new-password" value={password}
                aria-invalid={!!policyErr || undefined} aria-describedby={policyErr ? 'new-password-err' : undefined}
                onChange={(e) => { setPassword(e.target.value); setPolicyErr(null) }} />
            </div>
            <div>
              <label className="fld" htmlFor="new-role" style={{ marginTop: 0 }}>Role</label>
              <select id="new-role" value={role} onChange={(e) => setRole(e.target.value as Role)}>
                {ROLES.map((r) => <option key={r} value={r}>{r}</option>)}
              </select>
            </div>
          </div>
          <p className="hint">Viewer: read only. Operator: also runs scans and triages. Admin: also manages users, tokens, sign-on and workspaces.</p>
          {policyErr && <div className="notice err" id="new-password-err" role="alert">{policyErr}</div>}
          <button type="submit" disabled={busy || !username.trim() || !password} style={{ marginTop: 10 }}>
            {busy ? <><span className="spinner" /> Creating…</> : 'Create user'}
          </button>
        </form>
        <div aria-live="polite"><Notice error={err} ok={ok} /></div>
      </Card>
      <Card title={`Users (${users.length})`} pad={false} right={<button className="ghost sm" onClick={load}><Icon.refresh /> Refresh</button>}>
        <div aria-live="polite" style={{ padding: listErr || listOk ? '0 14px 10px' : 0 }}><Notice error={listErr} ok={listOk} /></div>
        {users.length === 0 ? <Empty>No users.</Empty> : (
          <div style={{ overflowX: 'auto' }}>
            <table className="tbl">
              <thead>
                <tr>
                  <th>User</th><th>Role</th><th>Sign-in</th><th>MFA</th><th>Locked</th><th>Break-glass</th><th>Created</th>
                  <th><span className="sr-only">Actions</span></th>
                </tr>
              </thead>
              <tbody>
                {users.map((u) => {
                  const isOpen = open?.id === u.id
                  return (
                    <Fragment key={u.id}>
                      <tr className={isOpen ? 'expanded' : ''}>
                        <td>
                          <span style={{ fontWeight: 600 }}>{u.username}</span>
                          {u.disabled && <span className="chip" style={{ marginLeft: 6 }}>disabled</span>}
                          {u.email && <div className="muted" style={{ fontSize: 12 }}>{u.email}</div>}
                        </td>
                        <td>{u.role}</td>
                        <td title={AUTH_SOURCE_LABEL[u.auth_source ?? 'local']}>{SOURCE_SHORT[u.auth_source ?? 'local'] ?? u.auth_source}</td>
                        <td>{u.mfa_enabled ? <span className="chip ok">on</span> : <span className="muted">off</span>}</td>
                        <td>
                          {u.locked
                            ? <span className="chip warn" title={fmtDateTime(u.locked_until)}>until {u.locked_until ? new Date(u.locked_until).toLocaleTimeString() : '—'}</span>
                            : <span className="muted">no{u.failed_logins ? ` (${u.failed_logins} failed)` : ''}</span>}
                        </td>
                        <td>{u.break_glass ? <span className="chip warn">yes</span> : <span className="muted">no</span>}</td>
                        <td className="muted" title={fmtDateTime(u.created_at)}>{relTime(u.created_at)}</td>
                        <td style={{ textAlign: 'right', whiteSpace: 'nowrap' }}>
                          <span style={{ display: 'inline-flex', gap: 6 }}>
                            {u.locked && <button type="button" className="ghost sm" onClick={() => unlock(u)} aria-label={`Unlock ${u.username}`}>Unlock</button>}
                            {u.mfa_enabled && (
                              <button type="button" className="ghost sm" aria-label={`Reset MFA for ${u.username}`}
                                onClick={() => { setPendingErr(null); setPending({ kind: 'reset', user: u }) }}>Reset MFA</button>
                            )}
                            <button type="button" className="ghost sm" aria-expanded={isOpen && open?.panel === 'sessions'}
                              aria-label={`Sessions of ${u.username}`} onClick={() => toggle(u.id, 'sessions')}>Sessions</button>
                            <button type="button" className="ghost sm" aria-expanded={isOpen && open?.panel === 'edit'}
                              aria-label={`Edit ${u.username}`} onClick={() => toggle(u.id, 'edit')}>Edit</button>
                            <button type="button" className="icon sm" title={`Delete ${u.username}`} aria-label={`Delete ${u.username}`}
                              onClick={() => { setPendingErr(null); setPending({ kind: 'delete', user: u }) }}>
                              <Icon.trash />
                            </button>
                          </span>
                        </td>
                      </tr>
                      {isOpen && (
                        <tr className="detail">
                          <td colSpan={8}>
                            {open.panel === 'edit'
                              ? <EditUser user={u} onSaved={async (msg) => { setOpen(null); setListOk(msg); await load() }} onCancel={() => setOpen(null)} />
                              : <UserSessions user={u} />}
                          </td>
                        </tr>
                      )}
                    </Fragment>
                  )
                })}
              </tbody>
            </table>
          </div>
        )}
      </Card>
      <ConfirmDialog
        open={pending !== null}
        title={pending?.kind === 'reset' ? `Reset MFA for ${pending.user.username}?` : `Delete ${pending?.user.username ?? ''}?`}
        confirmLabel={pending?.kind === 'reset' ? 'Reset MFA' : 'Delete user'}
        busy={pendingBusy} error={pendingErr}
        onCancel={() => setPending(null)} onConfirm={runPending}>
        {pending?.kind === 'reset'
          ? 'This removes their authenticator and recovery codes and signs them out everywhere. Use it when they lost their device; if their role requires MFA they will set it up again at next sign-in.'
          : 'Their sessions stop working immediately, and their workspace memberships are removed.'}
      </ConfirmDialog>
    </div>
  )
}

const SOURCE_SHORT: Record<string, string> = { local: 'password', oidc: 'OIDC', saml: 'SAML', scim: 'SCIM' }

function EditUser({ user, onSaved, onCancel }: { user: User; onSaved: (msg: string) => void; onCancel: () => void }) {
  const [role, setRole] = useState<Role>(user.role)
  const [disabled, setDisabled] = useState(user.disabled)
  const [breakGlass, setBreakGlass] = useState(!!user.break_glass)
  const [email, setEmail] = useState(user.email ?? '')
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState<string | null>(null)
  const p = `edit-${user.id}`

  const save = async (e: FormEvent) => {
    e.preventDefault()
    setBusy(true); setErr(null)
    try {
      await api.updateUser(user.id, {
        role, disabled, break_glass: breakGlass, email: email.trim() || null,
      })
      onSaved(`Saved ${user.username}.${disabled && !user.disabled ? ' Their sessions were signed out.' : ''}`)
    } catch (e2) {
      setErr(e2 instanceof ApiError && e2.status === 409 ? `Not saved: ${e2.message}.` : errText(e2))
    } finally { setBusy(false) }
  }

  return (
    <form onSubmit={save} style={{ padding: '6px 2px' }}>
      <div className="row" style={{ alignItems: 'flex-end' }}>
        <div>
          <label className="fld" htmlFor={`${p}-role`} style={{ marginTop: 0 }}>Role</label>
          <select id={`${p}-role`} value={role} onChange={(e) => setRole(e.target.value as Role)}
            aria-invalid={(!!err && role !== user.role) || undefined}>
            {ROLES.map((r) => <option key={r} value={r}>{r}</option>)}
          </select>
        </div>
        <div>
          <label className="fld" htmlFor={`${p}-email`} style={{ marginTop: 0 }}>Email</label>
          <input id={`${p}-email`} type="email" value={email} onChange={(e) => setEmail(e.target.value)} />
        </div>
      </div>
      <div className="row" style={{ marginTop: 12 }}>
        <label className="check" style={{ flex: 'none' }}>
          <input type="checkbox" checked={disabled} onChange={(e) => setDisabled(e.target.checked)} />
          Disabled (signs them out everywhere)
        </label>
        <label className="check" style={{ flex: 'none' }}>
          <input type="checkbox" checked={breakGlass} onChange={(e) => setBreakGlass(e.target.checked)} />
          Break-glass (may use a password when sign-in is SSO-only; hidden from SCIM)
        </label>
      </div>
      <div className="row" style={{ marginTop: 12 }}>
        <button type="submit" className="sm" disabled={busy} style={{ flex: 'none' }}>{busy ? 'Saving…' : 'Save changes'}</button>
        <button type="button" className="ghost sm" onClick={onCancel} style={{ flex: 'none' }}>Cancel</button>
      </div>
      <div aria-live="polite"><Notice error={err} /></div>
    </form>
  )
}

function UserSessions({ user }: { user: User }) {
  const [sessions, setSessions] = useState<SessionInfo[] | null>(null)
  const [err, setErr] = useState<string | null>(null)
  const [ok, setOk] = useState<string | null>(null)

  const load = useCallback(async () => {
    try { setSessions(await api.listSessions(user.id)); setErr(null) } catch (e) { setErr(errText(e)) }
  }, [user.id])
  useEffect(() => { load() }, [load])

  const revoke = async (s: SessionInfo) => {
    setErr(null); setOk(null)
    try { await api.revokeSession(s.id); setOk(`Signed out session ${s.prefix}….`); await load() } catch (e) { setErr(errText(e)) }
  }

  return (
    <div>
      <div className="section-label" style={{ marginTop: 0 }}>Active sessions of {user.username}</div>
      <div aria-live="polite"><Notice error={err} ok={ok} /></div>
      {sessions === null ? <div role="status" className="muted"><span className="spinner" /> Loading…</div>
        : sessions.length === 0 ? <p className="muted">No active sessions.</p>
        : <SessionTable sessions={sessions} onRevoke={revoke} currentLabel="Your session" />}
    </div>
  )
}

function Tokens() {
  const [tokens, setTokens] = useState<ApiToken[]>([])
  const [err, setErr] = useState<string | null>(null)
  const [name, setName] = useState('')
  const [role, setRole] = useState<Role>('operator')
  const [days, setDays] = useState('')
  const [created, setCreated] = useState<ApiToken | null>(null)
  const [pending, setPending] = useState<ApiToken | null>(null)
  const [pendingBusy, setPendingBusy] = useState(false)
  const [pendingErr, setPendingErr] = useState<string | null>(null)

  const load = useCallback(async () => {
    try { setTokens(await api.listTokens()); setErr(null) } catch (e) { setErr(errText(e)) }
  }, [])
  useEffect(() => { load() }, [load])

  const daysNum = days.trim() === '' ? undefined : Number(days)
  const daysInvalid = daysNum !== undefined && (!Number.isInteger(daysNum) || daysNum < 1 || daysNum > 3650)

  const create = async (e: FormEvent) => {
    e.preventDefault()
    if (daysInvalid) return
    setErr(null)
    try {
      setCreated(await api.createToken(name.trim(), role, daysNum))
      setName(''); setDays('')
      await load()
    } catch (e) { setErr(errText(e)) }
  }
  const revoke = async () => {
    if (!pending) return
    setPendingBusy(true); setPendingErr(null)
    try { await api.revokeToken(pending.id); setPending(null); await load() } catch (e) { setPendingErr(errText(e)) } finally { setPendingBusy(false) }
  }

  return (
    <div className="grid g-2" style={{ alignItems: 'start' }}>
      <Card title="Create an API token">
        <form onSubmit={create}>
          <label className="fld" htmlFor="token-name" style={{ marginTop: 0 }}>Name</label>
          <input id="token-name" type="text" placeholder="e.g. github-actions" value={name} onChange={(e) => setName(e.target.value)} />
          <label className="fld" htmlFor="token-role">Role</label>
          <select id="token-role" value={role} onChange={(e) => setRole(e.target.value as Role)}>
            {ROLES.map((r) => <option key={r} value={r}>{r}</option>)}
          </select>
          <label className="fld" htmlFor="token-days">Expires after (days)</label>
          <input id="token-days" type="number" min={1} max={3650} step={1} placeholder="never" value={days}
            aria-invalid={daysInvalid || undefined} aria-describedby="token-days-hint" onChange={(e) => setDays(e.target.value)} />
          <p className="hint" id="token-days-hint" style={daysInvalid ? { color: 'var(--crit)' } : undefined}>
            {daysInvalid ? 'Use a whole number from 1 to 3650.' : 'Leave empty for a token that does not expire.'}
          </p>
          <button type="submit" disabled={!name.trim() || daysInvalid} style={{ marginTop: 8 }}>Create token</button>
        </form>
        {created?.token && (
          <div className="notice ok" role="status" style={{ marginTop: 12 }}>
            <b>Copy this token now.</b> It is shown once and cannot be retrieved later.
            {created.expires_at && <> It expires {fmtDateTime(created.expires_at)}.</>}
            <pre className="code" style={{ marginTop: 8 }}>{created.token}</pre>
            <div style={{ marginTop: 6 }}><CopyButton text={created.token} /></div>
          </div>
        )}
        <div aria-live="polite"><Notice error={err} /></div>
      </Card>
      <Card title={`Tokens (${tokens.length})`} pad={false}>
        {tokens.length === 0 ? <Empty>No tokens.</Empty> : (
          <div style={{ overflowX: 'auto' }}>
            <table className="tbl">
              <thead><tr><th>Name</th><th>Kind</th><th>Prefix</th><th>Role</th><th>Created</th><th>Expires</th><th>Last used</th><th><span className="sr-only">Actions</span></th></tr></thead>
              <tbody>
                {tokens.map((t) => {
                  const expired = !!t.expires_at && new Date(t.expires_at).getTime() <= Date.now()
                  return (
                    <tr key={t.id}>
                      <td style={{ fontWeight: 600 }}>{t.name}</td>
                      <td>{t.kind === 'scim' ? <span className="chip">SCIM</span> : <span className="muted">API</span>}</td>
                      <td className="mono">{t.prefix}…</td>
                      <td>{t.kind === 'scim' ? <span className="muted">—</span> : t.role}</td>
                      <td className="muted" title={fmtDateTime(t.created_at)}>{relTime(t.created_at ?? null)}</td>
                      <td title={fmtDateTime(t.expires_at)}>
                        {!t.expires_at ? <span className="muted">never</span>
                          : expired ? <span className="chip warn">expired</span> : <span className="muted">{relWhen(t.expires_at)}</span>}
                      </td>
                      <td className="muted" title={fmtDateTime(t.last_used_at)}>{t.last_used_at ? relTime(t.last_used_at) : 'never'}</td>
                      <td style={{ textAlign: 'right' }}>
                        <button className="icon sm" title={`Revoke ${t.name}`} aria-label={`Revoke ${t.name}`}
                          onClick={() => { setPendingErr(null); setPending(t) }}>
                          <Icon.trash />
                        </button>
                      </td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
        )}
      </Card>
      <ConfirmDialog open={pending !== null} title={`Revoke token "${pending?.name ?? ''}"?`} confirmLabel="Revoke"
        busy={pendingBusy} error={pendingErr} onCancel={() => setPending(null)} onConfirm={revoke}>
        Anything using it stops working immediately.
      </ConfirmDialog>
    </div>
  )
}

function Audit() {
  const [events, setEvents] = useState<AuditEvent[]>([])
  const [err, setErr] = useState<string | null>(null)
  const [q, setQ] = useState('')
  const [limit, setLimit] = useState(200)
  const [open, setOpen] = useState<number | null>(null)

  const load = useCallback(async () => {
    try { setEvents(await api.listAudit(limit)); setErr(null) } catch (e) { setErr(errText(e)) }
  }, [limit])
  useEffect(() => { load() }, [load])

  const needle = q.trim().toLowerCase()
  const shown = [...events].reverse().filter((e) =>
    !needle || `${e.event} ${e.target ?? ''} ${JSON.stringify(e.detail)}`.toLowerCase().includes(needle))

  return (
    <Card title="Audit log" pad={false} right={
      <span style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
        <label className="sr-only" htmlFor="audit-limit">Events to load</label>
        <select id="audit-limit" value={limit} onChange={(e) => setLimit(Number(e.target.value))} style={{ width: 'auto' }}>
          {[200, 1000, 5000].map((n) => <option key={n} value={n}>last {n}</option>)}
        </select>
        <button className="ghost sm" onClick={load}><Icon.refresh /> Refresh</button>
      </span>
    }>
      <div style={{ padding: '12px 14px', borderBottom: '1px solid var(--line-2)' }}>
        <label className="sr-only" htmlFor="audit-search">Filter events</label>
        <input id="audit-search" type="text" placeholder="Filter by event, target or detail…" value={q} onChange={(e) => setQ(e.target.value)} />
      </div>
      <Notice error={err} />
      {shown.length === 0 ? <Empty>No events.</Empty> : (
        <table className="tbl">
          <thead><tr><th>When</th><th>Event</th><th>Target</th><th>Detail</th></tr></thead>
          <tbody>
            {shown.map((e, i) => (
              <tr key={`${e.timestamp}-${i}`}>
                <td className="muted" style={{ whiteSpace: 'nowrap' }} title={e.timestamp}>{relTime(e.timestamp)}</td>
                <td className="mono" style={{ fontSize: 12.5 }}>{e.event}</td>
                <td className="mono" style={{ fontSize: 12.5 }}>{e.target ?? '—'}</td>
                <td>
                  {Object.keys(e.detail || {}).length === 0 ? <span className="muted">—</span> : (
                    <>
                      <button className="ghost sm" aria-expanded={open === i} onClick={() => setOpen(open === i ? null : i)}>
                        {open === i ? 'Hide' : 'Show'}
                      </button>
                      {open === i && <pre className="code">{JSON.stringify(e.detail, null, 2)}</pre>}
                    </>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </Card>
  )
}

/** Vulnerability-intelligence feed: per-source freshness and a manual refresh from
 *  OSV.dev and NVD. Offline installs keep the bundled seed data. Admin only. */
function IntelFeed() {
  const [sources, setSources] = useState<IntelSourceStatus[]>([])
  const [err, setErr] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const [only, setOnly] = useState('')
  const [summary, setSummary] = useState<IntelRefreshResult | null>(null)

  const load = useCallback(async () => {
    try { setSources(await api.intelStatus().then((s) => s.sources)); setErr(null) }
    catch (e) { setErr(errText(e)) }
  }, [])
  useEffect(() => { load() }, [load])

  const refresh = async () => {
    setBusy(true); setErr(null); setSummary(null)
    const products = only.split(',').map((p) => p.trim()).filter(Boolean)
    try {
      const res = await api.intelRefresh(products.length ? products : undefined)
      setSummary(res)
      setSources(res.sources)
    } catch (e) { setErr(errText(e)) } finally { setBusy(false) }
  }

  const errorCount = Object.keys(summary?.errors ?? {}).length

  return (
    <div className="grid">
      <Card title="Refresh the feed">
        <p className="muted" style={{ marginTop: 0 }}>
          A manual refresh reaches out to <b>OSV.dev</b> (package ecosystems) and <b>NVD</b>
          {' '}(server software) and merges fresh component→CVE data so later scans correlate
          against it. It degrades gracefully offline: a source that cannot be reached keeps its
          bundled data and is recorded below — the refresh still succeeds. Air-gapped installs
          run on the bundled seed and never need this.
        </p>
        <label className="fld" htmlFor="intel-only">Limit to products <span className="muted">(optional, comma-separated)</span></label>
        <input id="intel-only" type="text" value={only} placeholder="e.g. jQuery, nginx — blank refreshes every product"
          onChange={(e) => setOnly(e.target.value)} style={{ maxWidth: 420 }} />
        <p className="hint">Restricts the pull to these product names; leave blank to refresh everything.</p>
        <button onClick={refresh} disabled={busy} style={{ marginTop: 10 }}>
          {busy ? <><span className="spinner" /> Refreshing…</> : <><Icon.refresh /> Refresh now</>}
        </button>
        {summary && (
          <div className={`notice ${errorCount ? '' : 'ok'}`} role="status" style={{ marginTop: 12 }}>
            {summary.changed ? 'Feed updated.' : 'Feed already current — no change.'}{' '}
            {summary.records} record{summary.records === 1 ? '' : 's'} across {summary.products} product{summary.products === 1 ? '' : 's'}.
            {errorCount > 0 && (
              <div style={{ marginTop: 6, color: 'var(--crit)' }}>
                {errorCount} source{errorCount === 1 ? '' : 's'} could not be reached:{' '}
                {Object.entries(summary.errors).map(([s, m]) => `${s}: ${m}`).join('; ')}
              </div>
            )}
          </div>
        )}
        <div aria-live="polite"><Notice error={err} /></div>
      </Card>

      <Card title="Sources" pad={false} right={<button className="ghost sm" onClick={load}><Icon.refresh /> Refresh status</button>}>
        {sources.length === 0 ? <Empty>No feed metadata yet — run a refresh.</Empty> : (
          <div style={{ overflowX: 'auto' }}>
            <table className="tbl">
              <thead>
                <tr><th>Source</th><th>Records</th><th>Last fetched</th><th>Last success</th><th>Content hash</th><th>Last error</th></tr>
              </thead>
              <tbody>
                {sources.map((s) => (
                  <tr key={s.source}>
                    <td style={{ fontWeight: 600 }}>{s.source}</td>
                    <td>{s.record_count}</td>
                    <td className="muted" title={fmtDateTime(s.last_fetched_at)}>{relTime(s.last_fetched_at)}</td>
                    <td className="muted" title={fmtDateTime(s.last_success_at)}>{relTime(s.last_success_at)}</td>
                    <td className="mono" style={{ fontSize: 12 }}>{s.content_hash ? `${s.content_hash.slice(0, 12)}…` : '—'}</td>
                    <td style={{ color: s.last_error ? 'var(--crit)' : undefined }}>{s.last_error || <span className="muted">—</span>}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
    </div>
  )
}
