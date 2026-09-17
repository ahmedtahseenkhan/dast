import { type FormEvent, useCallback, useEffect, useState } from 'react'
import { api } from '../api'
import type { ApiToken, AuditEvent, Role, User } from '../types'
import { Card, Empty, Icon, Notice, relTime } from '../ui'
import { Integrations } from './Integrations'

const ROLES: Role[] = ['viewer', 'operator', 'admin']
const errText = (e: unknown) => String(e instanceof Error ? e.message : e)

/** Administration: people, API tokens, and the audit trail. Admin role only — the
 *  API refuses these routes to anyone else, and the nav hides the page. */
export function Admin() {
  const [tab, setTab] = useState<'users' | 'tokens' | 'integrations' | 'audit'>('users')
  return (
    <>
      <div className="page-head">
        <h2>Administration</h2>
        <p>Who can use NovaScan, the API tokens CI and scripts use, where alerts and tickets go, and what everyone did.</p>
      </div>
      <div className="seg" role="tablist" style={{ marginBottom: 16 }}>
        {(['users', 'tokens', 'integrations', 'audit'] as const).map((t) => (
          <button key={t} role="tab" aria-selected={tab === t} className={tab === t ? 'on' : ''} onClick={() => setTab(t)}>
            {t === 'users' ? 'Users' : t === 'tokens' ? 'API tokens' : t === 'integrations' ? 'Integrations' : 'Audit log'}
          </button>
        ))}
      </div>
      {tab === 'users' && <Users />}
      {tab === 'tokens' && <Tokens />}
      {tab === 'integrations' && <Integrations />}
      {tab === 'audit' && <Audit />}
    </>
  )
}

function Users() {
  const [users, setUsers] = useState<User[]>([])
  const [err, setErr] = useState<string | null>(null)
  const [ok, setOk] = useState<string | null>(null)
  const [username, setUsername] = useState('')
  const [password, setPassword] = useState('')
  const [role, setRole] = useState<Role>('operator')
  const [busy, setBusy] = useState(false)

  const load = useCallback(async () => {
    try { setUsers(await api.listUsers()); setErr(null) } catch (e) { setErr(errText(e)) }
  }, [])
  useEffect(() => { load() }, [load])

  const create = async (e: FormEvent) => {
    e.preventDefault()
    setBusy(true); setErr(null); setOk(null)
    try {
      await api.createUser(username.trim(), password, role)
      setOk(`Created ${username.trim()} (${role}).`)
      setUsername(''); setPassword('')
      await load()
    } catch (e) { setErr(errText(e)) } finally { setBusy(false) }
  }
  const remove = async (u: User) => {
    if (!confirm(`Delete user ${u.username}? Their sessions stop working immediately.`)) return
    try { await api.deleteUser(u.id); await load() } catch (e) { setErr(errText(e)) }
  }

  return (
    <div className="grid g-2">
      <Card title="Add a user">
        <form onSubmit={create}>
          <label className="fld" htmlFor="new-username">Username</label>
          <input id="new-username" type="text" autoComplete="off" value={username} onChange={(e) => setUsername(e.target.value)} />
          <label className="fld" htmlFor="new-password" style={{ marginTop: 10 }}>Password</label>
          <input id="new-password" type="password" autoComplete="new-password" value={password} onChange={(e) => setPassword(e.target.value)} />
          <label className="fld" htmlFor="new-role" style={{ marginTop: 10 }}>Role</label>
          <select id="new-role" value={role} onChange={(e) => setRole(e.target.value as Role)}>
            {ROLES.map((r) => <option key={r} value={r}>{r}</option>)}
          </select>
          <p className="hint">Viewer: read only. Operator: also runs scans and triages. Admin: also manages users, tokens and workspaces.</p>
          <button type="submit" disabled={busy || !username.trim() || password.length < 8} style={{ marginTop: 8 }}>
            Create user
          </button>
          {password.length > 0 && password.length < 8 && <p className="hint">Use at least 8 characters.</p>}
        </form>
        <Notice error={err} ok={ok} />
      </Card>
      <Card title={`Users (${users.length})`} pad={false}>
        {users.length === 0 ? <Empty>No users.</Empty> : (
          <table className="tbl">
            <thead><tr><th>User</th><th>Role</th><th>Created</th><th><span className="sr-only">Actions</span></th></tr></thead>
            <tbody>
              {users.map((u) => (
                <tr key={u.id}>
                  <td style={{ fontWeight: 600 }}>{u.username}{u.disabled && <span className="chip" style={{ marginLeft: 6 }}>disabled</span>}</td>
                  <td>{u.role}</td>
                  <td className="muted">{relTime(u.created_at)}</td>
                  <td style={{ textAlign: 'right' }}>
                    <button className="icon sm" title={`Delete ${u.username}`} aria-label={`Delete ${u.username}`} onClick={() => remove(u)}>
                      <Icon.trash />
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Card>
    </div>
  )
}

function Tokens() {
  const [tokens, setTokens] = useState<ApiToken[]>([])
  const [err, setErr] = useState<string | null>(null)
  const [name, setName] = useState('')
  const [role, setRole] = useState<Role>('operator')
  const [created, setCreated] = useState<ApiToken | null>(null)
  const [copied, setCopied] = useState(false)

  const load = useCallback(async () => {
    try { setTokens(await api.listTokens()); setErr(null) } catch (e) { setErr(errText(e)) }
  }, [])
  useEffect(() => { load() }, [load])

  const create = async (e: FormEvent) => {
    e.preventDefault()
    setErr(null); setCopied(false)
    try {
      setCreated(await api.createToken(name.trim(), role))
      setName('')
      await load()
    } catch (e) { setErr(errText(e)) }
  }
  const revoke = async (t: ApiToken) => {
    if (!confirm(`Revoke token "${t.name}"? Anything using it stops working immediately.`)) return
    try { await api.revokeToken(t.id); await load() } catch (e) { setErr(errText(e)) }
  }
  const copy = async () => {
    if (!created?.token) return
    try { await navigator.clipboard.writeText(created.token); setCopied(true) } catch { /* clipboard blocked */ }
  }

  return (
    <div className="grid g-2">
      <Card title="Create an API token">
        <form onSubmit={create}>
          <label className="fld" htmlFor="token-name">Name</label>
          <input id="token-name" type="text" placeholder="e.g. github-actions" value={name} onChange={(e) => setName(e.target.value)} />
          <label className="fld" htmlFor="token-role" style={{ marginTop: 10 }}>Role</label>
          <select id="token-role" value={role} onChange={(e) => setRole(e.target.value as Role)}>
            {ROLES.map((r) => <option key={r} value={r}>{r}</option>)}
          </select>
          <button type="submit" disabled={!name.trim()} style={{ marginTop: 12 }}>Create token</button>
        </form>
        {created?.token && (
          <div className="notice ok" role="status" style={{ marginTop: 12 }}>
            <b>Copy this token now.</b> It is shown once and cannot be retrieved later.
            <pre className="code" style={{ marginTop: 8 }}>{created.token}</pre>
            <button type="button" className="ghost sm" onClick={copy} style={{ marginTop: 6 }}>{copied ? 'Copied' : 'Copy'}</button>
          </div>
        )}
        <Notice error={err} />
      </Card>
      <Card title={`Tokens (${tokens.length})`} pad={false}>
        {tokens.length === 0 ? <Empty>No tokens.</Empty> : (
          <table className="tbl">
            <thead><tr><th>Name</th><th>Prefix</th><th>Role</th><th>Created</th><th><span className="sr-only">Actions</span></th></tr></thead>
            <tbody>
              {tokens.map((t) => (
                <tr key={t.id}>
                  <td style={{ fontWeight: 600 }}>{t.name}</td>
                  <td className="mono">{t.prefix}…</td>
                  <td>{t.role}</td>
                  <td className="muted">{relTime(t.created_at ?? null)}</td>
                  <td style={{ textAlign: 'right' }}>
                    <button className="icon sm" title={`Revoke ${t.name}`} aria-label={`Revoke ${t.name}`} onClick={() => revoke(t)}>
                      <Icon.trash />
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Card>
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
