import { type FormEvent, Fragment, type KeyboardEvent, useCallback, useEffect, useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { api, hasRole } from '../api'
import type {
  Asset, AssetBody, AssetCriticality, AssetEnvironment, Role, Scan, User, Verification, VerificationCheck,
  VerificationMethod, Workspace, WorkspaceMember,
} from '../types'
import { ASSET_CRITICALITIES, ASSET_ENVIRONMENTS } from '../types'
import {
  Card, CopyButton, Empty, Icon, Notice, SevChips, StatusPill, errText, fmtDateTime, relTime,
} from '../ui'

const ROLES: Role[] = ['viewer', 'operator', 'admin']
const TABS = [
  { key: 'workspaces', label: 'Workspaces' },
  { key: 'assets', label: 'Assets' },
  { key: 'verification', label: 'Ownership verification' },
] as const
type TabKey = (typeof TABS)[number]['key']

/** Workspaces, the asset inventory, and proof of target ownership. */
export function Organization() {
  const [params, setParams] = useSearchParams()
  const raw = params.get('tab')
  const tab: TabKey = TABS.some((t) => t.key === raw) ? (raw as TabKey) : 'workspaces'
  const select = (key: TabKey) => setParams(key === 'workspaces' ? {} : { tab: key }, { replace: true })

  const onKey = (e: KeyboardEvent<HTMLButtonElement>) => {
    const i = TABS.findIndex((t) => t.key === tab)
    let next = -1
    if (e.key === 'ArrowRight') next = (i + 1) % TABS.length
    else if (e.key === 'ArrowLeft') next = (i - 1 + TABS.length) % TABS.length
    if (next < 0) return
    e.preventDefault()
    select(TABS[next].key)
    document.getElementById(`org-tab-${TABS[next].key}`)?.focus()
  }

  return (
    <>
      <div className="page-head">
        <h2>Organization</h2>
        <p>Workspaces that scope who sees what, the assets you scan, and proof that each target is yours.</p>
      </div>
      <div className="seg" role="tablist" aria-label="Organization sections" style={{ marginBottom: 16 }}>
        {TABS.map((t) => (
          <button key={t.key} id={`org-tab-${t.key}`} type="button" role="tab" aria-selected={tab === t.key}
            aria-controls="org-panel" tabIndex={tab === t.key ? 0 : -1}
            className={tab === t.key ? 'on' : ''} onClick={() => select(t.key)} onKeyDown={onKey}>
            {t.label}
          </button>
        ))}
      </div>
      <div role="tabpanel" id="org-panel" aria-labelledby={`org-tab-${tab}`}>
        {tab === 'workspaces' && <Workspaces />}
        {tab === 'assets' && <Assets />}
        {tab === 'verification' && <Verifications />}
      </div>
    </>
  )
}

/* ================================================================ workspaces */
function Workspaces() {
  const isAdmin = hasRole('admin')
  const [items, setItems] = useState<Workspace[]>([])
  const [users, setUsers] = useState<User[]>([])
  const [loaded, setLoaded] = useState(false)
  const [err, setErr] = useState<string | null>(null)
  const [ok, setOk] = useState<string | null>(null)
  const [name, setName] = useState('')
  const [open, setOpen] = useState<string | null>(null)
  const [renaming, setRenaming] = useState<{ id: string; name: string } | null>(null)

  const load = useCallback(async () => {
    try { setItems(await api.listWorkspaces()); setErr(null) }
    catch (e) { setErr(errText(e)) }
    finally { setLoaded(true) }
  }, [])
  useEffect(() => { load() }, [load])
  useEffect(() => {
    if (isAdmin) api.listUsers().then(setUsers).catch(() => setUsers([]))
  }, [isAdmin])

  const create = async (e: FormEvent) => {
    e.preventDefault()
    setErr(null); setOk(null)
    try {
      const w = await api.createWorkspace(name.trim())
      setOk(`Created workspace ${w.name}.`)
      setName('')
      await load()
    } catch (e) { setErr(errText(e)) }
  }
  const rename = async () => {
    if (!renaming || !renaming.name.trim()) return
    setErr(null)
    try { await api.renameWorkspace(renaming.id, renaming.name.trim()); setRenaming(null); await load() }
    catch (e) { setErr(errText(e)) }
  }
  const remove = async (w: Workspace) => {
    if (!confirm(`Delete workspace "${w.name}"? Members lose access to its scans.`)) return
    setErr(null)
    try { await api.deleteWorkspace(w.id); if (open === w.id) setOpen(null); await load() }
    catch (e) { setErr(errText(e)) }
  }

  const list = (
    <Card title={`Workspaces (${items.length})`} pad={false}>
      {loaded && items.length === 0 ? <Empty>No workspaces yet.{isAdmin ? ' Create one to group scans and people.' : ''}</Empty> : (
        <table className="tbl">
          <thead><tr><th>Name</th><th>Created</th><th><span className="sr-only">Actions</span></th></tr></thead>
          <tbody>
            {items.map((w) => (
              <Fragment key={w.id}>
                <tr className={open === w.id ? 'expanded' : undefined}>
                  <td>
                    {renaming?.id === w.id ? (
                      <form style={{ display: 'flex', gap: 6 }} onSubmit={(e) => { e.preventDefault(); rename() }}>
                        <label className="sr-only" htmlFor={`rename-${w.id}`}>New name for {w.name}</label>
                        <input id={`rename-${w.id}`} type="text" value={renaming.name} autoFocus
                          onChange={(e) => setRenaming({ id: w.id, name: e.target.value })} />
                        <button type="submit" className="sm" disabled={!renaming.name.trim()}>Save</button>
                        <button type="button" className="ghost sm" onClick={() => setRenaming(null)}>Cancel</button>
                      </form>
                    ) : (
                      <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
                        <button type="button" className="disclosure" aria-expanded={open === w.id} aria-controls={`members-${w.id}`}
                          aria-label={`${open === w.id ? 'Hide' : 'Show'} members of ${w.name}`}
                          onClick={() => setOpen(open === w.id ? null : w.id)}>{open === w.id ? '−' : '+'}</button>
                        <b>{w.name}</b>
                      </div>
                    )}
                  </td>
                  <td className="muted" title={fmtDateTime(w.created_at)}>{relTime(w.created_at)}</td>
                  <td style={{ textAlign: 'right', whiteSpace: 'nowrap' }}>
                    {isAdmin && renaming?.id !== w.id && (
                      <>
                        <button className="ghost sm" onClick={() => setRenaming({ id: w.id, name: w.name })}>Rename</button>
                        <button className="icon sm" style={{ marginLeft: 6 }} title={`Delete ${w.name}`} aria-label={`Delete ${w.name}`}
                          onClick={() => remove(w)}><Icon.trash /></button>
                      </>
                    )}
                  </td>
                </tr>
                {open === w.id && (
                  <tr className="detail" id={`members-${w.id}`}>
                    <td colSpan={3}><Members workspace={w} users={users} isAdmin={isAdmin} /></td>
                  </tr>
                )}
              </Fragment>
            ))}
          </tbody>
        </table>
      )}
    </Card>
  )

  if (!isAdmin) return <><Notice error={err} />{list}</>
  return (
    <div className="grid" style={{ gridTemplateColumns: 'minmax(260px, 1fr) 2fr' }}>
      <Card title="Create a workspace">
        <form onSubmit={create}>
          <label className="fld" htmlFor="ws-name" style={{ marginTop: 0 }}>Name</label>
          <input id="ws-name" type="text" placeholder="e.g. Payments team" value={name} onChange={(e) => setName(e.target.value)} />
          <button type="submit" disabled={!name.trim()} style={{ marginTop: 12 }}>Create workspace</button>
        </form>
        <div role="status"><Notice error={err} ok={ok} /></div>
      </Card>
      {list}
    </div>
  )
}

function Members({ workspace, users, isAdmin }: { workspace: Workspace; users: User[]; isAdmin: boolean }) {
  const [members, setMembers] = useState<WorkspaceMember[] | null>(null)
  const [err, setErr] = useState<string | null>(null)
  const [userId, setUserId] = useState('')
  const [role, setRole] = useState<Role>('viewer')

  const load = useCallback(async () => {
    try { setMembers(await api.listMembers(workspace.id)); setErr(null) }
    catch (e) { setErr(errText(e)); setMembers([]) }
  }, [workspace.id])
  useEffect(() => { load() }, [load])

  const nameOf = (id: string) => users.find((u) => u.id === id)?.username ?? id
  const change = async (uid: string, r: Role) => {
    setErr(null)
    try { await api.setMember(workspace.id, uid, r); await load() } catch (e) { setErr(errText(e)) }
  }
  const remove = async (uid: string) => {
    if (!confirm(`Remove ${nameOf(uid)} from ${workspace.name}?`)) return
    setErr(null)
    try { await api.removeMember(workspace.id, uid); await load() } catch (e) { setErr(errText(e)) }
  }
  const add = async (e: FormEvent) => {
    e.preventDefault()
    if (!userId) return
    await change(userId, role)
    setUserId('')
  }

  const memberIds = new Set((members ?? []).map((m) => m.user_id))
  const candidates = users.filter((u) => !memberIds.has(u.id))

  return (
    <div>
      <div className="section-label" style={{ marginTop: 0 }}>Members</div>
      {members === null && <p className="muted" role="status"><span className="spinner" /> Loading members…</p>}
      {members !== null && members.length === 0 && !err && <p className="muted" style={{ fontSize: 13 }}>No members yet.</p>}
      {members !== null && members.length > 0 && (
        <table className="hdrs" style={{ maxWidth: 560 }}>
          <caption className="sr-only">Members of {workspace.name}</caption>
          <tbody>
            {members.map((m) => (
              <tr key={m.user_id}>
                <td style={{ fontWeight: 600, color: 'var(--ink)' }}>{nameOf(m.user_id)}</td>
                <td>
                  {isAdmin ? (
                    <>
                      <label className="sr-only" htmlFor={`role-${workspace.id}-${m.user_id}`}>Role of {nameOf(m.user_id)}</label>
                      <select id={`role-${workspace.id}-${m.user_id}`} value={m.role} style={{ width: 'auto', padding: '4px 8px' }}
                        onChange={(e) => change(m.user_id, e.target.value as Role)}>
                        {ROLES.map((r) => <option key={r} value={r}>{r}</option>)}
                      </select>
                    </>
                  ) : m.role}
                </td>
                <td style={{ textAlign: 'right', width: 1 }}>
                  {isAdmin && (
                    <button className="icon sm" title={`Remove ${nameOf(m.user_id)}`} aria-label={`Remove ${nameOf(m.user_id)}`}
                      onClick={() => remove(m.user_id)}><Icon.trash /></button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {isAdmin && (
        <form onSubmit={add} style={{ display: 'flex', gap: 8, alignItems: 'flex-end', flexWrap: 'wrap', marginTop: 12 }}>
          <div>
            <label className="fld" htmlFor={`add-user-${workspace.id}`} style={{ marginTop: 0 }}>Add member</label>
            <select id={`add-user-${workspace.id}`} value={userId} onChange={(e) => setUserId(e.target.value)} style={{ minWidth: 200 }}>
              <option value="">Choose a user…</option>
              {candidates.map((u) => <option key={u.id} value={u.id}>{u.username} ({u.role})</option>)}
            </select>
          </div>
          <div>
            <label className="fld" htmlFor={`add-role-${workspace.id}`} style={{ marginTop: 0 }}>Role</label>
            <select id={`add-role-${workspace.id}`} value={role} onChange={(e) => setRole(e.target.value as Role)} style={{ width: 'auto' }}>
              {ROLES.map((r) => <option key={r} value={r}>{r}</option>)}
            </select>
          </div>
          <button type="submit" className="sm" disabled={!userId}>Add</button>
        </form>
      )}
      <Notice error={err} />
    </div>
  )
}

/* ==================================================================== assets */
const EMPTY_ASSET: AssetBody = { host: '', environment: 'prod', owner: '', criticality: 'medium', tags: [], workspace_id: null }

function Assets() {
  const canWrite = hasRole('operator')
  const [assets, setAssets] = useState<Asset[]>([])
  const [workspaces, setWorkspaces] = useState<Workspace[]>([])
  const [loaded, setLoaded] = useState(false)
  const [err, setErr] = useState<string | null>(null)
  const [ok, setOk] = useState<string | null>(null)
  const [form, setForm] = useState<AssetBody>(EMPTY_ASSET)
  const [tagsText, setTagsText] = useState('')
  const [editing, setEditing] = useState<string | null>(null)
  const [open, setOpen] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  const load = useCallback(async () => {
    try { setAssets(await api.listAssets()); setErr(null) }
    catch (e) { setErr(errText(e)) }
    finally { setLoaded(true) }
  }, [])
  useEffect(() => { load() }, [load])
  useEffect(() => { api.listWorkspaces().then(setWorkspaces).catch(() => setWorkspaces([])) }, [])

  const wsName = (id: string | null) => (id ? workspaces.find((w) => w.id === id)?.name ?? id.slice(0, 8) : null)
  const reset = () => { setForm(EMPTY_ASSET); setTagsText(''); setEditing(null) }
  const startEdit = (a: Asset) => {
    setEditing(a.id)
    setForm({ host: a.host, environment: a.environment, owner: a.owner, criticality: a.criticality, tags: a.tags, workspace_id: a.workspace_id })
    setTagsText(a.tags.join(', '))
    setOk(null); setErr(null)
  }
  const submit = async (e: FormEvent) => {
    e.preventDefault()
    setBusy(true); setErr(null); setOk(null)
    const body: AssetBody = {
      ...form,
      host: form.host.trim(),
      owner: form.owner.trim(),
      tags: tagsText.split(',').map((t) => t.trim()).filter(Boolean),
      workspace_id: form.workspace_id || null,
    }
    try {
      if (editing) {
        await api.updateAsset(editing, body)
        setOk(`Updated ${body.host}.`)
      } else {
        await api.createAsset(body)
        setOk(`Added ${body.host}.`)
      }
      reset()
      await load()
    } catch (e) { setErr(errText(e)) } finally { setBusy(false) }
  }
  const remove = async (a: Asset) => {
    if (!confirm(`Delete asset ${a.host}? Its scans are kept.`)) return
    setErr(null)
    try { await api.deleteAsset(a.id); if (editing === a.id) reset(); await load() } catch (e) { setErr(errText(e)) }
  }

  const colCount = canWrite ? 7 : 6

  return (
    <div className="grid">
      {canWrite && (
        <Card title={editing ? `Edit asset` : 'Add an asset'}>
          <form onSubmit={submit}>
            <div className="row">
              <div style={{ flex: '2 1 220px' }}>
                <label className="fld" htmlFor="asset-host" style={{ marginTop: 0 }}>Host</label>
                <input id="asset-host" type="text" placeholder="app.example.com" value={form.host}
                  onChange={(e) => setForm({ ...form, host: e.target.value })} />
              </div>
              <div style={{ flex: '1 1 140px' }}>
                <label className="fld" htmlFor="asset-env" style={{ marginTop: 0 }}>Environment</label>
                <select id="asset-env" value={form.environment}
                  onChange={(e) => setForm({ ...form, environment: e.target.value as AssetEnvironment })}>
                  {ASSET_ENVIRONMENTS.map((x) => <option key={x} value={x}>{x}</option>)}
                </select>
              </div>
              <div style={{ flex: '1 1 140px' }}>
                <label className="fld" htmlFor="asset-crit" style={{ marginTop: 0 }}>Criticality</label>
                <select id="asset-crit" value={form.criticality}
                  onChange={(e) => setForm({ ...form, criticality: e.target.value as AssetCriticality })}>
                  {ASSET_CRITICALITIES.map((x) => <option key={x} value={x}>{x}</option>)}
                </select>
              </div>
            </div>
            <div className="row">
              <div>
                <label className="fld" htmlFor="asset-owner">Owner</label>
                <input id="asset-owner" type="text" placeholder="team or person" value={form.owner}
                  onChange={(e) => setForm({ ...form, owner: e.target.value })} />
              </div>
              <div>
                <label className="fld" htmlFor="asset-tags">Tags (comma-separated)</label>
                <input id="asset-tags" type="text" placeholder="pci, external" value={tagsText}
                  onChange={(e) => setTagsText(e.target.value)} />
              </div>
              {workspaces.length > 0 && (
                <div>
                  <label className="fld" htmlFor="asset-ws">Workspace</label>
                  <select id="asset-ws" value={form.workspace_id ?? ''}
                    onChange={(e) => setForm({ ...form, workspace_id: e.target.value || null })}>
                    <option value="">None</option>
                    {workspaces.map((w) => <option key={w.id} value={w.id}>{w.name}</option>)}
                  </select>
                </div>
              )}
            </div>
            <div style={{ display: 'flex', gap: 8, marginTop: 14 }}>
              <button type="submit" disabled={busy || !form.host.trim()}>
                {busy && <span className="spinner" />} {editing ? 'Save changes' : 'Add asset'}
              </button>
              {editing && <button type="button" className="ghost" onClick={reset}>Cancel</button>}
            </div>
          </form>
          <div role="status"><Notice error={err} ok={ok} /></div>
        </Card>
      )}
      {!canWrite && <Notice error={err} />}

      <Card title={`Assets (${assets.length})`} pad={false}>
        {loaded && assets.length === 0 ? <Empty>No assets in the inventory yet.</Empty> : (
          <table className="tbl">
            <thead>
              <tr>
                <th>Host</th><th>Environment</th><th>Criticality</th><th>Owner</th><th>Tags</th><th>Workspace</th>
                {canWrite && <th><span className="sr-only">Actions</span></th>}
              </tr>
            </thead>
            <tbody>
              {assets.map((a) => (
                <Fragment key={a.id}>
                  <tr className={open === a.id ? 'expanded' : undefined}>
                    <td>
                      <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
                        <button type="button" className="disclosure" aria-expanded={open === a.id} aria-controls={`asset-scans-${a.id}`}
                          aria-label={`${open === a.id ? 'Hide' : 'Show'} scan history for ${a.host}`}
                          onClick={() => setOpen(open === a.id ? null : a.id)}>{open === a.id ? '−' : '+'}</button>
                        <b className="mono" style={{ fontSize: 13 }}>{a.host}</b>
                      </div>
                    </td>
                    <td><span className="chip">{a.environment}</span></td>
                    <td>
                      <span className="chip">
                        <span className={`dot sev-${a.criticality}`} aria-hidden="true" /> {a.criticality}
                      </span>
                    </td>
                    <td>{a.owner || <span className="muted">—</span>}</td>
                    <td>
                      {a.tags.length ? (
                        <span style={{ display: 'inline-flex', gap: 4, flexWrap: 'wrap' }}>
                          {a.tags.map((t) => <span key={t} className="chip" style={{ fontSize: 11 }}>{t}</span>)}
                        </span>
                      ) : <span className="muted">—</span>}
                    </td>
                    <td>{wsName(a.workspace_id) ?? <span className="muted">—</span>}</td>
                    {canWrite && (
                      <td style={{ textAlign: 'right', whiteSpace: 'nowrap' }}>
                        <button className="ghost sm" onClick={() => startEdit(a)}>Edit</button>
                        <button className="icon sm" style={{ marginLeft: 6 }} title={`Delete ${a.host}`} aria-label={`Delete ${a.host}`}
                          onClick={() => remove(a)}><Icon.trash /></button>
                      </td>
                    )}
                  </tr>
                  {open === a.id && (
                    <tr className="detail" id={`asset-scans-${a.id}`}>
                      <td colSpan={colCount}><AssetScans asset={a} /></td>
                    </tr>
                  )}
                </Fragment>
              ))}
            </tbody>
          </table>
        )}
      </Card>
    </div>
  )
}

function AssetScans({ asset }: { asset: Asset }) {
  const [scans, setScans] = useState<Scan[] | null>(null)
  const [err, setErr] = useState<string | null>(null)
  useEffect(() => {
    let stop = false
    api.assetScans(asset.id)
      .then((s) => { if (!stop) setScans(s) })
      .catch((e) => { if (!stop) { setErr(errText(e)); setScans([]) } })
    return () => { stop = true }
  }, [asset.id])

  const ordered = [...(scans ?? [])].sort((a, b) => (b.started_at ?? '').localeCompare(a.started_at ?? ''))
  return (
    <div>
      <div className="section-label" style={{ marginTop: 0 }}>Scan history</div>
      {scans === null && <p className="muted" role="status"><span className="spinner" /> Loading scans…</p>}
      <Notice error={err} />
      {scans !== null && !err && ordered.length === 0 && <p className="muted" style={{ fontSize: 13 }}>No scans of {asset.host} yet.</p>}
      {ordered.length > 0 && (
        <ul style={{ listStyle: 'none', padding: 0, margin: '6px 0 0', display: 'grid', gap: 2 }}>
          {ordered.map((s) => (
            <li key={s.id}>
              <Link to={`/scans/${s.id}`} className="row-link" style={{ color: 'inherit' }}>
                <span style={{ flex: 1, minWidth: 0 }}>
                  <span className="mono" style={{ fontSize: 12.5 }}>{s.seed_url}</span>
                  <span className="muted" style={{ fontSize: 12, marginLeft: 8 }}>{relTime(s.started_at)}</span>
                </span>
                {s.result?.findings_by_severity ? <SevChips counts={s.result.findings_by_severity} /> : null}
                <StatusPill status={s.status} />
              </Link>
            </li>
          ))}
        </ul>
      )}
    </div>
  )
}

/* ============================================================= verification */
function Verifications() {
  const canWrite = hasRole('operator')
  const isAdmin = hasRole('admin')
  const [items, setItems] = useState<Verification[]>([])
  const [loaded, setLoaded] = useState(false)
  const [err, setErr] = useState<string | null>(null)
  const [host, setHost] = useState('')
  const [method, setMethod] = useState<VerificationMethod>('dns-txt')
  const [issued, setIssued] = useState<Verification | null>(null)
  const [busy, setBusy] = useState(false)
  const [open, setOpen] = useState<string | null>(null)

  const load = useCallback(async () => {
    try { setItems(await api.listVerifications()); setErr(null) }
    catch (e) { setErr(errText(e)) }
    finally { setLoaded(true) }
  }, [])
  useEffect(() => { load() }, [load])

  const start = async (e: FormEvent) => {
    e.preventDefault()
    setBusy(true); setErr(null)
    try {
      const v = await api.startVerification(host.trim(), method)
      setIssued(v)
      await load()
    } catch (e) { setErr(errText(e)) } finally { setBusy(false) }
  }
  const remove = async (v: Verification) => {
    if (!confirm(`Delete the verification for ${v.host}? Scans of it may be refused until it is verified again.`)) return
    setErr(null)
    try {
      await api.deleteVerification(v.host)
      if (issued?.host === v.host) setIssued(null)
      await load()
    } catch (e) { setErr(errText(e)) }
  }

  return (
    <div className="grid">
      {canWrite && (
        <Card title="Verify a host">
          <form onSubmit={start}>
            <div className="row" style={{ alignItems: 'flex-end' }}>
              <div style={{ flex: '2 1 260px' }}>
                <label className="fld" htmlFor="verify-host" style={{ marginTop: 0 }}>Host</label>
                <input id="verify-host" type="text" placeholder="example.com" value={host}
                  onChange={(e) => setHost(e.target.value)} />
              </div>
              <div style={{ flex: '0 0 auto' }}>
                <span className="fld" id="verify-method-label" style={{ display: 'block', marginTop: 0, marginBottom: 5, fontSize: 12.5, fontWeight: 550, color: 'var(--ink-2)' }}>Method</span>
                <div className="seg" role="radiogroup" aria-labelledby="verify-method-label">
                  <button type="button" role="radio" aria-checked={method === 'dns-txt'} className={method === 'dns-txt' ? 'on' : ''}
                    onClick={() => setMethod('dns-txt')}>DNS TXT record</button>
                  <button type="button" role="radio" aria-checked={method === 'http-file'} className={method === 'http-file' ? 'on' : ''}
                    onClick={() => setMethod('http-file')}>HTTP file</button>
                </div>
              </div>
              <div style={{ flex: '0 0 auto' }}>
                <button type="submit" disabled={busy || !host.trim()}>{busy && <span className="spinner" />} Get instructions</button>
              </div>
            </div>
            <p className="hint">A verified domain also covers its subdomains.</p>
          </form>
          {issued && <IssuedVerification v={issued} onChecked={load} />}
        </Card>
      )}
      <Notice error={err} />

      <Card title={`Verifications (${items.length})`} pad={false}>
        {loaded && items.length === 0 ? <Empty>No hosts have been verified yet.</Empty> : (
          <table className="tbl">
            <thead><tr><th>Host</th><th>Method</th><th>State</th><th>Verified</th><th><span className="sr-only">Actions</span></th></tr></thead>
            <tbody>
              {items.map((v) => (
                <Fragment key={v.host}>
                  <tr className={open === v.host ? 'expanded' : undefined}>
                    <td>
                      <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
                        <button type="button" className="disclosure" aria-expanded={open === v.host} aria-controls={`verif-${v.host}`}
                          aria-label={`${open === v.host ? 'Hide' : 'Show'} instructions for ${v.host}`}
                          onClick={() => setOpen(open === v.host ? null : v.host)}>{open === v.host ? '−' : '+'}</button>
                        <b className="mono" style={{ fontSize: 13 }}>{v.host}</b>
                      </div>
                    </td>
                    <td>{v.method === 'dns-txt' ? 'DNS TXT' : 'HTTP file'}</td>
                    <td><span className={`pill ${v.verified ? 'verified' : 'unverified'}`}>{v.verified ? 'verified' : 'not verified'}</span></td>
                    <td className="muted" title={fmtDateTime(v.verified_at)}>
                      {v.verified_at ? `${relTime(v.verified_at)}${v.verified_by ? ` by ${v.verified_by}` : ''}` : '—'}
                    </td>
                    <td style={{ textAlign: 'right', whiteSpace: 'nowrap' }}>
                      {isAdmin && (
                        <button className="icon sm" title={`Delete verification for ${v.host}`} aria-label={`Delete verification for ${v.host}`}
                          onClick={() => remove(v)}><Icon.trash /></button>
                      )}
                    </td>
                  </tr>
                  {open === v.host && (
                    <tr className="detail" id={`verif-${v.host}`}>
                      <td colSpan={5}><IssuedVerification v={v} onChecked={load} canCheck={canWrite} /></td>
                    </tr>
                  )}
                </Fragment>
              ))}
            </tbody>
          </table>
        )}
      </Card>
    </div>
  )
}

function IssuedVerification({ v, onChecked, canCheck = true }: {
  v: Verification; onChecked: () => Promise<void>; canCheck?: boolean
}) {
  const [result, setResult] = useState<VerificationCheck | null>(null)
  const [err, setErr] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  const check = async () => {
    setBusy(true); setErr(null); setResult(null)
    try { setResult(await api.checkVerification(v.host)); await onChecked() }
    catch (e) { setErr(errText(e)) } finally { setBusy(false) }
  }

  return (
    <div style={{ marginTop: 12 }}>
      {v.verified && <Notice ok={`${v.host} is verified.`} />}
      {v.method === 'dns-txt' ? (
        <>
          <div className="section-label">Publish this DNS TXT record</div>
          <pre className="code">{v.dns_record}</pre>
          <div style={{ marginTop: 6 }}><CopyButton text={v.dns_record} label="Copy record" /></div>
        </>
      ) : (
        <>
          <div className="section-label">Serve a file at this URL</div>
          <pre className="code">{v.http_url}</pre>
          <div style={{ marginTop: 6 }}><CopyButton text={v.http_url} label="Copy URL" /></div>
          <div className="section-label">With exactly this content</div>
          <pre className="code">{v.http_content}</pre>
          <div style={{ marginTop: 6 }}><CopyButton text={v.http_content} label="Copy content" /></div>
        </>
      )}
      {v.instructions && <p className="hint pre-wrap" style={{ marginTop: 10 }}>{v.instructions}</p>}
      {canCheck && (
        <div style={{ display: 'flex', gap: 10, alignItems: 'center', marginTop: 10, flexWrap: 'wrap' }}>
          <button type="button" className="subtle sm" disabled={busy} onClick={check}>
            {busy ? <span className="spinner" /> : <Icon.refresh />} Check now
          </button>
        </div>
      )}
      <div role="status">
        {result && (result.ok
          ? <Notice ok={`Verified. ${result.detail}`} />
          : <Notice error={`Not verified yet: ${result.detail}`} />)}
      </div>
      <Notice error={err} />
    </div>
  )
}
