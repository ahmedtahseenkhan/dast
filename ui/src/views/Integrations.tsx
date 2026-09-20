import { type FormEvent, Fragment, useCallback, useEffect, useState } from 'react'
import { ApiError, api } from '../api'
import type {
  ConfigValue, Integration, IntegrationKind, IntegrationRules, IntegrationTestResult, NotifyEvent, Workspace,
} from '../types'
import { CHANNEL_KINDS, NOTIFY_EVENTS, SEVERITIES, SIEM_EVENTS, SIEM_KINDS, TRACKER_KINDS } from '../types'
import { Card, Empty, Icon, Notice, errText, relTime } from '../ui'
import { invalidateTrackers } from './Tickets'

type FieldType = 'text' | 'secret' | 'number' | 'bool' | 'list' | 'headers' | 'select' | 'facility'
interface FieldSpec {
  key: string
  label: string
  type: FieldType
  required?: boolean
  placeholder?: string
  hint?: string
  default?: string | boolean
  options?: { value: string; label: string }[]
  /** Only shown (and sent) when this returns true for the current form values. */
  showIf?: (values: FormValues) => boolean
}

const KIND_LABEL: Record<IntegrationKind, string> = {
  slack: 'Slack', webhook: 'Webhook', teams: 'Microsoft Teams', email: 'Email (SMTP)',
  jira: 'Jira', github: 'GitHub Issues', gitlab: 'GitLab Issues', linear: 'Linear',
  splunk_hec: 'Splunk HEC', syslog: 'Syslog (CEF / LEEF)', http_ndjson: 'HTTP NDJSON collector',
  elastic: 'Elasticsearch', sentinel: 'Microsoft Sentinel',
}

const EVENT_LABEL: Partial<Record<NotifyEvent, string>> = {
  'finding.all': 'Every finding of a completed scan',
}

const FIELDS: Record<IntegrationKind, FieldSpec[]> = {
  webhook: [
    { key: 'url', label: 'URL', type: 'text', required: true, placeholder: 'https://hooks.example.com/novascan' },
    { key: 'secret', label: 'Signing secret', type: 'secret', hint: 'Optional. Used to sign each delivery.' },
    { key: 'headers', label: 'Extra headers (one "Name: value" per line)', type: 'headers', placeholder: 'X-Api-Key: …' },
  ],
  slack: [{ key: 'url', label: 'Incoming webhook URL', type: 'secret', required: true, placeholder: 'https://hooks.slack.com/services/…' }],
  teams: [{ key: 'url', label: 'Incoming webhook URL', type: 'secret', required: true, placeholder: 'https://…webhook.office.com/…' }],
  email: [
    { key: 'host', label: 'SMTP host', type: 'text', required: true, placeholder: 'smtp.example.com' },
    { key: 'port', label: 'Port', type: 'number', placeholder: '587' },
    { key: 'username', label: 'Username', type: 'text' },
    { key: 'password', label: 'Password', type: 'secret' },
    { key: 'starttls', label: 'STARTTLS', type: 'bool', default: true },
    { key: 'ssl', label: 'Implicit TLS (SSL)', type: 'bool', default: false },
    { key: 'from_addr', label: 'From address', type: 'text', required: true, placeholder: 'novascan@example.com' },
    { key: 'to', label: 'Recipients (comma or one per line)', type: 'list', required: true, placeholder: 'secops@example.com' },
  ],
  jira: [
    { key: 'base_url', label: 'Base URL', type: 'text', required: true, placeholder: 'https://acme.atlassian.net' },
    { key: 'email', label: 'Account email', type: 'text', required: true },
    { key: 'api_token', label: 'API token', type: 'secret', required: true },
    { key: 'project_key', label: 'Project key', type: 'text', required: true, placeholder: 'SEC' },
    { key: 'issue_type', label: 'Issue type', type: 'text', placeholder: 'Bug' },
  ],
  github: [
    { key: 'token', label: 'Token', type: 'secret', required: true, placeholder: 'ghp_…' },
    { key: 'repo', label: 'Repository', type: 'text', required: true, placeholder: 'acme/app' },
    { key: 'api_url', label: 'API URL', type: 'text', placeholder: 'https://api.github.com', hint: 'Only for GitHub Enterprise Server.' },
  ],
  gitlab: [
    { key: 'token', label: 'Token', type: 'secret', required: true, placeholder: 'glpat-…' },
    { key: 'project_id', label: 'Project ID or path', type: 'text', required: true, placeholder: '123 or group/app' },
    { key: 'base_url', label: 'Base URL', type: 'text', placeholder: 'https://gitlab.com', hint: 'Only for self-managed GitLab.' },
  ],
  linear: [
    { key: 'api_key', label: 'API key', type: 'secret', required: true, placeholder: 'lin_api_…' },
    { key: 'team_id', label: 'Team ID', type: 'text', required: true },
  ],
  splunk_hec: [
    { key: 'url', label: 'HEC URL', type: 'text', required: true, placeholder: 'https://splunk.example.com:8088' },
    { key: 'token', label: 'HEC token', type: 'secret', required: true },
    { key: 'index', label: 'Index', type: 'text', hint: 'Optional. The token’s default index when empty.' },
    { key: 'source', label: 'Source', type: 'text', placeholder: 'novascan' },
    { key: 'sourcetype', label: 'Source type', type: 'text', placeholder: 'novascan:finding' },
    { key: 'verify_tls', label: 'Verify TLS certificate', type: 'bool', default: true },
  ],
  syslog: [
    { key: 'host', label: 'Host', type: 'text', required: true, placeholder: 'siem.example.com' },
    { key: 'port', label: 'Port', type: 'number', placeholder: '514 (6514 for TLS)' },
    {
      key: 'protocol', label: 'Protocol', type: 'select', default: 'udp',
      options: [{ value: 'udp', label: 'UDP' }, { value: 'tcp', label: 'TCP' }, { value: 'tls', label: 'TLS' }],
    },
    {
      key: 'format', label: 'Message format', type: 'select', default: 'cef',
      options: [{ value: 'cef', label: 'CEF (ArcSight, most SIEMs)' }, { value: 'leef', label: 'LEEF (QRadar)' }],
    },
    { key: 'facility', label: 'Facility', type: 'facility', placeholder: 'local0', hint: 'A name like local0, or a number 0 to 23.' },
    {
      key: 'ca_bundle', label: 'CA bundle path', type: 'text', placeholder: '/etc/ssl/certs/siem-ca.pem',
      hint: 'Optional. A file on the NovaScan server used to verify the syslog server.',
      showIf: (v) => v.protocol === 'tls',
    },
  ],
  http_ndjson: [
    { key: 'url', label: 'Collector URL', type: 'text', required: true, placeholder: 'https://collector.example.com/ingest' },
    { key: 'secret', label: 'Signing secret', type: 'secret', hint: 'Optional. Signs each batch (X-NovaScan-Signature).' },
    { key: 'headers', label: 'Extra headers (one "Name: value" per line)', type: 'headers', placeholder: 'Authorization: Bearer …' },
  ],
  elastic: [
    { key: 'url', label: 'Elasticsearch URL', type: 'text', required: true, placeholder: 'https://es.example.com:9200' },
    { key: 'index', label: 'Index', type: 'text', required: true, placeholder: 'novascan-findings' },
    { key: 'api_key', label: 'API key', type: 'secret', hint: 'Use an API key, or a username and password.' },
    { key: 'username', label: 'Username', type: 'text' },
    { key: 'password', label: 'Password', type: 'secret' },
    { key: 'verify_tls', label: 'Verify TLS certificate', type: 'bool', default: true },
  ],
  sentinel: [
    { key: 'workspace_id', label: 'Log Analytics workspace ID', type: 'text', required: true, placeholder: '00000000-0000-0000-0000-000000000000' },
    { key: 'shared_key', label: 'Shared key', type: 'secret', required: true },
    { key: 'log_type', label: 'Log type', type: 'text', placeholder: 'NovaScan', hint: 'The custom table becomes <log type>_CL.' },
  ],
}

const isChannel = (k: IntegrationKind) => (CHANNEL_KINDS as readonly string[]).includes(k)
const isSiem = (k: IntegrationKind) => (SIEM_KINDS as readonly string[]).includes(k)
/** Channels and SIEM destinations route by events / severity / workspace. */
const hasRules = (k: IntegrationKind) => isChannel(k) || isSiem(k)
const categoryOf = (k: IntegrationKind) => (isChannel(k) ? 'notifications' : isSiem(k) ? 'SIEM' : 'tickets')

type FormValues = Record<string, string | boolean>

const UNDECRYPTABLE =
  'The stored configuration can no longer be decrypted (the server secret key changed). Edit this integration and re-enter the secrets.'

function describeError(e: unknown): string {
  if (e instanceof ApiError && e.status === 409) return UNDECRYPTABLE
  return errText(e)
}

function valuesFromConfig(kind: IntegrationKind, config: Record<string, ConfigValue> | null): FormValues {
  const out: FormValues = {}
  for (const f of FIELDS[kind]) {
    const v = config?.[f.key]
    if (f.type === 'bool') out[f.key] = typeof v === 'boolean' ? v : Boolean(f.default)
    else if (f.type === 'select') out[f.key] = typeof v === 'string' && v ? v : String(f.default ?? '')
    else if (f.type === 'list') out[f.key] = Array.isArray(v) ? v.join(', ') : typeof v === 'string' ? v : ''
    else if (f.type === 'headers') {
      out[f.key] = v && typeof v === 'object' && !Array.isArray(v)
        ? Object.entries(v).map(([k, val]) => `${k}: ${val}`).join('\n') : ''
    } else out[f.key] = v === null || v === undefined ? '' : String(v)
  }
  return out
}

/** Serialise the form into a config. Masked values the server handed out are sent
 *  back untouched; the server recognises them and keeps the stored secret. */
function configFromValues(kind: IntegrationKind, values: FormValues): { config: Record<string, ConfigValue>; missing: string[] } {
  const config: Record<string, ConfigValue> = {}
  const missing: string[] = []
  for (const f of FIELDS[kind]) {
    if (f.showIf && !f.showIf(values)) continue
    const raw = values[f.key]
    if (f.type === 'bool') { config[f.key] = Boolean(raw); continue }
    const text = typeof raw === 'string' ? raw.trim() : ''
    if (!text) { if (f.required) missing.push(f.label); continue }
    if (f.type === 'number') config[f.key] = Number(text)
    else if (f.type === 'facility') config[f.key] = /^\d+$/.test(text) ? Number(text) : text
    else if (f.type === 'list') config[f.key] = text.split(/[,\n]/).map((x) => x.trim()).filter(Boolean)
    else if (f.type === 'headers') {
      const h: Record<string, string> = {}
      text.split('\n').forEach((line) => {
        const i = line.indexOf(':')
        if (i > 0) h[line.slice(0, i).trim()] = line.slice(i + 1).trim()
      })
      config[f.key] = h
    } else config[f.key] = text
  }
  return { config, missing }
}

/** Where an integration delivers, without revealing secrets (config is already masked). */
function destination(i: Integration): string {
  const c = i.config
  if (!c) return 'config unreadable'
  const str = (k: string) => (typeof c[k] === 'string' ? (c[k] as string) : '')
  switch (i.kind) {
    case 'email': return `${str('host')} → ${Array.isArray(c.to) ? c.to.join(', ') : ''}`
    case 'jira': return `${str('base_url')} · ${str('project_key')}`
    case 'github': return str('repo')
    case 'gitlab': return String(c.project_id ?? '')
    case 'linear': return `team ${str('team_id')}`
    case 'splunk_hec': return `${str('url')}${str('index') ? ` · ${str('index')}` : ''}`
    case 'syslog': return `${str('protocol') || 'udp'}://${str('host')}${c.port ? `:${c.port}` : ''} · ${(str('format') || 'cef').toUpperCase()}`
    case 'elastic': return `${str('url')} · ${str('index')}`
    case 'sentinel': return `workspace ${str('workspace_id')}`
    default: return str('url')
  }
}

export function Integrations() {
  const [items, setItems] = useState<Integration[]>([])
  const [workspaces, setWorkspaces] = useState<Workspace[]>([])
  const [loaded, setLoaded] = useState(false)
  const [err, setErr] = useState<string | null>(null)
  const [editing, setEditing] = useState<Integration | 'new' | null>(null)
  const [tests, setTests] = useState<Record<string, { result?: IntegrationTestResult; error?: string; busy?: boolean }>>({})

  const load = useCallback(async () => {
    try { setItems(await api.listIntegrations()); setErr(null) }
    catch (e) { setErr(describeError(e)) }
    finally { setLoaded(true) }
    invalidateTrackers()
  }, [])
  useEffect(() => { load() }, [load])
  useEffect(() => { api.listWorkspaces().then(setWorkspaces).catch(() => setWorkspaces([])) }, [])

  const toggle = async (i: Integration) => {
    setErr(null)
    try { await api.updateIntegration(i.id, { enabled: !i.enabled }); await load() }
    catch (e) { setErr(`${i.name || KIND_LABEL[i.kind]}: ${describeError(e)}`) }
  }
  const remove = async (i: Integration) => {
    if (!confirm(`Delete integration "${i.name || KIND_LABEL[i.kind]}"? Existing ticket links on issues are kept.`)) return
    setErr(null)
    try { await api.deleteIntegration(i.id); if (editing !== 'new' && editing?.id === i.id) setEditing(null); await load() }
    catch (e) { setErr(describeError(e)) }
  }
  const test = async (i: Integration) => {
    setTests((t) => ({ ...t, [i.id]: { busy: true } }))
    try {
      const result = await api.testIntegration(i.id)
      setTests((t) => ({ ...t, [i.id]: { result } }))
    } catch (e) {
      setTests((t) => ({ ...t, [i.id]: { error: describeError(e) } }))
    }
  }

  return (
    <div className="grid">
      {editing ? (
        <IntegrationForm key={editing === 'new' ? 'new' : editing.id} initial={editing === 'new' ? null : editing}
          workspaces={workspaces} onCancel={() => setEditing(null)}
          onSaved={async () => { setEditing(null); await load() }} />
      ) : (
        <div><button onClick={() => setEditing('new')}>Add integration</button></div>
      )}
      <Notice error={err} />
      <Card title={`Integrations (${items.length})`} pad={false}>
        {loaded && items.length === 0 ? <Empty>No integrations. Add a channel for scan alerts or a tracker for tickets.</Empty> : (
          <table className="tbl">
            <thead><tr><th>Name</th><th>Kind</th><th>Destination</th><th>Enabled</th><th><span className="sr-only">Actions</span></th></tr></thead>
            <tbody>
              {items.map((i) => {
                const t = tests[i.id]
                return (
                  <Fragment key={i.id}>
                    <tr className={t && !t.busy ? 'expanded' : undefined}>
                      <td>
                        <div style={{ fontWeight: 600 }}>{i.name || <span className="muted">unnamed</span>}</div>
                        <div className="muted" style={{ fontSize: 12 }}>updated {relTime(i.updated_at ?? i.created_at)}</div>
                      </td>
                      <td>
                        <span className="chip">{KIND_LABEL[i.kind] ?? i.kind}</span>
                        <div className="hint" style={{ marginTop: 2 }}>{categoryOf(i.kind)}</div>
                      </td>
                      <td className="mono" style={{ fontSize: 12, wordBreak: 'break-all' }}>
                        {i.config === null
                          ? <span className="pill unverified" title={UNDECRYPTABLE}>re-enter the secrets</span>
                          : destination(i)}
                      </td>
                      <td>
                        <label className="check">
                          <input type="checkbox" checked={i.enabled} onChange={() => toggle(i)}
                            aria-label={`Enabled: ${i.name || KIND_LABEL[i.kind]}`} />
                          {i.enabled ? 'on' : 'off'}
                        </label>
                      </td>
                      <td style={{ textAlign: 'right', whiteSpace: 'nowrap' }}>
                        <button className="ghost sm" disabled={t?.busy} onClick={() => test(i)}>
                          {t?.busy ? <span className="spinner" /> : null} Send test
                        </button>
                        <button className="ghost sm" style={{ marginLeft: 6 }} onClick={() => setEditing(i)}>Edit</button>
                        <button className="icon sm" style={{ marginLeft: 6 }} title={`Delete ${i.name || i.kind}`}
                          aria-label={`Delete ${i.name || i.kind}`} onClick={() => remove(i)}><Icon.trash /></button>
                      </td>
                    </tr>
                    {t && !t.busy && (
                      <tr className="detail">
                        <td colSpan={5} role="status">
                          {t.error && <Notice error={`Test failed: ${t.error}`} />}
                          {t.result && (
                            <>
                              {t.result.ok
                                ? <Notice ok={`Test OK: ${t.result.detail}${t.result.sent ? ` (${t.result.sent} sent)` : ''}`} />
                                : <Notice error={`Test failed: ${t.result.detail}`} />}
                              {t.result.errors.length > 0 && (
                                <ul style={{ margin: '6px 0 0', paddingLeft: 18, fontSize: 12.5 }}>
                                  {t.result.errors.map((e) => <li key={e} className="mono">{e}</li>)}
                                </ul>
                              )}
                            </>
                          )}
                        </td>
                      </tr>
                    )}
                  </Fragment>
                )
              })}
            </tbody>
          </table>
        )}
      </Card>
    </div>
  )
}

function IntegrationForm({ initial, workspaces, onCancel, onSaved }: {
  initial: Integration | null
  workspaces: Workspace[]
  onCancel: () => void
  onSaved: () => Promise<void>
}) {
  const [kind, setKind] = useState<IntegrationKind>(initial?.kind ?? 'slack')
  const [name, setName] = useState(initial?.name ?? '')
  const [enabled, setEnabled] = useState(initial?.enabled ?? true)
  const [values, setValues] = useState<FormValues>(() => valuesFromConfig(initial?.kind ?? 'slack', initial?.config ?? null))
  const [events, setEvents] = useState<NotifyEvent[]>(initial?.rules.events?.length ? initial.rules.events : ['scan.completed'])
  const [minSeverity, setMinSeverity] = useState(initial?.rules.min_severity ?? '')
  const [workspaceId, setWorkspaceId] = useState(initial?.rules.workspace_id ?? '')
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState<string | null>(null)
  const undecryptable = initial !== null && initial.config === null

  const changeKind = (k: IntegrationKind) => {
    setKind(k)
    setValues(valuesFromConfig(k, null))
  }
  const toggleEvent = (e: NotifyEvent) =>
    setEvents((cur) => (cur.includes(e) ? cur.filter((x) => x !== e) : [...cur, e]))

  const submit = async (ev: FormEvent) => {
    ev.preventDefault()
    setErr(null)
    const { config, missing } = configFromValues(kind, values)
    if (missing.length) { setErr(`Required: ${missing.join(', ')}.`); return }
    if (kind === 'elastic') {
      const hasKey = typeof config.api_key === 'string' && config.api_key !== ''
      const hasUser = typeof config.username === 'string' && config.username !== ''
      const hasPass = typeof config.password === 'string' && config.password !== ''
      if (hasUser !== hasPass) { setErr('Elasticsearch: enter both a username and a password, or neither.'); return }
      if (!hasKey && !hasUser) { setErr('Elasticsearch: enter an API key, or a username and password.'); return }
    }
    const allowed: readonly string[] = isSiem(kind) ? SIEM_EVENTS : NOTIFY_EVENTS
    const chosen = events.filter((e) => allowed.includes(e))
    if (hasRules(kind) && chosen.length === 0) { setErr('Pick at least one event to send.'); return }
    const rules: IntegrationRules = hasRules(kind)
      ? { events: chosen, min_severity: minSeverity || null, workspace_id: workspaceId || null }
      : {}
    setBusy(true)
    try {
      if (initial) await api.updateIntegration(initial.id, { name: name.trim(), config, rules, enabled })
      else await api.createIntegration({ kind, name: name.trim(), config, rules, enabled })
      await onSaved()
    } catch (e) { setErr(describeError(e)) } finally { setBusy(false) }
  }

  const fid = (key: string) => `intg-${key}`
  return (
    <Card title={initial ? `Edit ${initial.name || KIND_LABEL[initial.kind]}` : 'Add integration'}>
      <form onSubmit={submit}>
        {undecryptable && <Notice error="The stored configuration could not be decrypted. Re-enter the secrets and every required field." />}
        {initial && !undecryptable && (
          <p className="hint" style={{ marginTop: 0 }}>Secrets are shown masked. Leave a masked value as it is to keep the stored secret, or replace it.</p>
        )}
        <div className="row">
          <div>
            <label className="fld" htmlFor={fid('kind')} style={{ marginTop: 0 }}>Kind</label>
            <select id={fid('kind')} value={kind} disabled={initial !== null} onChange={(e) => changeKind(e.target.value as IntegrationKind)}>
              <optgroup label="Notifications">
                {CHANNEL_KINDS.map((k) => <option key={k} value={k}>{KIND_LABEL[k]}</option>)}
              </optgroup>
              <optgroup label="Issue trackers">
                {TRACKER_KINDS.map((k) => <option key={k} value={k}>{KIND_LABEL[k]}</option>)}
              </optgroup>
              <optgroup label="SIEM">
                {SIEM_KINDS.map((k) => <option key={k} value={k}>{KIND_LABEL[k]}</option>)}
              </optgroup>
            </select>
          </div>
          <div>
            <label className="fld" htmlFor={fid('name')} style={{ marginTop: 0 }}>Name</label>
            <input id={fid('name')} type="text" value={name} placeholder={`e.g. ${KIND_LABEL[kind]} security`} onChange={(e) => setName(e.target.value)} />
          </div>
          <div style={{ display: 'flex', alignItems: 'flex-end' }}>
            <label className="check" style={{ minHeight: 38 }}>
              <input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} /> Enabled
            </label>
          </div>
        </div>

        <div className="section-label">{isChannel(kind) ? 'Channel' : isSiem(kind) ? 'Destination' : 'Tracker'} settings</div>
        <div className="grid g-2" style={{ gap: '0 14px' }}>
          {FIELDS[kind].filter((f) => !f.showIf || f.showIf(values)).map((f) => {
            const v = values[f.key]
            if (f.type === 'select') {
              return (
                <div key={f.key}>
                  <label className="fld" htmlFor={fid(f.key)}>{f.label}</label>
                  <select id={fid(f.key)} value={String(v ?? '')} onChange={(e) => setValues({ ...values, [f.key]: e.target.value })}>
                    {(f.options ?? []).map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}
                  </select>
                  {f.hint && <div className="hint">{f.hint}</div>}
                </div>
              )
            }
            if (f.type === 'bool') {
              return (
                <label key={f.key} className="check" style={{ marginTop: 14 }}>
                  <input type="checkbox" checked={Boolean(v)} onChange={(e) => setValues({ ...values, [f.key]: e.target.checked })} />
                  {f.label}
                </label>
              )
            }
            const multiline = f.type === 'headers' || f.type === 'list'
            return (
              <div key={f.key} style={multiline ? { gridColumn: '1 / -1' } : undefined}>
                <label className="fld" htmlFor={fid(f.key)}>{f.label}{f.required ? ' *' : ''}</label>
                {multiline ? (
                  <textarea id={fid(f.key)} rows={2} value={String(v ?? '')} placeholder={f.placeholder}
                    style={{ fontFamily: 'ui-monospace, monospace', fontSize: 12 }}
                    onChange={(e) => setValues({ ...values, [f.key]: e.target.value })} />
                ) : (
                  <input id={fid(f.key)} type={f.type === 'number' ? 'number' : 'text'} value={String(v ?? '')}
                    placeholder={f.placeholder} autoComplete="off" spellCheck={false}
                    className={f.type === 'secret' ? 'mono' : undefined}
                    aria-required={f.required || undefined}
                    onChange={(e) => setValues({ ...values, [f.key]: e.target.value })} />
                )}
                {f.hint && <div className="hint">{f.hint}</div>}
              </div>
            )
          })}
        </div>

        {hasRules(kind) && (
          <>
            <div className="section-label">Routing rules</div>
            <fieldset style={{ border: 0, padding: 0, margin: '8px 0 0' }}>
              <legend className="sr-only">Events</legend>
              <div style={{ display: 'flex', gap: 14, flexWrap: 'wrap' }}>
                {(isSiem(kind) ? SIEM_EVENTS : NOTIFY_EVENTS).map((e) => (
                  <label key={e} className="check">
                    <input type="checkbox" checked={events.includes(e)} onChange={() => toggleEvent(e)} />
                    {EVENT_LABEL[e]
                      ? <span style={{ fontSize: 12.5 }}>{EVENT_LABEL[e]} <span className="mono muted">({e})</span></span>
                      : <span className="mono" style={{ fontSize: 12.5 }}>{e}</span>}
                  </label>
                ))}
              </div>
            </fieldset>
            <div className="row">
              <div>
                <label className="fld" htmlFor={fid('minsev')}>Minimum severity</label>
                <select id={fid('minsev')} value={minSeverity} onChange={(e) => setMinSeverity(e.target.value)}>
                  <option value="">Any</option>
                  {SEVERITIES.map((s) => <option key={s} value={s}>{s}</option>)}
                </select>
              </div>
              <div>
                <label className="fld" htmlFor={fid('ws')}>Workspace</label>
                <select id={fid('ws')} value={workspaceId} onChange={(e) => setWorkspaceId(e.target.value)}>
                  <option value="">All workspaces</option>
                  {workspaces.map((w) => <option key={w.id} value={w.id}>{w.name}</option>)}
                  {workspaceId && !workspaces.some((w) => w.id === workspaceId) && <option value={workspaceId}>{workspaceId}</option>}
                </select>
              </div>
            </div>
          </>
        )}

        <div style={{ display: 'flex', gap: 8, marginTop: 16 }}>
          <button type="submit" disabled={busy}>{busy && <span className="spinner" />} {initial ? 'Save changes' : 'Create integration'}</button>
          <button type="button" className="ghost" onClick={onCancel}>Cancel</button>
        </div>
        <Notice error={err} />
      </form>
    </Card>
  )
}
