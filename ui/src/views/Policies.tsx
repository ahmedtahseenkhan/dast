import { useEffect, useMemo, useState } from 'react'
import { api, hasRole } from '../api'
import type { AttackSettings, CheckEntry, PolicyGroup, ScanPolicy } from '../types'
import { Card, ConfirmDialog, Icon, Notice, errText } from '../ui'
import { GROUP_LABEL, forgetPolicies } from './PolicyPicker'

/* Scan policies: which checks a scan runs.
 *
 * Left, every policy, grouped as the scan form's picker groups them, each with a bar
 * for the share of the catalog it runs. Right, the chosen policy's checks as a tree
 * by OWASP category. Built-in policies are read-only and can be cloned; custom ones
 * are edited in place. The tree is the catalog itself, so a check the engine gains
 * shows up here with no list to update. */

const GROUP_ORDER: PolicyGroup[] = ['general', 'focused', 'compliance', 'custom']
const STAGES: { key: string; label: string }[] = [
  { key: '', label: 'All' }, { key: 'passive', label: 'Passive' }, { key: 'site', label: 'Site' },
  { key: 'flow', label: 'Flow' }, { key: 'active', label: 'Active' }, { key: 'post-scan', label: 'Post-scan' },
]
const NEEDS_LABEL: Record<string, string> = {
  destructive: 'needs destructive opt-in', oast: 'needs out-of-band', browser: 'needs browser',
  'second-identity': 'needs 2nd identity', login: 'needs login', 'api-definition': 'needs API definition',
}

interface Draft {
  /** The policy being edited, or null for a clone not yet saved. */
  id: string | null
  base: string | null
  name: string
  description: string
  includeNew: boolean
  checks: Set<string>
  attack: AttackSettings
}

/* Where an input can be, as the attack settings name them. */
const LOCATIONS: { key: string; label: string }[] = [
  { key: 'query', label: 'Query string' }, { key: 'body', label: 'Form body' },
  { key: 'json_pointer', label: 'JSON body' }, { key: 'xml_element', label: 'XML body' },
  { key: 'path', label: 'URL path' }, { key: 'header', label: 'Headers' },
  { key: 'cookie', label: 'Cookies' }, { key: 'file', label: 'File uploads' },
]

/** Only the settings that narrow; null when the policy attacks every input. */
function attackBody(a: AttackSettings): AttackSettings | null {
  const out: AttackSettings = {}
  if (a.locations && a.locations.length < LOCATIONS.length) out.locations = a.locations
  for (const k of ['max_inputs_per_page', 'route_samples', 'header_endpoints', 'payload_limit'] as const) {
    if (a[k] != null && Number.isFinite(a[k])) out[k] = a[k]
  }
  return Object.keys(out).length ? out : null
}

function attackSummary(a: AttackSettings | null): string {
  if (!a) return 'Attacks every input the crawl finds.'
  const parts: string[] = []
  if (a.locations) parts.push(`only ${a.locations.map((l) => LOCATIONS.find((x) => x.key === l)?.label ?? l).join(', ').toLowerCase()}`)
  if (a.max_inputs_per_page != null) parts.push(`at most ${a.max_inputs_per_page} inputs per page`)
  if (a.route_samples) parts.push(`${a.route_samples} of each route`)
  if (a.header_endpoints != null) parts.push(`headers on ${a.header_endpoints} endpoints`)
  if (a.payload_limit != null) parts.push(`the first ${a.payload_limit} payload${a.payload_limit === 1 ? '' : 's'} of each technique`)
  return parts.length ? `Attacks ${parts.join('; ')}. The report lists what it left out.` : 'Attacks every input the crawl finds.'
}

/** OWASP categories in their own order (A01…A10, API1…, LLM01…), uncategorised last. */
function categoryRank(cat: string): [number, number] {
  const m = /^(A|API|LLM)(\d+)$/.exec(cat)
  if (!m) return [9, 0]
  return [{ A: 0, API: 1, LLM: 2 }[m[1] as 'A' | 'API' | 'LLM'], Number(m[2])]
}

function draftFrom(p: ScanPolicy, clone: boolean): Draft {
  return {
    id: clone ? null : p.id,
    base: clone ? p.id : p.base,
    name: clone ? `${p.name} (copy)` : p.name,
    description: clone ? p.description : p.description,
    includeNew: clone ? true : p.include_new,
    checks: new Set(p.checks),
    attack: { ...(p.attack ?? {}) },
  }
}

export function Policies() {
  const canEdit = hasRole('operator')
  const [policies, setPolicies] = useState<ScanPolicy[] | null>(null)
  const [catalog, setCatalog] = useState<CheckEntry[]>([])
  const [selected, setSelected] = useState('deep')
  const [draft, setDraft] = useState<Draft | null>(null)
  const [q, setQ] = useState('')
  const [stage, setStage] = useState('')
  const [onlyOn, setOnlyOn] = useState(false)
  const [err, setErr] = useState<string | null>(null)
  const [ok, setOk] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const [confirmDelete, setConfirmDelete] = useState(false)

  async function load(select?: string) {
    try {
      const [p, c] = await Promise.all([api.listPolicies(), catalog.length ? catalog : api.listChecks()])
      setPolicies(p)
      setCatalog(c)
      if (select) setSelected(select)
    } catch (e) { setErr(errText(e)) }
  }
  // eslint-disable-next-line react-hooks/exhaustive-deps
  useEffect(() => { void load() }, [])

  const policy = policies?.find((p) => p.id === selected) ?? null
  // A custom policy opens straight into editing; a built-in one is read until cloned.
  useEffect(() => {
    setDraft(policy && !policy.builtin && canEdit ? draftFrom(policy, false) : null)
    setConfirmDelete(false)
  }, [policy, canEdit])

  const enabled = draft ? draft.checks : new Set(policy?.checks ?? [])
  const editing = Boolean(draft)
  const dirty = Boolean(draft && policy && (draft.id === null
    || draft.name !== policy.name || draft.description !== policy.description
    || draft.includeNew !== policy.include_new
    || JSON.stringify(attackBody(draft.attack)) !== JSON.stringify(policy.attack ? attackBody(policy.attack) : null)
    || draft.checks.size !== policy.checks.length || policy.checks.some((c) => !draft.checks.has(c))))

  const shown = useMemo(() => {
    const needle = q.trim().toLowerCase()
    return catalog.filter((c) => (!stage || c.stages.includes(stage))
      && (!onlyOn || enabled.has(c.id))
      && (!needle || c.name.toLowerCase().includes(needle) || c.id.includes(needle)
        || c.cwes.some((w) => w.toLowerCase().includes(needle)) || c.owasp.toLowerCase().includes(needle)))
  }, [catalog, q, stage, onlyOn, enabled])

  const tree = useMemo(() => {
    const groups = new Map<string, { label: string; checks: CheckEntry[] }>()
    for (const c of shown) {
      const key = c.owasp_category || ''
      const g = groups.get(key) ?? { label: c.owasp || 'Not in an OWASP category', checks: [] }
      g.checks.push(c)
      groups.set(key, g)
    }
    return [...groups.entries()].sort(([a], [b]) => {
      const [ra, na] = categoryRank(a); const [rb, nb] = categoryRank(b)
      return ra - rb || na - nb
    })
  }, [shown])

  function toggle(ids: string[], on: boolean) {
    if (!draft) return
    const next = new Set(draft.checks)
    ids.forEach((i) => (on ? next.add(i) : next.delete(i)))
    setDraft({ ...draft, checks: next })
  }

  async function save() {
    if (!draft) return
    setErr(null); setOk(null)
    if (!draft.name.trim()) { setErr('Name the policy.'); return }
    setBusy(true)
    try {
      const body = { name: draft.name.trim(), description: draft.description.trim(),
        checks: [...draft.checks].sort(), include_new: draft.includeNew,
        attack: attackBody(draft.attack) }
      const saved = draft.id
        ? await api.updatePolicy(draft.id, body)
        : await api.createPolicy({ ...body, base: draft.base })
      forgetPolicies()
      await load(saved.id)
      setOk(draft.id ? 'Saved.' : `Saved as ${saved.name}. Choose it under Custom on New scan.`)
    } catch (e) { setErr(errText(e)) } finally { setBusy(false) }
  }

  async function remove() {
    if (!policy) return
    setBusy(true); setErr(null)
    try {
      await api.deletePolicy(policy.id)
      forgetPolicies()
      setConfirmDelete(false)
      await load('deep')
      setOk(`Deleted ${policy.name}.`)
    } catch (e) { setErr(errText(e)); setConfirmDelete(false) } finally { setBusy(false) }
  }

  const total = catalog.length || policy?.catalog_size || 0
  return (
    <>
      <div className="page-head">
        <h2>Scan policies</h2>
        <p>A policy chooses which checks a scan runs. Built-in policies are computed from what each check tests,
          so a new check joins them on its own. Clone one to make your own. A policy only narrows a scan: a check
          still needs its prerequisite, such as the destructive opt-in or a second identity, and the report lists
          every check the policy left out as not tested.</p>
      </div>
      <Notice error={err} ok={ok} />
      <div className="pol-wrap"><div className="pol">
        <Card title="Policies" className="pol-list" pad={false}>
          {!policies && <p className="muted" style={{ padding: 16 }}>Loading…</p>}
          {policies && GROUP_ORDER.map((g) => {
            const rows = policies.filter((p) => p.group === g)
            if (!rows.length) return null
            return (
              <div key={g}>
                <div className="section-label pol-group">{GROUP_LABEL[g]}</div>
                <ul className="pol-rows">
                  {rows.map((p) => (
                    <li key={p.id}>
                      <button type="button" className={`pol-row${p.id === selected ? ' on' : ''}`}
                        aria-current={p.id === selected ? 'true' : undefined}
                        onClick={() => { setSelected(p.id); setOk(null); setErr(null) }}>
                        <span className="pol-name">{p.name}</span>
                        <span className="pol-bar" aria-hidden="true">
                          <i style={{ width: `${p.catalog_size ? (100 * p.check_count) / p.catalog_size : 0}%` }} />
                        </span>
                        <span className="pol-n">{p.check_count}</span>
                      </button>
                    </li>
                  ))}
                </ul>
              </div>
            )
          })}
        </Card>

        <Card className="pol-detail" pad={false}
          title={policy ? (draft?.id === null ? 'New policy' : policy.name) : 'Policy'}
          right={policy && (
            <span className="count">{enabled.size} of {total} checks</span>
          )}>
          {policy && (
            <div className="card-b">
              {!editing && (
                <>
                  <p style={{ margin: '0 0 6px', maxWidth: '86ch' }}>{policy.description}</p>
                  <p className="hint" style={{ margin: '0 0 10px' }}>{attackSummary(policy.attack)}</p>
                  <div className="toolbar">
                    <span className="chip">{policy.builtin ? 'built-in' : 'custom'}</span>
                    <span className="chip">{GROUP_LABEL[policy.group]}</span>
                    <span className="mono muted" style={{ fontSize: 12 }}>id {policy.id}</span>
                    <div className="grow" />
                    {canEdit && (
                      <button type="button" className="ghost sm" onClick={() => setDraft(draftFrom(policy, true))}>
                        Clone to edit
                      </button>
                    )}
                  </div>
                </>
              )}
              {editing && draft && (
                <div className="form-grid pol-form">
                  <div>
                    <label className="fld" htmlFor="pol-name">Name</label>
                    <input id="pol-name" type="text" value={draft.name} maxLength={120}
                      onChange={(e) => setDraft({ ...draft, name: e.target.value })} />
                  </div>
                  <div className="wide">
                    <label className="fld" htmlFor="pol-desc">Description</label>
                    <input id="pol-desc" type="text" value={draft.description} maxLength={2000}
                      placeholder="What this policy is for, and when to use it"
                      onChange={(e) => setDraft({ ...draft, description: e.target.value })} />
                  </div>
                  <label className="check full">
                    <input type="checkbox" checked={draft.includeNew}
                      onChange={(e) => setDraft({ ...draft, includeNew: e.target.checked })} />
                    Include checks added in later releases
                  </label>
                  <fieldset className="full pol-attack">
                    <legend>Inputs to attack</legend>
                    <div className="pol-locs">
                      {LOCATIONS.map((l) => {
                        const on = !draft.attack.locations || draft.attack.locations.includes(l.key)
                        return (
                          <label key={l.key} className="check">
                            <input type="checkbox" checked={on} onChange={(e) => {
                              const cur = draft.attack.locations ?? LOCATIONS.map((x) => x.key)
                              const next = e.target.checked ? [...cur, l.key] : cur.filter((k) => k !== l.key)
                              if (next.length === 0) return  // at least one location
                              setDraft({ ...draft, attack: { ...draft.attack, locations: next.length === LOCATIONS.length ? null : next } })
                            }} /> {l.label}
                          </label>
                        )
                      })}
                    </div>
                    <div className="row row-wrap" style={{ marginTop: 10 }}>
                      {([
                        ['max_inputs_per_page', 'Inputs per page', 'all'],
                        ['route_samples', 'Instances of each route', 'all'],
                        ['header_endpoints', 'Endpoints with header inputs', 'server default'],
                        ['payload_limit', 'Payloads per technique', 'all'],
                      ] as const).map(([k, label, ph]) => (
                        <div key={k}>
                          <label className="fld" htmlFor={`pol-${k}`}>{label}</label>
                          <input id={`pol-${k}`} type="number" min={k === 'max_inputs_per_page' || k === 'payload_limit' ? 1 : 0}
                            max={k === 'payload_limit' ? 50 : undefined}
                            value={draft.attack[k] ?? ''} placeholder={ph}
                            onChange={(e) => setDraft({ ...draft, attack: { ...draft.attack,
                              [k]: e.target.value.trim() === '' ? null : Number(e.target.value) } })} />
                        </div>
                      ))}
                    </div>
                    <p className="hint" style={{ margin: '6px 0 0' }}>Blank attacks every input. Anything you narrow here is left
                      untested, and the report says how many inputs and why. Fewer payloads per technique is faster but
                      misses injection only a later payload reaches; a scan that used it never calls an injection
                      finding fixed.</p>
                  </fieldset>
                  {draft.id === null && (
                    <p className="hint full" style={{ margin: 0 }}>Cloned from {policy.name}. Nothing is saved until you save it.</p>
                  )}
                  {draft.id !== null && policy.used_by && (policy.used_by.targets.length + policy.used_by.schedules.length) > 0 && (
                    <p className="hint full" style={{ margin: 0 }}>
                      Used by {[
                        policy.used_by.targets.length ? `target${policy.used_by.targets.length === 1 ? '' : 's'} ${policy.used_by.targets.map((t) => t.name).join(', ')}` : '',
                        policy.used_by.schedules.length ? `${policy.used_by.schedules.length} schedule${policy.used_by.schedules.length === 1 ? '' : 's'}` : '',
                      ].filter(Boolean).join(' and ')}. Changes apply to their next scan.
                    </p>
                  )}
                </div>
              )}

              <div className="toolbar" style={{ marginTop: 14 }}>
                <input type="text" placeholder="Search checks, ids, CWEs" aria-label="Search checks"
                  value={q} onChange={(e) => setQ(e.target.value)} style={{ flex: '1 1 200px', maxWidth: 300 }} />
                <div className="seg" role="group" aria-label="Stage">
                  {STAGES.map((s) => (
                    <button key={s.key} type="button" className={stage === s.key ? 'on' : ''}
                      onClick={() => setStage(s.key)}>{s.label}</button>
                  ))}
                </div>
                <label className="check"><input type="checkbox" checked={onlyOn}
                  onChange={(e) => setOnlyOn(e.target.checked)} /> Only checks in this policy</label>
                <div className="grow" />
                {editing && (
                  <span style={{ display: 'inline-flex', gap: 6 }}>
                    <button type="button" className="ghost sm" onClick={() => toggle(shown.map((c) => c.id), true)}>Tick shown</button>
                    <button type="button" className="ghost sm" onClick={() => toggle(shown.map((c) => c.id), false)}>Untick shown</button>
                  </span>
                )}
              </div>

              {tree.length === 0 && <p className="muted">No check matches.</p>}
              {tree.map(([key, g]) => {
                const ids = g.checks.map((c) => c.id)
                const on = ids.filter((i) => enabled.has(i)).length
                return (
                  <fieldset key={key || 'none'} className="pol-cat">
                    <legend>
                      {editing ? (
                        <label className="check">
                          <input type="checkbox" checked={on === ids.length}
                            ref={(el) => { if (el) el.indeterminate = on > 0 && on < ids.length }}
                            onChange={(e) => toggle(ids, e.target.checked)} />
                          {g.label}
                        </label>
                      ) : g.label}
                      <span className="pol-n">{on}/{ids.length}</span>
                    </legend>
                    <ul className="pol-checks">
                      {g.checks.map((c) => {
                        const isOn = enabled.has(c.id)
                        return (
                          <li key={c.id} className={isOn ? undefined : 'off'}>
                            <label className="pol-check">
                              <input type="checkbox" checked={isOn} disabled={!editing}
                                onChange={(e) => toggle([c.id], e.target.checked)} />
                              <span className="pol-check-main">
                                <span className="pol-check-name">{c.name}</span>
                                <span className="pol-check-meta">
                                  <span className="mono">{c.id}</span>
                                  {c.cwes.length > 0 && <span className="mono">{c.cwes.join(' ')}</span>}
                                </span>
                                {c.summary && <span className="hint" style={{ margin: 0 }}>{c.summary}</span>}
                              </span>
                              <span className="pol-tags">
                                {c.stages.map((s) => <span key={s} className="chip">{s}</span>)}
                                {c.risk !== 'passive' && (
                                  <span className={`chip${c.risk === 'destructive' ? ' warn' : ''}`}>{c.risk}</span>
                                )}
                                {c.needs.map((n) => <span key={n} className="chip">{NEEDS_LABEL[n] ?? n}</span>)}
                                {c.site_types.length === 1 && <span className="chip">{c.site_types[0]} only</span>}
                              </span>
                            </label>
                          </li>
                        )
                      })}
                    </ul>
                  </fieldset>
                )
              })}

              {editing && draft && (
                <div className="pol-actions">
                  <button type="button" onClick={save} disabled={busy || !dirty}>
                    {busy ? <span className="spinner" /> : null} {draft.id ? 'Save changes' : 'Save policy'}
                  </button>
                  {draft.id === null && (
                    <button type="button" className="ghost" disabled={busy} onClick={() => setDraft(null)}>Discard</button>
                  )}
                  {draft.id !== null && dirty && (
                    <button type="button" className="ghost" disabled={busy}
                      onClick={() => setDraft(draftFrom(policy, false))}>Undo changes</button>
                  )}
                  <div className="grow" />
                  {draft.id !== null && (
                    <button type="button" className="ghost" disabled={busy} onClick={() => setConfirmDelete(true)}>
                      <Icon.trash /> Delete
                    </button>
                  )}
                </div>
              )}
            </div>
          )}
        </Card>
      </div></div>
      <ConfirmDialog open={confirmDelete} title={`Delete ${policy?.name ?? 'policy'}?`} confirmLabel="Delete"
        busy={busy} onConfirm={remove} onCancel={() => setConfirmDelete(false)}>
        <p>Scans that already ran keep the policy's name and checks in their record. A policy that a saved
          target or schedule still uses cannot be deleted.</p>
      </ConfirmDialog>
    </>
  )
}
