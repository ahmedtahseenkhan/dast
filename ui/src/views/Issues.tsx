import { Fragment, useCallback, useEffect, useMemo, useState } from 'react'
import { Link, useSearchParams } from 'react-router-dom'
import { api, hasRole } from '../api'
import type {
  HistoryEntry, Issue, IssueFilters, Priority, RetestResult, SuppressionRule, SuppressionScope, TriageStatus, Workspace,
} from '../types'
import { SEVERITIES, TRIAGE_STATUSES } from '../types'
import {
  Card, Empty, Icon, Notice, SeverityBadge, SEV_RANK, dateToIso, errText, fmtDateTime, relTime, useDebounced,
} from '../ui'
import { SyncTicketsButton, TicketControl, TicketLink, useTrackers } from './Tickets'

/** Statuses that record a risk decision: the API refuses them without a note. */
/** Flat-list rows rendered before a "Show more" button. */
const PAGE_SIZE = 150

const NEEDS_NOTE = new Set<string>(['false_positive', 'accepted_risk'])
const label = (s: string) => s.replace('_', ' ')
/** Who made a triage change. Verdicts a suppression rule applied are recorded as
 *  ``rule:<id>``; show them as the rule, not a raw id. */
const actorLabel = (who: string) => (who.startsWith('rule:') ? `suppression rule ${who.slice(5, 13)}` : who)

/** Deterministic triage-priority badge: band + rounded score, reasons on hover.
 *  The band carries the colour; the number and a letter keep it readable without
 *  relying on colour alone. Nothing here calls a model — see reports/prioritize.py. */
function PriorityBadge({ priority }: { priority?: Priority | null }) {
  if (!priority) return <span className="muted">—</span>
  const band = priority.band.toLowerCase()
  const reasons = priority.factors.length ? `Why:\n· ${priority.factors.join('\n· ')}` : ''
  return (
    <span className={`pill prio-${band}`} title={`Priority ${Math.round(priority.score)}/100${reasons ? `\n\n${reasons}` : ''}`}>
      {priority.band} · {Math.round(priority.score)}
    </span>
  )
}

// Highest triage priority first, with severity then recurrence as tiebreakers so
// the order matches the Priority column. Issues without a score fall back to
// severity order (treated as score 0), so a mixed list stays sensible.
const bySeverity = (a: Issue, b: Issue) =>
  ((b.priority?.score ?? 0) - (a.priority?.score ?? 0)) ||
  (SEV_RANK[a.severity] - SEV_RANK[b.severity]) ||
  b.occurrences - a.occurrences

type RetestState = { result?: RetestResult; error?: string }

export function Issues() {
  const canWrite = hasRole('operator')
  const trackers = useTrackers()

  // ---- filters (server side). The overview deep-links here
  // (/issues?severity=critical, /issues?overdue=1), so seed from the URL.
  const [params] = useSearchParams()
  const [sev, setSev] = useState<string[]>(() =>
    params.getAll('severity').filter((s): s is (typeof SEVERITIES)[number] => (SEVERITIES as readonly string[]).includes(s)))
  const [status, setStatus] = useState('')
  const [target, setTarget] = useState(() => params.get('target') ?? '')
  const [assignee, setAssignee] = useState('')
  const [overdue, setOverdue] = useState(() => params.get('overdue') === '1')
  const [q, setQ] = useState('')
  const [workspace, setWorkspace] = useState('')
  const [workspaces, setWorkspaces] = useState<Workspace[]>([])

  const filters = useMemo<IssueFilters>(() => ({
    severity: sev, status: status ? [status] : [], target, assignee, overdue, q, workspace_id: workspace || undefined,
  }), [sev, status, target, assignee, overdue, q, workspace])
  const debounced = useDebounced(filters, 300)

  const [issues, setIssues] = useState<Issue[]>([])
  const [loaded, setLoaded] = useState(false)
  const [loading, setLoading] = useState(false)
  const [err, setErr] = useState<string | null>(null)
  const [actionErr, setActionErr] = useState<string | null>(null)
  const [bulkOk, setBulkOk] = useState<string | null>(null)

  const load = useCallback(async () => {
    setLoading(true)
    try { setIssues(await api.listIssues(debounced)); setErr(null) }
    catch (e) { setErr(errText(e)) }
    finally { setLoading(false); setLoaded(true) }
  }, [debounced])
  useEffect(() => { load() }, [load])

  useEffect(() => {
    api.listWorkspaces().then(setWorkspaces).catch(() => setWorkspaces([]))
  }, [])

  // ---- selection, grouping, expansion
  const [selected, setSelected] = useState<Set<string>>(new Set())
  // Grouped by default: a header-derived check fires once per URL, so a flat list
  // of one site is thirty identical "Server version disclosure" rows.
  const [grouped, setGrouped] = useState(true)
  // The flat list renders in pages. Every row carries a status select, a retest
  // button and a ticket control, so 700+ rows in one DOM lagged well before anyone
  // scrolled to them. Selection and bulk triage still work on the whole filtered set.
  const [visible, setVisible] = useState(PAGE_SIZE)
  useEffect(() => { setVisible(PAGE_SIZE) }, [issues])
  const [openGroups, setOpenGroups] = useState<Set<string>>(new Set())
  const [expanded, setExpanded] = useState<Set<string>>(new Set())
  const [history, setHistory] = useState<Record<string, HistoryEntry[] | string>>({})
  const [retests, setRetests] = useState<Record<string, RetestState>>({})
  const [busy, setBusy] = useState<string | null>(null)
  // A per-row status change that needs a note before it can be saved.
  const [pending, setPending] = useState<{
    fp: string; status: TriageStatus; note: string; due: string; scope: '' | SuppressionScope
  } | null>(null)
  // Dry-run of the suppression rule the pending verdict would create: how many other
  // open findings it would triage now, and the pattern it would match on.
  const [preview, setPreview] = useState<{ count?: number; pattern?: string; error?: string } | null>(null)
  const [rules, setRules] = useState<SuppressionRule[]>([])
  const [rulesErr, setRulesErr] = useState<string | null>(null)
  const loadRules = useCallback(async () => {
    try { setRules(await api.listSuppressionRules()); setRulesErr(null) }
    catch (e) { setRulesErr(errText(e)) }
  }, [])
  useEffect(() => { loadRules() }, [loadRules])

  const pendingFp = pending?.fp
  const pendingStatus = pending?.status
  const pendingScope = pending?.scope
  useEffect(() => {
    if (!pendingFp || !pendingScope || (pendingStatus !== 'false_positive' && pendingStatus !== 'accepted_risk')) {
      setPreview(null)
      return
    }
    let live = true
    setPreview({})
    api.createSuppressionRule({
      // The API wants a note even for a dry run; nothing is stored either way.
      fingerprint: pendingFp, scope: pendingScope, status: pendingStatus, note: 'preview', dry_run: true,
    }).then((r) => {
      if (!live) return
      const where = r.rule.path_pattern === '*' ? `anywhere on ${r.rule.host}` : `${r.rule.host}${r.rule.path_pattern}`
      setPreview({ count: r.applied.length, pattern: where })
    }).catch((e) => { if (live) setPreview({ error: errText(e) }) })
    return () => { live = false }
  }, [pendingFp, pendingStatus, pendingScope])

  const shown = useMemo(() => [...issues].sort(bySeverity), [issues])
  // Drop selections that the current filter no longer shows.
  useEffect(() => {
    setSelected((cur) => {
      const visible = new Set(issues.map((i) => i.fingerprint))
      const next = new Set([...cur].filter((fp) => visible.has(fp)))
      return next.size === cur.size ? cur : next
    })
  }, [issues])

  const groups = useMemo(() => {
    const m = new Map<string, Issue[]>()
    for (const i of shown) m.set(i.check_id, [...(m.get(i.check_id) ?? []), i])
    return [...m.entries()]
      .map(([check, rows]) => ({ check, rows }))
      .sort((a, b) => bySeverity(a.rows[0], b.rows[0]))
  }, [shown])

  const toggleIn = (set: Set<string>, key: string) => {
    const next = new Set(set)
    if (next.has(key)) next.delete(key)
    else next.add(key)
    return next
  }

  const loadHistory = async (fp: string) => {
    try {
      const h = await api.findingHistory(fp)
      setHistory((cur) => ({ ...cur, [fp]: h }))
    } catch (e) {
      setHistory((cur) => ({ ...cur, [fp]: errText(e) }))
    }
  }
  const toggleExpand = (fp: string) => {
    const opening = !expanded.has(fp)
    setExpanded(toggleIn(expanded, fp))
    if (opening) loadHistory(fp)
  }

  const triage = async (i: Issue, next: TriageStatus) => {
    if (NEEDS_NOTE.has(next)) {
      setPending({ fp: i.fingerprint, status: next, note: '', due: '', scope: '' })
      return
    }
    setBusy(i.fingerprint); setActionErr(null)
    try {
      await api.setTriage(i.fingerprint, next, i.note || '')
      await load()
      if (expanded.has(i.fingerprint)) loadHistory(i.fingerprint)
    } catch (e) { setActionErr(errText(e)) } finally { setBusy(null) }
  }
  const savePending = async () => {
    if (!pending || !pending.note.trim()) return
    setBusy(pending.fp); setActionErr(null)
    try {
      await api.setTriage(pending.fp, pending.status, pending.note.trim(),
        pending.status === 'accepted_risk' && dateToIso(pending.due) ? { due_at: dateToIso(pending.due) } : {})
      const fp = pending.fp
      if (pending.scope && (pending.status === 'false_positive' || pending.status === 'accepted_risk')) {
        const r = await api.createSuppressionRule({
          fingerprint: fp, scope: pending.scope, status: pending.status, note: pending.note.trim(),
        })
        const n = r.applied.length
        setBulkOk(`Rule saved: ${r.rule.description}. ${n} other open finding${n === 1 ? '' : 's'} triaged now; ` +
          'later scans will triage matches the same way.')
        await loadRules()
      }
      setPending(null)
      await load()
      if (expanded.has(fp)) loadHistory(fp)
    } catch (e) { setActionErr(errText(e)) } finally { setBusy(null) }
  }
  const retest = async (fp: string) => {
    setBusy(fp)
    try {
      const result = await api.retest(fp)
      setRetests((cur) => ({ ...cur, [fp]: { result } }))
      await load()
      if (expanded.has(fp)) loadHistory(fp)
    } catch (e) {
      setRetests((cur) => ({ ...cur, [fp]: { error: errText(e) } }))
    } finally { setBusy(null) }
  }

  const allVisibleSelected = shown.length > 0 && shown.every((i) => selected.has(i.fingerprint))
  const someVisibleSelected = shown.some((i) => selected.has(i.fingerprint))
  const toggleAll = () =>
    setSelected(allVisibleSelected ? new Set() : new Set(shown.map((i) => i.fingerprint)))

  const toggleSev = (s: string) => setSev((cur) => (cur.includes(s) ? cur.filter((x) => x !== s) : [...cur, s]))
  const clearFilters = () => {
    setSev([]); setStatus(''); setTarget(''); setAssignee(''); setOverdue(false); setQ(''); setWorkspace('')
  }
  const filtered = sev.length > 0 || status || target || assignee || overdue || q || workspace

  const colCount = canWrite ? 9 : 7

  const renderRow = (i: Issue, indent = false) => {
    const fp = i.fingerprint
    const isOpen = expanded.has(fp)
    const rt = retests[fp]
    const bodyId = `issue-detail-${fp}`
    const host = i.target_url.replace(/^https?:\/\//, '')
    return (
      <Fragment key={fp}>
        <tr className={isOpen ? 'expanded' : undefined}>
          {canWrite && (
            <td style={{ width: 32 }}>
              <input type="checkbox" checked={selected.has(fp)} aria-label={`Select ${i.title} on ${host}`}
                onChange={() => setSelected(toggleIn(selected, fp))} />
            </td>
          )}
          <td style={{ paddingLeft: indent ? 28 : undefined }}><SeverityBadge severity={i.severity} /></td>
          <td style={{ whiteSpace: 'nowrap' }}><PriorityBadge priority={i.priority} /></td>
          <td>
            <div style={{ display: 'flex', gap: 8, alignItems: 'flex-start' }}>
              <button type="button" className="disclosure" aria-expanded={isOpen} aria-controls={bodyId}
                aria-label={`${isOpen ? 'Hide' : 'Show'} details for ${i.title}`} onClick={() => toggleExpand(fp)}>
                {isOpen ? '−' : '+'}
              </button>
              <div style={{ minWidth: 0 }}>
                <div style={{ fontWeight: 600 }}>
                  {i.title}
                  {i.ticket_url && (
                    <span style={{ marginLeft: 8 }}><TicketLink url={i.ticket_url} ticketKey={i.ticket_key} /></span>
                  )}
                </div>
                <div className="muted mono" style={{ fontSize: 12 }}>
                  {i.check_id} · {i.cwe}{i.param ? ` · ${i.param}` : ''} · {host}
                </div>
              </div>
            </div>
          </td>
          <td><span className="chip" title={`Seen ${i.occurrences} time${i.occurrences === 1 ? '' : 's'}`}>{i.occurrences}×</span></td>
          <td style={{ whiteSpace: 'nowrap' }}>
            {i.age_days != null ? <span>{i.age_days}d</span> : <span className="muted">—</span>}
            {i.sla_breached && (
              <span className="pill overdue" style={{ marginLeft: 6 }}
                title={i.due_at ? `Due ${fmtDateTime(i.due_at)}` : 'Past the SLA for this severity'}>overdue</span>
            )}
            {!i.sla_breached && i.due_at && (
              <div className="hint" style={{ marginTop: 0 }} title={fmtDateTime(i.due_at)}>due {new Date(i.due_at).toLocaleDateString()}</div>
            )}
          </td>
          <td>{i.assignee ? i.assignee : <span className="muted">—</span>}</td>
          <td>
            {canWrite ? (
              <>
                <label className="sr-only" htmlFor={`status-${fp}`}>Status of {i.title}</label>
                <select id={`status-${fp}`} value={pending?.fp === fp ? pending.status : i.status}
                  disabled={busy === fp} style={{ width: 'auto', minWidth: 130 }}
                  onChange={(e) => triage(i, e.target.value as TriageStatus)}>
                  {TRIAGE_STATUSES.map((s) => <option key={s} value={s}>{label(s)}</option>)}
                </select>
              </>
            ) : <span className="chip">{label(i.status)}</span>}
          </td>
          {canWrite && (
            <td style={{ textAlign: 'right', whiteSpace: 'nowrap' }}>
              <button className="ghost sm" disabled={busy === fp} onClick={() => retest(fp)}>
                {busy === fp ? <span className="spinner" /> : <Icon.refresh />} Retest
              </button>
              {trackers.length > 0 && (
                <div style={{ marginTop: 6 }}>
                  <TicketControl fingerprint={fp} trackers={trackers} compact onCreated={() => { load() }} />
                </div>
              )}
              <div role="status" style={{ fontSize: 12, marginTop: 4 }}>
                {rt?.error && <span style={{ color: 'var(--crit)' }}>{rt.error}</span>}
                {rt?.result && (
                  <span className="muted">
                    {!rt.result.retested
                      ? `Not run: ${rt.result.reason ?? 'unavailable'}`
                      : rt.result.still_present ? 'Still present' : 'No longer observed'}
                    {rt.result.regressed && <span className="pill regressed" style={{ marginLeft: 6 }}>regressed</span>}
                  </span>
                )}
              </div>
            </td>
          )}
        </tr>
        {pending?.fp === fp && (
          <tr className="detail">
            <td colSpan={colCount}>
              <label className="fld" htmlFor={`note-${fp}`}>
                Why is this {label(pending.status)}? (required, kept in the audit trail)
              </label>
              <textarea id={`note-${fp}`} rows={2} value={pending.note} autoFocus
                onChange={(e) => setPending({ ...pending, note: e.target.value })} />
              {pending.status === 'accepted_risk' && (
                <div style={{ maxWidth: 220 }}>
                  <label className="fld" htmlFor={`due-${fp}`}>Acceptance expires (optional)</label>
                  <input id={`due-${fp}`} type="date" value={pending.due}
                    onChange={(e) => setPending({ ...pending, due: e.target.value })} />
                </div>
              )}
              <div style={{ maxWidth: 520, marginTop: 8 }}>
                <label className="fld" htmlFor={`scope-${fp}`}>Apply to similar findings</label>
                <select id={`scope-${fp}`} value={pending.scope}
                  onChange={(e) => setPending({ ...pending, scope: e.target.value as '' | SuppressionScope })}>
                  <option value="">Only this finding</option>
                  <option value="similar">Same check and parameter on pages like this one</option>
                  <option value="check_on_host">This check anywhere on this host</option>
                </select>
                {pending.scope && (
                  <div className="hint" role="status" style={{ marginTop: 4 }}>
                    {preview?.error ? <span style={{ color: 'var(--crit)' }}>Preview failed: {preview.error}</span>
                      : preview?.count === undefined ? <><span className="spinner" /> Checking what this matches…</>
                      : <>Matches <span className="mono">{preview.pattern}</span>. {preview.count} other open finding
                        {preview.count === 1 ? '' : 's'} would be marked {label(pending.status)} now, and later scans
                        will mark matches the same way. Findings someone already triaged are left alone.</>}
                  </div>
                )}
              </div>
              <div style={{ display: 'flex', gap: 8, marginTop: 8 }}>
                <button className="sm" disabled={!pending.note.trim() || busy === fp} onClick={savePending}>
                  {pending.scope ? 'Save and create rule' : 'Save'}
                </button>
                <button className="ghost sm" onClick={() => setPending(null)}>Cancel</button>
              </div>
            </td>
          </tr>
        )}
        {isOpen && (
          <tr className="detail" id={bodyId}>
            <td colSpan={colCount}>
              <IssueDetail issue={i} history={history[fp]} />
            </td>
          </tr>
        )}
      </Fragment>
    )
  }

  return (
    <>
      <div className="page-head"><h2>Issues</h2><p>Findings de-duplicated across every scan, with triage state you can track.</p></div>
      <Notice error={err} />

      <div className="toolbar">
        <label className="sr-only" htmlFor="issues-q">Search issues</label>
        <input id="issues-q" type="text" placeholder="Search title, URL, check…" value={q}
          onChange={(e) => setQ(e.target.value)} style={{ maxWidth: 240 }} />
        <div className="seg" role="group" aria-label="Severity filter">
          {SEVERITIES.map((s) => (
            <button key={s} type="button" aria-pressed={sev.includes(s)} className={sev.includes(s) ? 'on' : ''}
              onClick={() => toggleSev(s)}>{s}</button>
          ))}
        </div>
        <label className="sr-only" htmlFor="issues-status">Status</label>
        <select id="issues-status" value={status} onChange={(e) => setStatus(e.target.value)} style={{ width: 'auto' }}>
          <option value="">any status</option>
          {TRIAGE_STATUSES.map((s) => <option key={s} value={s}>{label(s)}</option>)}
        </select>
        {workspaces.length > 0 && (
          <>
            <label className="sr-only" htmlFor="issues-ws">Workspace</label>
            <select id="issues-ws" value={workspace} onChange={(e) => setWorkspace(e.target.value)} style={{ width: 'auto' }}>
              <option value="">all workspaces</option>
              {workspaces.map((w) => <option key={w.id} value={w.id}>{w.name}</option>)}
            </select>
          </>
        )}
      </div>
      <div className="toolbar">
        <label className="sr-only" htmlFor="issues-target">Target host</label>
        <input id="issues-target" type="text" placeholder="Target host contains…" value={target}
          onChange={(e) => setTarget(e.target.value)} style={{ maxWidth: 200 }} />
        <label className="sr-only" htmlFor="issues-assignee">Assignee</label>
        <input id="issues-assignee" type="text" placeholder="Assignee (exact)" value={assignee}
          onChange={(e) => setAssignee(e.target.value)} style={{ maxWidth: 180 }} />
        <label className="check">
          <input type="checkbox" checked={overdue} onChange={(e) => setOverdue(e.target.checked)} /> Overdue only
        </label>
        <label className="check">
          <input type="checkbox" checked={grouped} onChange={(e) => setGrouped(e.target.checked)} /> Group by check
        </label>
        {filtered && <button type="button" className="ghost sm" onClick={clearFilters}>Clear filters</button>}
        {canWrite && <SyncTicketsButton onSynced={() => { load() }} />}
        {canWrite && <FindingsExport workspaceId={workspace || undefined} />}
        <span className="grow" />
        <span className="muted" role="status" style={{ fontSize: 12.5 }}>
          {loading ? <><span className="spinner" style={{ verticalAlign: -3, marginRight: 6 }} />Loading…</>
            : loaded ? `${shown.length} issue${shown.length === 1 ? '' : 's'}${grouped && shown.length ? ` in ${groups.length} check${groups.length === 1 ? '' : 's'}` : ''}` : ''}
        </span>
      </div>

      {canWrite && selected.size > 0 && (
        <BulkBar fingerprints={[...selected]}
          onDone={async (msg) => { setBulkOk(msg); setSelected(new Set()); await load() }}
          onClear={() => setSelected(new Set())} />
      )}
      <div role="status"><Notice ok={selected.size === 0 ? bulkOk : null} /></div>
      <Notice error={actionErr} />

      <Card pad={false}>
        {loaded && shown.length === 0 ? <Empty>No issues match.</Empty> : (
          // Scroll the table, not the page, when its columns outgrow the viewport.
          <div style={{ overflowX: 'auto' }}>
          <table className="tbl">
            <thead>
              <tr>
                {canWrite && (
                  <th style={{ width: 32 }}>
                    <input type="checkbox" aria-label="Select all visible issues" checked={allVisibleSelected}
                      ref={(el) => { if (el) el.indeterminate = !allVisibleSelected && someVisibleSelected }}
                      onChange={toggleAll} />
                  </th>
                )}
                <th>Severity</th><th title="Deterministic triage priority — score, band and reasons">Priority</th><th>Issue</th><th>Seen</th><th>Age</th><th>Assignee</th><th>Status</th>
                {canWrite && <th><span className="sr-only">Actions</span></th>}
              </tr>
            </thead>
            <tbody>
              {!grouped && shown.slice(0, visible).map((i) => renderRow(i))}
              {!grouped && shown.length > visible && (
                <tr>
                  <td colSpan={colCount} style={{ textAlign: 'center' }}>
                    <button type="button" className="ghost sm" onClick={() => setVisible((v) => v + PAGE_SIZE)}>
                      Show {Math.min(PAGE_SIZE, shown.length - visible)} more ({shown.length - visible} not shown)
                    </button>
                  </td>
                </tr>
              )}
              {grouped && groups.map((g) => {
                const open = openGroups.has(g.check)
                const worst = g.rows[0].severity
                const allSel = g.rows.every((i) => selected.has(i.fingerprint))
                return (
                  <Fragment key={`group-${g.check}`}>
                    <tr className="group">
                      {canWrite && (
                        <td>
                          <input type="checkbox" checked={allSel} aria-label={`Select all ${g.rows.length} issues from ${g.check}`}
                            onChange={() => {
                              const next = new Set(selected)
                              g.rows.forEach((i) => (allSel ? next.delete(i.fingerprint) : next.add(i.fingerprint)))
                              setSelected(next)
                            }} />
                        </td>
                      )}
                      <td><SeverityBadge severity={worst} /></td>
                      <td colSpan={colCount - (canWrite ? 2 : 1)}>
                        <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
                          <button type="button" className="disclosure" aria-expanded={open}
                            aria-label={`${open ? 'Collapse' : 'Expand'} ${g.check} group`}
                            onClick={() => setOpenGroups(toggleIn(openGroups, g.check))}>{open ? '−' : '+'}</button>
                          <span>{g.rows[0].title}</span>
                          <span className="muted mono" style={{ fontSize: 12, fontWeight: 400 }}>{g.check}</span>
                          <span className="chip">{g.rows.length} issue{g.rows.length === 1 ? '' : 's'}</span>
                          <span className="muted" style={{ fontSize: 12, fontWeight: 400 }}>worst: {worst}</span>
                        </div>
                      </td>
                    </tr>
                    {open && g.rows.map((i) => renderRow(i, true))}
                  </Fragment>
                )
              })}
            </tbody>
          </table>
          </div>
        )}
      </Card>

      <SuppressionRules rules={rules} error={rulesErr} canWrite={canWrite}
        onDeleted={() => { loadRules() }} />
    </>
  )
}

/** Rules that generalise a false-positive / accepted-risk verdict. Deleting one
 *  stops future matches; findings it already triaged keep their verdict. */
function SuppressionRules({ rules, error, canWrite, onDeleted }: {
  rules: SuppressionRule[]; error: string | null; canWrite: boolean; onDeleted: () => void
}) {
  const [busy, setBusy] = useState<string | null>(null)
  const [err, setErr] = useState<string | null>(null)
  if (!error && rules.length === 0) return null
  const remove = async (r: SuppressionRule) => {
    if (!window.confirm(`Delete this rule?\n\n${r.description}\n\nFindings it already marked keep their status.`)) return
    setBusy(r.id); setErr(null)
    try { await api.deleteSuppressionRule(r.id); onDeleted() }
    catch (e) { setErr(errText(e)) } finally { setBusy(null) }
  }
  return (
    <div style={{ marginTop: 16 }}><Card title="Suppression rules">
      <p className="muted" style={{ fontSize: 13, marginTop: 0 }}>
        Each rule repeats one person's verdict on findings of the same shape. Rules only touch findings nobody has
        triaged yet. Deleting a rule stops future matches; findings it already marked keep their status.
      </p>
      <Notice error={error ?? err} />
      {rules.length > 0 && (
        <div style={{ overflowX: 'auto' }}>
        <table className="tbl">
          <thead>
            <tr><th>Covers</th><th>Marks as</th><th>Why</th><th>Matched</th>{canWrite && <th><span className="sr-only">Actions</span></th>}</tr>
          </thead>
          <tbody>
            {rules.map((r) => (
              <tr key={r.id}>
                <td className="mono" style={{ fontSize: 12 }}>{r.description}</td>
                <td><span className="chip">{label(r.status)}</span></td>
                <td style={{ maxWidth: 320 }}><span className="pre-wrap">{r.note}</span></td>
                <td style={{ whiteSpace: 'nowrap' }}>
                  {r.hits} finding{r.hits === 1 ? '' : 's'}
                  {r.last_matched_at && <div className="hint" style={{ marginTop: 0 }} title={fmtDateTime(r.last_matched_at)}>last {relTime(r.last_matched_at)}</div>}
                </td>
                {canWrite && (
                  <td style={{ textAlign: 'right' }}>
                    <button className="ghost sm" disabled={busy === r.id} onClick={() => remove(r)}>
                      {busy === r.id ? <span className="spinner" /> : null} Delete
                    </button>
                  </td>
                )}
              </tr>
            ))}
          </tbody>
        </table>
        </div>
      )}
    </Card></div>
  )
}

function IssueDetail({ issue, history }: { issue: Issue; history: HistoryEntry[] | string | undefined }) {
  return (
    <div className="grid g-2" style={{ gap: 20 }}>
      <div>
        <dl className="kv" style={{ marginTop: 4 }}>
          <dt>Note</dt><dd>{issue.note ? <span className="pre-wrap">{issue.note}</span> : <span className="muted">—</span>}</dd>
          <dt>Last updated</dt>
          <dd>{issue.updated_at ? <span title={fmtDateTime(issue.updated_at)}>{relTime(issue.updated_at)}</span> : '—'}
            {issue.updated_by ? ` by ${actorLabel(issue.updated_by)}` : ''}</dd>
          <dt>First seen</dt><dd>{fmtDateTime(issue.first_seen)}</dd>
          <dt>Last seen</dt><dd>{fmtDateTime(issue.last_seen)}</dd>
          {issue.due_at && <><dt>Due</dt><dd>{fmtDateTime(issue.due_at)}</dd></>}
          <dt>URL</dt><dd className="mono" style={{ fontSize: 12 }}>{issue.target_url}</dd>
          <dt>Fingerprint</dt><dd className="mono" style={{ fontSize: 12 }}>{issue.fingerprint}</dd>
          {(issue.scan_ids?.length ?? 0) > 0 && (
            <>
              <dt>Scans</dt>
              <dd style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
                {issue.scan_ids!.slice(-5).map((id) => (
                  <Link key={id} to={`/scans/${id}`} className="mono" style={{ fontSize: 12 }}>{id.slice(0, 8)}</Link>
                ))}
                {issue.scan_ids!.length > 5 && <span className="muted" style={{ fontSize: 12 }}>+{issue.scan_ids!.length - 5} more</span>}
              </dd>
            </>
          )}
        </dl>
      </div>
      <div>
        <div className="section-label" style={{ marginTop: 4 }}>History</div>
        {history === undefined && <p className="muted" role="status"><span className="spinner" /> Loading history…</p>}
        {typeof history === 'string' && <Notice error={`History unavailable: ${history}`} />}
        {Array.isArray(history) && history.length === 0 && <p className="muted" style={{ fontSize: 13 }}>No triage or retest events yet.</p>}
        {Array.isArray(history) && history.length > 0 && <HistoryTimeline entries={history} />}
      </div>
    </div>
  )
}

export function HistoryTimeline({ entries }: { entries: HistoryEntry[] }) {
  return (
    <ol className="timeline">
      {entries.map((h, idx) => (
        <li key={`${h.at}-${idx}`} className={h.kind}>
          <div>
            <b>{h.kind === 'triage' ? `Triaged ${h.status ? label(h.status) : ''}` : `Retest: ${h.outcome ?? 'run'}`}</b>
            {h.actor && <span className="muted"> by {actorLabel(h.actor)}</span>}
            <span className="muted" title={fmtDateTime(h.at)}> · {relTime(h.at)}</span>
          </div>
          {h.assignee && <div className="muted" style={{ fontSize: 12 }}>assignee: {h.assignee}</div>}
          {h.note && <div className="pre-wrap" style={{ fontSize: 12.5 }}>{h.note}</div>}
          {h.detail && <div className="muted" style={{ fontSize: 12 }}>{h.detail}</div>}
          {h.scan_id && <Link to={`/scans/${h.scan_id}`} style={{ fontSize: 12 }}>scan {h.scan_id.slice(0, 8)}</Link>}
        </li>
      ))}
    </ol>
  )
}

function BulkBar({ fingerprints, onDone, onClear }: {
  fingerprints: string[]; onDone: (message: string) => Promise<void>; onClear: () => void
}) {
  const [status, setStatus] = useState<TriageStatus | ''>('')
  const [note, setNote] = useState('')
  const [assignee, setAssignee] = useState('')
  const [unassign, setUnassign] = useState(false)
  const [due, setDue] = useState('')
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState<string | null>(null)

  const needsNote = status !== '' && NEEDS_NOTE.has(status)
  const hasChange = status !== '' || assignee.trim() !== '' || unassign
  const canApply = hasChange && (!needsNote || note.trim() !== '') && !busy

  const apply = async () => {
    setBusy(true); setErr(null)
    try {
      const res = await api.bulkTriage({
        fingerprints,
        ...(status ? { status } : {}),
        ...(note.trim() ? { note: note.trim() } : {}),
        ...(unassign ? { assignee: '' } : assignee.trim() ? { assignee: assignee.trim() } : {}),
        ...(status === 'accepted_risk' && dateToIso(due) ? { due_at: dateToIso(due) } : {}),
      })
      await onDone(`Updated ${res.updated.length} issue${res.updated.length === 1 ? '' : 's'}.`)
    } catch (e) { setErr(errText(e)) } finally { setBusy(false) }
  }

  return (
    <div role="region" aria-label="Bulk triage">
      <div className="bulkbar">
        <div style={{ alignSelf: 'center' }}><b>{fingerprints.length} selected</b></div>
        <div>
          <label className="fld" htmlFor="bulk-status">Set status</label>
          <select id="bulk-status" value={status} onChange={(e) => setStatus(e.target.value as TriageStatus | '')} style={{ width: 'auto' }}>
            <option value="">keep current</option>
            {TRIAGE_STATUSES.map((s) => <option key={s} value={s}>{label(s)}</option>)}
          </select>
        </div>
        <div>
          <label className="fld" htmlFor="bulk-assignee">Set assignee</label>
          <input id="bulk-assignee" type="text" value={assignee} disabled={unassign} placeholder="keep current"
            onChange={(e) => setAssignee(e.target.value)} style={{ width: 170 }} />
        </div>
        <label className="check" style={{ alignSelf: 'center', marginTop: 18 }}>
          <input type="checkbox" checked={unassign} onChange={(e) => setUnassign(e.target.checked)} /> Unassign
        </label>
        {status === 'accepted_risk' && (
          <div>
            <label className="fld" htmlFor="bulk-due">Acceptance expires</label>
            <input id="bulk-due" type="date" value={due} onChange={(e) => setDue(e.target.value)} style={{ width: 170 }} />
          </div>
        )}
        {needsNote && (
          <div style={{ flex: '1 1 100%' }}>
            <label className="fld" htmlFor="bulk-note">Why are these {label(status)}? (required, kept in the audit trail)</label>
            <textarea id="bulk-note" rows={2} value={note} onChange={(e) => setNote(e.target.value)} />
          </div>
        )}
        <div style={{ display: 'flex', gap: 8, alignSelf: 'flex-end' }}>
          <button className="sm" disabled={!canApply} onClick={apply}>
            {busy ? <span className="spinner" /> : null} Apply
          </button>
          <button className="ghost sm" onClick={onClear}>Clear selection</button>
        </div>
      </div>
      <Notice error={err} />
    </div>
  )
}

/** Download every finding (SIEM-shaped NDJSON) for scans finished since a date,
 *  scoped to the workspace filter above. */
function FindingsExport({ workspaceId }: { workspaceId?: string }) {
  const [since, setSince] = useState('')
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState<string | null>(null)
  const run = async () => {
    setBusy(true); setErr(null)
    try {
      await api.downloadFindingsExport(/^\d{4}-\d{2}-\d{2}$/.test(since) ? `${since}T00:00:00Z` : undefined, workspaceId)
    } catch (e) { setErr(e instanceof Error ? e.message : String(e)) } finally { setBusy(false) }
  }
  return (
    <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
      <label htmlFor="export-since" className="muted" style={{ fontSize: 12.5, whiteSpace: 'nowrap' }}>Export since</label>
      <input id="export-since" type="date" value={since} onChange={(e) => setSince(e.target.value)} style={{ width: 'auto' }}
        aria-describedby="export-hint" />
      <span id="export-hint" className="sr-only">Optional. Leave empty to export findings from every completed scan{workspaceId ? ' in the selected workspace' : ''}.</span>
      <button type="button" className="ghost sm" disabled={busy} onClick={run}>
        {busy ? <span className="spinner" /> : <Icon.download />} Download findings export (NDJSON)
      </button>
      <span role="status" aria-live="polite" style={{ fontSize: 12, color: 'var(--crit)' }}>{err}</span>
    </span>
  )
}
