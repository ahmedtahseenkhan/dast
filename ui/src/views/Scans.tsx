import type { KeyboardEvent, MouseEvent } from 'react'
import { useMemo, useState } from 'react'
import { Link, useNavigate, useSearchParams } from 'react-router-dom'
import { api, hasRole } from '../api'
import type { Scan } from '../types'
import {
  Card, Empty, Icon, Notice, SevChips, Site, StatusPill, clickableProps, fmtDateTime, fmtDuration, friendlyError,
  relTime, siteOf, usePolling,
} from '../ui'

const RUNNING = new Set(['queued', 'running', 'cancelling', 'waiting'])
const FAILED = new Set(['failed', 'refused', 'stopped', 'cancelled'])

type StatusFilter = 'all' | 'running' | 'completed' | 'failed'
const STATUS_FILTERS: { key: StatusFilter; label: string }[] = [
  { key: 'all', label: 'All' }, { key: 'running', label: 'Running' },
  { key: 'completed', label: 'Completed' }, { key: 'failed', label: 'Failed or stopped' },
]
const matchesStatus = (s: Scan, f: StatusFilter) =>
  f === 'all' || (f === 'running' ? RUNNING.has(s.status) : f === 'failed' ? FAILED.has(s.status) : s.status === 'completed')

/** What the scan was set to do, in a few words. */
function profileText(s: Scan): string {
  const parts = [s.policy_name ?? (s.profile === 'light' ? 'Light' : 'Full scan')]
  if (s.active === false) parts.push('passive')
  if (s.api_definition) parts.push('API')
  return parts.join(' · ')
}

export function Scans() {
  const nav = useNavigate()
  const [params, setParams] = useSearchParams()
  const [scans, setScans] = useState<Scan[]>([])
  const [err, setErr] = useState<string | null>(null)
  const [actionErr, setActionErr] = useState<string | null>(null)
  const [busy, setBusy] = useState<string | null>(null)
  const [loaded, setLoaded] = useState(false)
  const [selected, setSelected] = useState<Set<string>>(new Set())
  const q = params.get('q') ?? ''
  const status = (STATUS_FILTERS.find((f) => f.key === params.get('status'))?.key ?? 'all') as StatusFilter
  const setParam = (k: string, v: string) => {
    const next = new URLSearchParams(params)
    if (v) next.set(k, v); else next.delete(k)
    setParams(next, { replace: true })
  }

  const load = async () => {
    try {
      setScans(await api.listScans()); setErr(null)
    } catch (e) {
      setErr(String(e instanceof Error ? e.message : e))
    } finally {
      setLoaded(true)
    }
  }

  usePolling(load, 2500)
  const canOperate = hasRole('operator')

  const act = async (id: string, fn: () => Promise<unknown>) => {
    setBusy(id); setActionErr(null)
    try { await fn(); await load() }
    catch (e) { setActionErr(String(e instanceof Error ? e.message : e)) }
    finally { setBusy(null) }
  }

  const failedCount = scans.filter((s) => FAILED.has(s.status)).length
  const ordered = useMemo(() => {
    const needle = q.trim().toLowerCase()
    return [...scans].reverse().filter((s) => matchesStatus(s, status)
      && (!needle || s.seed_url.toLowerCase().includes(needle) || (s.target ?? '').toLowerCase().includes(needle)))
  }, [scans, q, status])
  // Selection only ever covers rows the filter shows, so a bulk action never
  // touches a scan the user cannot see.
  const visibleIds = new Set(ordered.map((s) => s.id))
  const chosen = [...selected].filter((id) => visibleIds.has(id))
  const chosenScans = ordered.filter((s) => chosen.includes(s.id))
  const rerunnable = chosenScans.filter((s) => !RUNNING.has(s.status))
  const allChosen = ordered.length > 0 && chosen.length === ordered.length
  const toggle = (id: string) => setSelected((cur) => {
    const next = new Set(cur)
    if (next.has(id)) next.delete(id); else next.add(id)
    return next
  })

  const bulk = async (what: 'rerun' | 'delete') => {
    const list = what === 'rerun' ? rerunnable : chosenScans
    if (!list.length) return
    if (what === 'delete' && !confirm(`Delete ${list.length} scan${list.length === 1 ? '' : 's'} and their findings?`)) return
    if (what === 'rerun' && !confirm(`Start ${list.length} scan${list.length === 1 ? '' : 's'} again with the same settings?`)) return
    setBusy('*bulk'); setActionErr(null)
    const errors: string[] = []
    for (const s of list) {
      try { await (what === 'rerun' ? api.rerunScan(s.id) : api.deleteScan(s.id)) }
      catch (e) { errors.push(`${siteOf(s.seed_url)}: ${e instanceof Error ? e.message : e}`) }
    }
    setSelected(new Set())
    if (errors.length) setActionErr(errors.join('\n'))
    await load()
    setBusy(null)
  }

  // Keep clicks and key presses on the action buttons from also opening the row.
  const stopClick = (e: MouseEvent | KeyboardEvent) => e.stopPropagation()
  const filtered = q || status !== 'all'

  return (
    <>
      <div className="page-head" style={{ display: 'flex', alignItems: 'flex-end', gap: 12 }}>
        <div style={{ flex: 1 }}>
          <h2>Scans</h2>
          <p>Every scan you've run, newest first.</p>
        </div>
        <Link to="/groups"><button className="ghost sm"><Icon.list /> Group scans</button></Link>
        {canOperate && failedCount > 0 && (
          <button className="ghost sm" disabled={busy === '*'}
            onClick={() => act('*', () => api.clearFailedScans())}>
            <Icon.trash /> Clear failed ({failedCount})
          </button>
        )}
      </div>
      <Notice error={err} />
      <Notice error={actionErr} preWrap />

      <div className="toolbar">
        <input type="text" placeholder="Search by address…" aria-label="Search scans by address" value={q}
          onChange={(e) => setParam('q', e.target.value)} style={{ width: 280 }} />
        <div className="seg" role="group" aria-label="Status filter">
          {STATUS_FILTERS.map((f) => (
            <button key={f.key} type="button" className={status === f.key ? 'on' : ''} aria-pressed={status === f.key}
              onClick={() => setParam('status', f.key === 'all' ? '' : f.key)}>{f.label}</button>
          ))}
        </div>
        <span className="grow" />
        {canOperate && chosen.length > 0 && (
          <span className="bulkbar" role="group" aria-label="Actions on selected scans">
            <b>{chosen.length}</b> selected
            <button className="ghost sm" disabled={busy !== null || rerunnable.length === 0} onClick={() => bulk('rerun')}>
              <Icon.rerun /> Re-run{rerunnable.length !== chosen.length ? ` ${rerunnable.length}` : ''}
            </button>
            <button className="ghost sm" disabled={busy !== null} onClick={() => bulk('delete')}><Icon.trash /> Delete</button>
            <button className="subtle sm" onClick={() => setSelected(new Set())}>Clear</button>
          </span>
        )}
        <span className="muted" role="status" style={{ fontSize: 12.5 }}>
          {filtered ? `${ordered.length} of ${scans.length}` : `${scans.length}`} scan{scans.length === 1 ? '' : 's'}
        </span>
      </div>

      <Card pad={false}>
        {loaded && scans.length === 0 ? (
          <Empty>No scans yet. {canOperate && <Link to="/new">Start one →</Link>}</Empty>
        ) : loaded && ordered.length === 0 ? (
          <Empty>No scan matches these filters.</Empty>
        ) : (
          <div className="scroll-x"><table className="tbl">
            <thead>
              <tr>
                {canOperate && (
                  <th style={{ width: 34 }}>
                    <input type="checkbox" aria-label="Select every scan shown" checked={allChosen}
                      onChange={() => setSelected(allChosen ? new Set() : new Set(ordered.map((s) => s.id)))} />
                  </th>
                )}
                <th>Target</th><th>Status</th><th>Findings</th><th>Profile</th><th>Started</th>
                <th className="num">Duration</th><th><span className="sr-only">Actions</span></th>
              </tr>
            </thead>
            <tbody>
              {ordered.map((s) => {
                const running = RUNNING.has(s.status)
                const reason = friendlyError(s.error) || friendlyError(s.result?.stop_reason)
                return (
                  <tr key={s.id} className="clickable"
                    {...clickableProps(() => nav(`/scans/${s.id}`), `Open scan of ${siteOf(s.seed_url)}`)}>
                    {canOperate && (
                      <td onClick={stopClick} onKeyDown={stopClick}>
                        <input type="checkbox" aria-label={`Select scan of ${siteOf(s.seed_url)}`}
                          checked={selected.has(s.id)} onChange={() => toggle(s.id)} />
                      </td>
                    )}
                    <td>
                      <div style={{ fontWeight: 600 }}><Site url={s.seed_url} name={s.target} /></div>
                      <div className="muted mono" style={{ fontSize: 12 }}>{s.seed_url}</div>
                    </td>
                    <td>
                      {running
                        ? <span className="pill running"><span className="spinner" style={{ marginRight: 6, verticalAlign: -2 }} />{s.result?.phase ?? s.status}</span>
                        : <StatusPill status={s.status} />}
                      {reason && !running && (
                        <div className="muted" style={{ fontSize: 11.5, marginTop: 3, maxWidth: 340 }}>{reason}</div>
                      )}
                    </td>
                    <td>{s.result?.findings_by_severity
                      ? <SevChips counts={s.result.findings_by_severity} />
                      : <span className="muted">—</span>}</td>
                    <td className="muted" style={{ whiteSpace: 'nowrap' }}>{profileText(s)}</td>
                    <td className="muted" title={fmtDateTime(s.started_at)} style={{ whiteSpace: 'nowrap' }}>{relTime(s.started_at)}</td>
                    <td className="num muted" title={s.finished_at ? `Finished ${fmtDateTime(s.finished_at)}` : undefined}>
                      {running ? '…' : fmtDuration(s.started_at, s.finished_at)}
                    </td>
                    <td style={{ textAlign: 'right', whiteSpace: 'nowrap' }} onClick={stopClick} onKeyDown={stopClick}>
                      {!running && (
                        <button className="ghost sm" title="Open the technical report" disabled={busy === s.id}
                          onClick={() => act(s.id, () => api.openScanHtml(s.id, 'report.html', `novascan-report-${s.id}`))}>
                          <Icon.report /> Report
                        </button>
                      )}
                      {canOperate && (running ? (
                        <button className="icon sm" title="Cancel scan" aria-label="Cancel scan" disabled={busy === s.id}
                          style={{ marginLeft: 6 }}
                          onClick={() => act(s.id, () => api.cancelScan(s.id))}><Icon.stop /></button>
                      ) : (
                        <button className="icon sm" title="Re-run this scan" aria-label="Re-run this scan" disabled={busy === s.id}
                          style={{ marginLeft: 6 }}
                          onClick={() => act(s.id, () => api.rerunScan(s.id).then((r) => nav(`/scans/${r.id}`)))}><Icon.rerun /></button>
                      ))}
                      {canOperate && (
                        <button className="icon sm" title="Delete scan" aria-label="Delete scan" disabled={busy === s.id}
                          style={{ marginLeft: 6 }}
                          onClick={() => { if (confirm('Delete this scan and its findings?')) act(s.id, () => api.deleteScan(s.id)) }}>
                          <Icon.trash />
                        </button>
                      )}
                    </td>
                  </tr>
                )
              })}
            </tbody>
          </table></div>
        )}
      </Card>
    </>
  )
}
