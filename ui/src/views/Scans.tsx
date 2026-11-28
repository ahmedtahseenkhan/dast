import type { KeyboardEvent, MouseEvent } from 'react'
import { useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { api, hasRole } from '../api'
import type { Scan } from '../types'
import {
  Card, Empty, Icon, Notice, SevChips, Site, StatusPill, clickableProps, friendlyError, relTime, siteOf, usePolling,
} from '../ui'

const RUNNING = new Set(['queued', 'running', 'cancelling'])
const FAILED = new Set(['failed', 'refused', 'stopped', 'cancelled'])

export function Scans() {
  const nav = useNavigate()
  const [scans, setScans] = useState<Scan[]>([])
  const [err, setErr] = useState<string | null>(null)
  const [actionErr, setActionErr] = useState<string | null>(null)
  const [busy, setBusy] = useState<string | null>(null)
  const [loaded, setLoaded] = useState(false)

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
  const ordered = [...scans].reverse()
  // Keep clicks and key presses on the action buttons from also opening the row.
  const stopClick = (e: MouseEvent | KeyboardEvent) => e.stopPropagation()

  return (
    <>
      <div className="page-head" style={{ display: 'flex', alignItems: 'flex-end', gap: 12 }}>
        <div style={{ flex: 1 }}>
          <h2>Scans</h2>
          <p>Every scan you've run, newest first.</p>
        </div>
        {canOperate && failedCount > 0 && (
          <button className="ghost sm" disabled={busy === '*'}
            onClick={() => act('*', () => api.clearFailedScans())}>
            <Icon.trash /> Clear failed ({failedCount})
          </button>
        )}
      </div>
      <Notice error={err} />
      <Notice error={actionErr} />
      <Card pad={false}>
        {loaded && ordered.length === 0 ? (
          <Empty>No scans yet. {canOperate && <Link to="/new">Start one →</Link>}</Empty>
        ) : (
          <table className="tbl">
            <thead>
              <tr><th>Target</th><th>Status</th><th>Findings</th><th>Started</th><th></th></tr>
            </thead>
            <tbody>
              {ordered.map((s) => {
                const running = RUNNING.has(s.status)
                const reason = friendlyError(s.error) || friendlyError(s.result?.stop_reason)
                return (
                  <tr key={s.id} className="clickable"
                    {...clickableProps(() => nav(`/scans/${s.id}`), `Open scan of ${siteOf(s.seed_url)}`)}>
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
                    <td className="muted">{relTime(s.started_at)}</td>
                    <td style={{ textAlign: 'right', whiteSpace: 'nowrap' }} onClick={stopClick} onKeyDown={stopClick}>
                      {canOperate && (running ? (
                        <button className="icon sm" title="Cancel scan" aria-label="Cancel scan" disabled={busy === s.id}
                          onClick={() => act(s.id, () => api.cancelScan(s.id))}><Icon.stop /></button>
                      ) : (
                        <button className="icon sm" title="Re-run this scan" aria-label="Re-run this scan" disabled={busy === s.id}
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
          </table>
        )}
      </Card>
    </>
  )
}
