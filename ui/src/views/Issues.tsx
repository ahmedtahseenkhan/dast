import { useCallback, useEffect, useMemo, useState } from 'react'
import { api } from '../api'
import type { Issue } from '../types'
import { TRIAGE_STATUSES } from '../types'
import { Card, Empty, Icon, Notice, SeverityBadge, SEV_RANK } from '../ui'

export function Issues() {
  const [issues, setIssues] = useState<Issue[]>([])
  const [err, setErr] = useState<string | null>(null)
  const [q, setQ] = useState('')
  const [sevFilter, setSevFilter] = useState('all')
  const [statusFilter, setStatusFilter] = useState('all')
  const [busy, setBusy] = useState<string | null>(null)

  const load = useCallback(async () => {
    try { setIssues(await api.listIssues()); setErr(null) }
    catch (e) { setErr(String(e instanceof Error ? e.message : e)) }
  }, [])
  useEffect(() => { load() }, [load])

  const triage = async (fp: string, status: string) => {
    setBusy(fp); try { await api.setTriage(fp, status); await load() } finally { setBusy(null) }
  }
  const retest = async (fp: string) => {
    setBusy(fp); try { await api.retest(fp); await load() } finally { setBusy(null) }
  }

  const shown = useMemo(() => issues
    .filter((i) => sevFilter === 'all' || i.severity === sevFilter)
    .filter((i) => statusFilter === 'all' || i.status === statusFilter)
    .filter((i) => !q.trim() || (i.title + i.target_url + i.check_id + (i.param || '')).toLowerCase().includes(q.toLowerCase()))
    .sort((a, b) => (SEV_RANK[a.severity] - SEV_RANK[b.severity]) || b.occurrences - a.occurrences),
  [issues, q, sevFilter, statusFilter])

  return (
    <>
      <div className="page-head"><h2>Issues</h2><p>Findings de-duplicated across every scan, with triage state you can track.</p></div>
      <Notice error={err} />
      <div className="toolbar">
        <input type="text" placeholder="Search issues…" value={q} onChange={(e) => setQ(e.target.value)} style={{ maxWidth: 260 }} />
        <div className="seg">
          {['all', 'critical', 'high', 'medium', 'low'].map((s) => (
            <button key={s} className={sevFilter === s ? 'on' : ''} onClick={() => setSevFilter(s)}>{s}</button>
          ))}
        </div>
        <select value={statusFilter} onChange={(e) => setStatusFilter(e.target.value)} style={{ width: 'auto' }}>
          <option value="all">any status</option>
          {TRIAGE_STATUSES.map((s) => <option key={s} value={s}>{s.replace('_', ' ')}</option>)}
        </select>
      </div>

      <Card pad={false}>
        {shown.length === 0 ? <Empty>No issues match.</Empty> : (
          <table className="tbl">
            <thead><tr><th>Severity</th><th>Issue</th><th>Seen</th><th>Status</th><th></th></tr></thead>
            <tbody>
              {shown.map((i) => (
                <tr key={i.fingerprint}>
                  <td><SeverityBadge severity={i.severity} /></td>
                  <td>
                    <div style={{ fontWeight: 600 }}>{i.title}</div>
                    <div className="muted mono" style={{ fontSize: 12 }}>{i.check_id} · {i.cwe}{i.param ? ` · ${i.param}` : ''} · {i.target_url.replace(/^https?:\/\//, '')}</div>
                  </td>
                  <td><span className="chip">{i.occurrences}×</span></td>
                  <td>
                    <select value={i.status} disabled={busy === i.fingerprint} style={{ width: 'auto', minWidth: 130 }}
                      onChange={(e) => triage(i.fingerprint, e.target.value)}>
                      {TRIAGE_STATUSES.map((s) => <option key={s} value={s}>{s.replace('_', ' ')}</option>)}
                    </select>
                  </td>
                  <td style={{ textAlign: 'right' }}>
                    <button className="ghost sm" disabled={busy === i.fingerprint} onClick={() => retest(i.fingerprint)}>
                      {busy === i.fingerprint ? <span className="spinner" /> : <Icon.refresh />} Retest
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </Card>
    </>
  )
}
