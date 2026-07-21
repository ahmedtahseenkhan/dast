import { useEffect, useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { api } from '../api'
import type { Issue, Scan } from '../types'
import { SEVERITIES } from '../types'
import { Card, Empty, Icon, Notice, SevBar, SevChips, StatusPill, relTime } from '../ui'

export function Overview() {
  const nav = useNavigate()
  const [scans, setScans] = useState<Scan[]>([])
  const [issues, setIssues] = useState<Issue[]>([])
  const [err, setErr] = useState<string | null>(null)

  useEffect(() => {
    let stop = false
    const load = async () => {
      try {
        const [s, i] = await Promise.all([api.listScans(), api.listIssues()])
        if (!stop) { setScans(s); setIssues(i); setErr(null) }
      } catch (e) { if (!stop) setErr(String(e instanceof Error ? e.message : e)) }
    }
    load()
    const t = setInterval(load, 3000)
    return () => { stop = true; clearInterval(t) }
  }, [])

  const open = issues.filter((i) => !['false_positive', 'fixed', 'accepted_risk'].includes(i.status))
  const counts: Record<string, number> = {}
  for (const i of open) counts[i.severity] = (counts[i.severity] || 0) + 1
  const running = scans.filter((s) => s.status === 'running' || s.status === 'queued').length
  const crit = (counts.critical || 0) + (counts.high || 0)

  if (err) return <Notice error={err} />

  return (
    <>
      <div className="page-head"><h2>Overview</h2><p>Your security posture at a glance.</p></div>

      <div className="grid g-4">
        <Card pad={false}><div className="kpi"><div className="l">Open issues</div><div className="n">{open.length}</div></div></Card>
        <Card pad={false}><div className="kpi"><div className="l">Critical + High</div><div className="n" style={{ color: crit ? 'var(--crit)' : undefined }}>{crit}</div></div></Card>
        <Card pad={false}><div className="kpi"><div className="l">Total scans</div><div className="n">{scans.length}</div></div></Card>
        <Card pad={false}><div className="kpi"><div className="l">Running</div><div className="n">{running || '—'}</div></div></Card>
      </div>

      <div style={{ height: 16 }} />
      <div className="grid g-2">
        <Card title="Open issues by severity">
          {open.length === 0 ? <p className="muted" style={{ margin: 0 }}>No open issues. Nice.</p> : (
            <>
              <SevBar counts={counts} />
              <div style={{ display: 'flex', flexDirection: 'column', gap: 8, marginTop: 14 }}>
                {SEVERITIES.filter((s) => counts[s]).map((s) => (
                  <div key={s} style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
                    <span className={`dot sev-${s}`} />
                    <span style={{ textTransform: 'capitalize', flex: 1 }}>{s}</span>
                    <b>{counts[s]}</b>
                  </div>
                ))}
              </div>
              <Link to="/issues"><button className="ghost sm" style={{ marginTop: 14 }}>View all issues</button></Link>
            </>
          )}
        </Card>

        <Card title="Recent scans" right={<Link to="/scans"><button className="ghost sm">All</button></Link>}>
          {scans.length === 0 ? (
            <Empty>No scans yet. <Link to="/new">Run your first scan →</Link></Empty>
          ) : (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 2 }}>
              {[...scans].reverse().slice(0, 6).map((s) => (
                <div key={s.id} onClick={() => nav(`/scans/${s.id}`)}
                  style={{ display: 'flex', alignItems: 'center', gap: 10, padding: '9px 6px', borderRadius: 8, cursor: 'pointer' }}
                  onMouseEnter={(e) => (e.currentTarget.style.background = 'var(--line-2)')}
                  onMouseLeave={(e) => (e.currentTarget.style.background = 'transparent')}>
                  <span style={{ flex: 1, minWidth: 0 }}>
                    <div style={{ fontWeight: 600, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{s.target ?? s.seed_url}</div>
                    <div className="muted" style={{ fontSize: 12 }}>{relTime(s.started_at)}</div>
                  </span>
                  {s.result?.findings_by_severity ? <SevChips counts={s.result.findings_by_severity} /> : null}
                  {s.status === 'running' || s.status === 'queued'
                    ? <span className="pill running"><span className="spinner" /></span>
                    : <StatusPill status={s.status} />}
                </div>
              ))}
            </div>
          )}
        </Card>
      </div>

      <div style={{ height: 16 }} />
      <Card>
        <div style={{ display: 'flex', alignItems: 'center', gap: 14 }}>
          <span className="logo" style={{ width: 40, height: 40, borderRadius: 10, background: 'var(--accent-soft)', color: 'var(--accent)', display: 'grid', placeItems: 'center' }}><Icon.scan /></span>
          <div style={{ flex: 1 }}>
            <b>Ready to scan?</b>
            <div className="muted" style={{ fontSize: 13 }}>Paste a URL — scope & authorization are set up for you. Authenticated (login) scans supported.</div>
          </div>
          <Link to="/new"><button><Icon.scan /> New scan</button></Link>
        </div>
      </Card>
    </>
  )
}
