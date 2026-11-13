import { type CSSProperties, type ReactNode, useMemo, useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { api, hasRole } from '../api'
import type { Issue, Scan, Schedule, Severity, Target, Trend, TrendDay } from '../types'
import { SEVERITIES } from '../types'
import { ForecastPanel } from './ForecastPanel'
import { TrendPanel } from './TrendChart'
import { phasePercent } from './ScanDetail'
import {
  Card, Empty, Icon, Notice, SEV_RANK, SeverityBadge, StatusPill, clickableProps, errText, friendlyError,
  relTime, relWhen, usePolling,
} from '../ui'

/* The overview answers four questions in order: how much is open and how bad,
 * how fresh the picture is, what is happening right now, and where to look
 * first. Every mark on it is backed by visible numbers, so colour is never the
 * only channel. */

const SEV_LABEL: Record<Severity, string> = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low', info: 'Info' }
const SEV_LETTER: Record<Severity, string> = { critical: 'C', high: 'H', medium: 'M', low: 'L', info: 'I' }
const CLOSED = new Set(['false_positive', 'fixed', 'accepted_risk'])
const RUNNING = new Set(['queued', 'running', 'cancelling'])
const FAILED = new Set(['failed', 'refused', 'stopped', 'cancelled'])
const DAY_MS = 86_400_000

type Fresh = 'fresh' | 'aging' | 'stale' | 'never'
const FRESH_LABEL: Record<Fresh, string> = { fresh: 'Under 7 days', aging: '7–30 days', stale: 'Over 30 days', never: 'Never scanned' }
const FRESH_ORDER: Fresh[] = ['fresh', 'aging', 'stale', 'never']

/** One row of the inventory: a saved target, or (with no saved targets) a scanned host. */
interface Surface {
  id: string
  name: string
  url: string
  kind: 'web' | 'api'
  targetId: string | null
  last: {
    id: string; status: string; at: string | null; finishedAt: string | null; counts: Record<string, number>
    /** Why it failed or stopped, when it did. */
    reason: string | null
    /** False when the scan did not finish: no findings is then not "clean". */
    complete: boolean
  } | null
  scans30: number
  schedules: number
}

const ageDays = (iso: string | null | undefined): number | null => {
  if (!iso) return null
  const t = new Date(iso).getTime()
  return Number.isNaN(t) ? null : (Date.now() - t) / DAY_MS
}
const hostOf = (url: string): string => { try { return new URL(url).host } catch { return url } }
const openTotal = (d: TrendDay) => SEVERITIES.reduce((n, s) => n + (d.open[s] ?? 0), 0)

function freshness(at: string | null | undefined): Fresh {
  const d = ageDays(at)
  if (d === null) return 'never'
  return d < 7 ? 'fresh' : d < 30 ? 'aging' : 'stale'
}

function fmtDuration(start: string | null | undefined, end: string | null | undefined): string {
  if (!start || !end) return '—'
  const ms = new Date(end).getTime() - new Date(start).getTime()
  if (!Number.isFinite(ms) || ms < 0) return '—'
  const s = Math.round(ms / 1000)
  if (s < 60) return `${s}s`
  const m = Math.floor(s / 60)
  if (m < 60) return `${m}m ${String(s % 60).padStart(2, '0')}s`
  return `${Math.floor(m / 60)}h ${String(m % 60).padStart(2, '0')}m`
}

const fmtAge = (days: number | null | undefined): string =>
  days === null || days === undefined ? '—' : days < 1 ? 'today' : `${Math.floor(days)}d`

/* ------------------------------------------------------------------ view */

export function Overview() {
  const nav = useNavigate()
  const canOperate = hasRole('operator')
  const [scans, setScans] = useState<Scan[]>([])
  const [issues, setIssues] = useState<Issue[]>([])
  const [targets, setTargets] = useState<Target[]>([])
  const [schedules, setSchedules] = useState<Schedule[]>([])
  const [trend, setTrend] = useState<Trend | null>(null)
  const [loaded, setLoaded] = useState(false)
  const [err, setErr] = useState<string | null>(null)
  const [actionErr, setActionErr] = useState<string | null>(null)
  const [busy, setBusy] = useState<string | null>(null)

  // Live things poll fast; the inventory and history refresh on a slower beat.
  usePolling(async () => {
    try {
      const [s, i] = await Promise.all([api.listScans(), api.listIssues()])
      setScans(s); setIssues(i); setErr(null)
    } catch (e) { setErr(errText(e)) } finally { setLoaded(true) }
  }, 4000)
  usePolling(async () => {
    const [t, sch] = await Promise.all([
      api.listTargets().catch(() => null),
      api.listSchedules().catch(() => null),
    ])
    if (t) setTargets(t)
    if (sch) setSchedules(sch)
  }, 15000)
  usePolling(async () => { try { setTrend(await api.trend(30)) } catch { /* sparklines are optional */ } }, 60000)

  /* ---- derived */
  const open = useMemo(() => issues.filter((i) => !CLOSED.has(i.status)), [issues])
  const counts = useMemo(() => {
    const c: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 }
    for (const i of open) if (i.severity in c) c[i.severity as Severity]++
    return c
  }, [open])
  const running = useMemo(() => scans.filter((s) => RUNNING.has(s.status)), [scans])
  const failed7d = useMemo(() => scans.filter((s) => FAILED.has(s.status) && (ageDays(s.started_at) ?? 99) < 7).length, [scans])
  const overdue = useMemo(() => open.filter((i) => i.sla_breached).length, [open])
  const enabledSchedules = schedules.filter((s) => s.enabled).length
  const upNext = useMemo(() => schedules
    .filter((s) => s.enabled && s.next_run_at)
    .sort((a, b) => new Date(a.next_run_at!).getTime() - new Date(b.next_run_at!).getTime())
    .slice(0, 3), [schedules])
  const targetName = (id?: string | null) => (id ? targets.find((t) => t.id === id)?.name ?? null : null)

  // Deltas vs a week ago and the 30-day sparkline come from the trend history.
  const week = useMemo(() => {
    const days = trend?.days ?? []
    if (days.length < 2) return null
    const last = days[days.length - 1]
    const prev = days[Math.max(0, days.length - 8)]
    const delta: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 }
    for (const s of SEVERITIES) delta[s] = (last.open[s] ?? 0) - (prev.open[s] ?? 0)
    return { delta, series: days.map(openTotal), from: openTotal(prev), to: openTotal(last) }
  }, [trend])

  const surfaces = useMemo<Surface[]>(() => {
    const recent = (at: string | null) => (ageDays(at) ?? 99) < 30
    const reasonOf = (s: Scan) => friendlyError(s.error) || friendlyError(s.result?.stop_reason) || null
    const fromScan = (s: Scan): Surface['last'] =>
      ({ id: s.id, status: s.status, at: s.started_at, finishedAt: s.finished_at, counts: s.result?.findings_by_severity ?? {}, reason: reasonOf(s), complete: s.completeness?.complete ?? s.status === 'completed' })
    if (targets.length) {
      return targets.map((t) => {
        // A scan belongs to this target when it was launched from it, or when it is
        // an unlinked scan (quick scan, "Edit & re-run", New Scan without "Save as
        // target") of the same host:port. The server's last_scan knows only the
        // first kind, so a target whose newest scan was a quick scan read as stale
        // while that scan — a day old — sat in the list below.
        const mine = scans.filter((s) =>
          s.saved_target_id === t.id || (!s.saved_target_id && hostOf(s.seed_url) === (t.host ?? hostOf(t.seed_url))))
        const newest = mine.reduce<Scan | null>((best, s) =>
          !best || new Date(s.started_at ?? Date.now()).getTime() >= new Date(best.started_at ?? Date.now()).getTime() ? s : best, null)
        const server = t.last_scan
        const serverAt = server ? new Date(server.created_at ?? 0).getTime() : -1
        const last: Surface['last'] =
          newest && new Date(newest.started_at ?? Date.now()).getTime() >= serverAt ? fromScan(newest)
            : server ? {
              id: server.id, status: server.status, at: server.created_at, finishedAt: server.finished_at,
              counts: server.findings_by_severity,
              reason: friendlyError(server.error) || friendlyError(server.stop_reason) || null,
              complete: server.completeness?.complete ?? server.status === 'completed',
            } : null
        return {
          id: t.id, name: t.name, url: t.seed_url, kind: t.kind, targetId: t.id,
          last,
          scans30: mine.filter((s) => recent(s.started_at)).length,
          schedules: t.schedule_ids.length,
        }
      })
    }
    // No saved targets yet: the inventory is every host that has been scanned.
    const byHost = new Map<string, Surface>()
    for (const s of [...scans].reverse()) {
      const host = hostOf(s.seed_url)
      const cur = byHost.get(host)
      const startedMs = new Date(s.started_at ?? 0).getTime()
      if (!cur) {
        byHost.set(host, {
          // `host` carries the port, so two services on one address stay tellable
          // apart; the scan's own `target` is only more informative when it is a
          // real name rather than that same address.
          id: host, name: s.target && s.target !== host && !host.startsWith(`${s.target}:`) ? s.target : host,
          url: s.seed_url, kind: s.api_definition ? 'api' : 'web', targetId: null,
          last: fromScan(s),
          scans30: recent(s.started_at) ? 1 : 0,
          schedules: schedules.filter((x) => hostOf(x.seed_url) === host && x.enabled).length,
        })
      } else {
        if (recent(s.started_at)) cur.scans30++
        if (cur.last && startedMs > new Date(cur.last.at ?? 0).getTime())
          cur.last = fromScan(s)
      }
    }
    return [...byHost.values()]
  }, [targets, scans, schedules])

  const freshCounts = useMemo(() => {
    const c: Record<Fresh, number> = { fresh: 0, aging: 0, stale: 0, never: 0 }
    for (const s of surfaces) c[freshness(s.last?.finishedAt ?? s.last?.at)]++
    return c
  }, [surfaces])
  const failedSurfaces = surfaces.filter((s) => s.last && FAILED.has(s.last.status)).length
  const covered = freshCounts.fresh + freshCounts.aging
  const coverage = surfaces.length ? covered / surfaces.length : 0
  const inventory = useMemo(() => [...surfaces]
    .sort((a, b) => new Date(b.last?.at ?? 0).getTime() - new Date(a.last?.at ?? 0).getTime())
    .slice(0, 8), [surfaces])

  // One row per finding per site. A header check fires once per URL and the row
  // shows no path, so without this the same title and host filled all six slots.
  const topRisks = useMemo(() => {
    const sorted = [...open].sort((a, b) => (SEV_RANK[a.severity] ?? 9) - (SEV_RANK[b.severity] ?? 9)
      || Number(!!b.sla_breached) - Number(!!a.sla_breached)
      || (b.age_days ?? 0) - (a.age_days ?? 0))
    const seen = new Map<string, Issue & { urls: number }>()
    for (const i of sorted) {
      const key = `${i.title}\u0000${hostOf(i.target_url)}`
      const cur = seen.get(key)
      if (cur) cur.urls++
      else seen.set(key, { ...i, urls: 1 })
    }
    return [...seen.values()].slice(0, 6)
  }, [open])

  const scanNow = async (s: Surface) => {
    if (!s.targetId) return
    setBusy(s.id); setActionErr(null)
    try { const scan = await api.scanTarget(s.targetId); nav(`/scans/${scan.id}`) }
    catch (e) { setActionErr(errText(e)) } finally { setBusy(null) }
  }

  if (err && !loaded) return <Notice error={err} />
  const nothingYet = loaded && scans.length === 0 && targets.length === 0
  const total = open.length

  return (
    <div className="dash">
      <div className="dash-head">
        <div className="page-head"><h2>Overview</h2><p>Your security posture at a glance.</p></div>
        <div className="live" role="status" aria-live="polite">
          <span className={`pulse${running.length ? ' on' : ''}`} aria-hidden="true" />
          <span>{running.length ? <><b>{running.length}</b> running</> : 'Idle'}</span>
          <span className="sep" aria-hidden="true" />
          <span><b>{enabledSchedules}</b> scheduled</span>
        </div>
      </div>
      <Notice error={err} />
      <Notice error={actionErr} />

      {nothingYet && (
        <div className="welcome">
          <span className="logo"><Icon.scan /></span>
          <div>
            <h3>Nothing scanned yet</h3>
            <p>{canOperate
              ? 'Paste a URL to run your first scan, or save a target so schedules and CI can scan it by name. This page fills in as results arrive.'
              : 'This page fills in once an operator runs the first scan.'}</p>
          </div>
          {canOperate && <Link to="/new"><button><Icon.scan /> New scan</button></Link>}
        </div>
      )}

      {/* ---- posture strip */}
      <section className="card strip" aria-label="Security posture">
        <section aria-labelledby="dash-open">
          <div className="l"><span id="dash-open">Open issues</span><span className="grow" /><Link to="/issues">All issues</Link></div>
          <div className="hero-row">
            <span className="hero">{total.toLocaleString()}</span>
            <span className="hero-sub">
              across <b>{surfaces.length.toLocaleString()}</b> {targets.length ? 'target' : 'host'}{surfaces.length === 1 ? '' : 's'}
              {week && week.from !== week.to && (
                <> · {week.to > week.from ? 'up' : 'down'} from <b>{week.from.toLocaleString()}</b> a week ago</>
              )}
            </span>
            {week && week.series.some((v) => v > 0) && <Sparkline values={week.series} label={`Open issues over the last ${week.series.length} days`} />}
          </div>
          <SegBar parts={SEVERITIES.map((s) => ({ key: s, cls: `s-${s}`, label: SEV_LABEL[s], value: counts[s] }))} />
          <ul className="keys" aria-label="Open issues by severity">
            {SEVERITIES.map((s) => (
              <li key={s}><span className={`key s-${s}`} aria-hidden="true" />{SEV_LABEL[s]} <b>{counts[s]}</b></li>
            ))}
          </ul>
        </section>

        <section aria-labelledby="dash-fresh">
          <div className="l"><span id="dash-fresh">Scan freshness</span><span className="grow" /><Link to="/targets">Targets</Link></div>
          <div className="stat-row">
            <span className="stat">{surfaces.length.toLocaleString()}<small>{targets.length ? 'targets' : 'hosts'}</small></span>
            <span className="stat">{failedSurfaces}<small>failed last scan</small></span>
          </div>
          <SegBar parts={FRESH_ORDER.map((f) => ({ key: f, cls: `s-${f}`, label: FRESH_LABEL[f], value: freshCounts[f] }))} />
          <ul className="keys" aria-label="Targets by time since last scan">
            {FRESH_ORDER.map((f) => (
              <li key={f}><span className={`key s-${f}`} aria-hidden="true" />{FRESH_LABEL[f]} <b>{freshCounts[f]}</b></li>
            ))}
          </ul>
        </section>

        <section aria-labelledby="dash-cov">
          <div className="l"><span id="dash-cov">30-day coverage</span></div>
          <Ring ratio={coverage} label={`${Math.round(coverage * 100)}% of ${targets.length ? 'targets' : 'hosts'} scanned in the last 30 days`}>
            <b>{covered}</b> of <b>{surfaces.length}</b> {targets.length ? 'targets' : 'hosts'} scanned in the last 30 days.
            {freshCounts.never > 0 && <> <Link to="/targets">{freshCounts.never} never scanned.</Link></>}
            {surfaces.length === 0 && ' Save a target to track coverage.'}
          </Ring>
        </section>
      </section>

      {/* ---- severity tiles */}
      <div className="tiles" role="list" aria-label="Open issues by severity">
        {SEVERITIES.map((s) => {
          const d = week?.delta[s] ?? 0
          return (
            <Link key={s} role="listitem" to={`/issues?severity=${s}`} className="tile"
              style={{ '--tile': `var(--t-${s})` } as CSSProperties}
              aria-label={`${counts[s]} open ${SEV_LABEL[s].toLowerCase()} issue${counts[s] === 1 ? '' : 's'}${
                week ? `, ${d === 0 ? 'unchanged' : `${d > 0 ? 'up' : 'down'} ${Math.abs(d)}`} since last week` : ''}`}>
              <div className="l"><span className={`key s-${s}`} aria-hidden="true" />{SEV_LABEL[s]}</div>
              <div className="n">{counts[s].toLocaleString()}</div>
              <div className="d" aria-hidden="true">
                {week ? <Delta value={d} /> : <span>&nbsp;</span>}
                {week && <span>vs 7 days ago</span>}
              </div>
            </Link>
          )
        })}
      </div>

      {/* ---- trend + activity rail */}
      <div className="dash-main">
        <TrendPanel />
        <Card title="Activity">
          <div className="rail">
            <div>
              <div className="rail-h">
                <span className={`pulse${running.length ? ' on' : ''}`} aria-hidden="true" />
                Running now<span className="grow" /><Link to="/scans">All scans</Link>
              </div>
              {running.length === 0 ? <div className="rail-empty">No scans in progress.</div> : running.map((s) => {
                const pct = phasePercent(s.result)
                return (
                  <Link key={s.id} to={`/scans/${s.id}`} className="run-row">
                    <div className="t"><b>{s.target ?? hostOf(s.seed_url)}</b><span>{s.result?.phase ?? s.status}</span></div>
                    <div className="progress-track" role="progressbar" aria-valuemin={0} aria-valuemax={100} aria-valuenow={Math.round(pct)}
                      aria-label={`Scan of ${s.target ?? hostOf(s.seed_url)}`}>
                      <div style={{ width: `${pct}%` }} />
                    </div>
                  </Link>
                )
              })}
            </div>

            <div>
              <div className="rail-h">Up next<span className="grow" /><Link to="/schedules">Schedules</Link></div>
              {upNext.length === 0 ? (
                <div className="rail-empty">{enabledSchedules ? 'Nothing due.' : 'No schedules yet.'}</div>
              ) : upNext.map((s) => (
                <div key={s.id} className="next">
                  <span className="clock" aria-hidden="true"><Icon.clock /></span>
                  <span className="name">{targetName(s.target_id) ?? s.target ?? hostOf(s.seed_url)}</span>
                  <span className="when">{relWhen(s.next_run_at)}</span>
                </div>
              ))}
            </div>

            <div>
              <div className="rail-h">Needs attention</div>
              {overdue === 0 && failed7d === 0 && freshCounts.never === 0 ? (
                <div className="attn ok"><span className="mark" aria-hidden="true" />All clear — nothing overdue, no recent failures.</div>
              ) : (
                <>
                  {overdue > 0 && <Link to="/issues?overdue=1" className="attn bad"><span className="mark" aria-hidden="true" />Past their SLA<span className="n">{overdue}</span></Link>}
                  {failed7d > 0 && <Link to="/scans" className="attn warn"><span className="mark" aria-hidden="true" />Scans failed this week<span className="n">{failed7d}</span></Link>}
                  {freshCounts.never > 0 && <Link to="/targets" className="attn warn"><span className="mark" aria-hidden="true" />Targets never scanned<span className="n">{freshCounts.never}</span></Link>}
                </>
              )}
            </div>
          </div>
        </Card>
      </div>

      {/* ---- inventory */}
      <div style={{ height: 16 }} />
      <Card title={targets.length ? 'Targets' : 'Scanned hosts'} pad={false}
        right={targets.length > inventory.length
          ? <Link to="/targets"><button className="ghost sm">All {targets.length} targets</button></Link>
          : !targets.length && canOperate ? <button className="ghost sm" onClick={() => nav('/new', { state: { newTarget: true } })}>Save a target</button> : null}>
        {inventory.length === 0 ? (
          <Empty>No targets yet. {canOperate && <Link to="/new">Run a scan →</Link>}</Empty>
        ) : (
          <div className="scroll-x"><table className="tbl inv">
            <thead>
              <tr>
                <th scope="col">Target</th>
                <th scope="col">Last scan</th>
                <th scope="col">Open findings</th>
                <th scope="col" className="num">Duration</th>
                <th scope="col" className="num">30 days</th>
                <th scope="col">Schedule</th>
                {canOperate && targets.length > 0 && <th scope="col"><span className="sr-only">Actions</span></th>}
              </tr>
            </thead>
            <tbody>
              {inventory.map((s) => {
                const fr = freshness(s.last?.finishedAt ?? s.last?.at)
                const lastFailed = !!s.last && FAILED.has(s.last.status)
                const lastRunning = !!s.last && RUNNING.has(s.last.status)
                const stampCls = lastFailed ? 'stamp bad' : fr === 'stale' ? 'stamp warn' : 'stamp'
                return (
                  <tr key={s.id} className="clickable"
                    {...clickableProps(() => nav(s.last ? `/scans/${s.last.id}` : '/targets'), `Open ${s.name}`)}>
                    <td>
                      <div className="name">{s.name} <span className="chip" style={{ marginLeft: 6 }}>{s.kind === 'api' ? 'API' : 'Web'}</span></div>
                      <div className="url mono">{s.url}</div>
                    </td>
                    <td>
                      {!s.last ? <span className="muted">never</span> : (
                        <span className={stampCls} title={lastFailed ? s.last.reason ?? s.last.status : undefined}>
                          {(lastFailed || fr === 'stale') && <Icon.alert />}
                          {relTime(s.last.finishedAt ?? s.last.at)}
                          {lastRunning ? <span className="pill running">{s.last.status}</span> : lastFailed && <StatusPill status={s.last.status} />}
                        </span>
                      )}
                      {s.last && lastFailed && s.last.reason && (
                        <div className="hint" style={{ marginTop: 2 }}>{s.last.reason}</div>
                      )}
                    </td>
                    <td>
                      {s.last && !lastRunning ? <FindingCounts counts={s.last.counts} complete={s.last.complete} /> : <span className="muted">—</span>}
                    </td>
                    <td className="num muted">{lastRunning ? '…' : fmtDuration(s.last?.at, s.last?.finishedAt)}</td>
                    <td className="num">{s.scans30 ? `${s.scans30} scan${s.scans30 === 1 ? '' : 's'}` : <span className="muted">—</span>}</td>
                    <td>{s.schedules ? <span className="chip ok">{s.schedules} active</span> : <span className="muted">none</span>}</td>
                    {canOperate && targets.length > 0 && (
                      <td className="num" onClick={(e) => e.stopPropagation()} onKeyDown={(e) => e.stopPropagation()}>
                        <button className="ghost sm" disabled={busy === s.id || lastRunning} onClick={() => scanNow(s)}>
                          {busy === s.id ? <span className="spinner" /> : <Icon.scan />} Scan now
                        </button>
                      </td>
                    )}
                  </tr>
                )
              })}
            </tbody>
          </table></div>
        )}
      </Card>

      {/* ---- remediation forecast */}
      <div style={{ height: 16 }} />
      <ForecastPanel />

      {/* ---- risks + recent scans */}
      <div style={{ height: 16 }} />
      <div className="grid g-2">
        <Card title="Top open risks" right={<Link to="/issues"><button className="ghost sm">All issues</button></Link>}>
          {topRisks.length === 0 ? <p className="muted" style={{ margin: 0 }}>No open issues. Nice.</p> : (
            <div>
              {topRisks.map((i) => (
                <Link key={i.fingerprint} to={`/issues?severity=${i.severity}&target=${encodeURIComponent(hostOf(i.target_url))}`} className="risk">
                  <SeverityBadge severity={i.severity} />
                  <span style={{ minWidth: 0 }}>
                    <div className="t">{i.title}</div>
                    <div className="w">{hostOf(i.target_url)}{i.param ? ` · ${i.param}` : ''}{i.urls > 1 ? ` · ${i.urls} URLs` : ''}</div>
                  </span>
                  <span className="age">
                    {fmtAge(i.age_days)}
                    {i.sla_breached && <span className="over">overdue</span>}
                  </span>
                </Link>
              ))}
            </div>
          )}
        </Card>

        <Card title="Recent scans" right={<Link to="/scans"><button className="ghost sm">All scans</button></Link>}>
          {scans.length === 0 ? (
            <Empty>No scans yet. {canOperate && <Link to="/new">Run your first scan →</Link>}</Empty>
          ) : (
            <div style={{ display: 'flex', flexDirection: 'column', gap: 2 }}>
              {[...scans].reverse().slice(0, 6).map((s) => (
                <div key={s.id} className="row-link"
                  {...clickableProps(() => nav(`/scans/${s.id}`), `Open scan of ${s.target ?? s.seed_url}`)}>
                  <span style={{ flex: 1, minWidth: 0 }}>
                    <div style={{ fontWeight: 600, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{s.target ?? s.seed_url}</div>
                    <div className="muted" style={{ fontSize: 12 }}>
                      {relTime(s.started_at)}{s.finished_at ? ` · ${fmtDuration(s.started_at, s.finished_at)}` : ''}
                      {FAILED.has(s.status) && (friendlyError(s.error) || friendlyError(s.result?.stop_reason)) ? ` · ${friendlyError(s.error) || friendlyError(s.result?.stop_reason)}` : ''}
                    </div>
                  </span>
                  {s.result?.findings_by_severity && !RUNNING.has(s.status) ? <FindingCounts counts={s.result.findings_by_severity} bar={false} complete={s.completeness?.complete ?? s.status === 'completed'} /> : null}
                  {RUNNING.has(s.status) ? <span className="pill running"><span className="spinner" /></span> : <StatusPill status={s.status} />}
                </div>
              ))}
            </div>
          )}
        </Card>
      </div>
    </div>
  )
}

/* ------------------------------------------------------------ pieces */

/** A part-to-whole bar. Segments are separated by a 2px surface gap; the
 *  numbers live in the legend beneath it, so the bar itself is decorative. */
function SegBar({ parts }: { parts: { key: string; cls: string; label: string; value: number }[] }) {
  const total = parts.reduce((n, p) => n + p.value, 0)
  const text = total ? parts.filter((p) => p.value).map((p) => `${p.value} ${p.label.toLowerCase()}`).join(', ') : 'none'
  if (!total) return <div className="seg-bar zero" role="img" aria-label={text}><span /></div>
  return (
    <div className="seg-bar" role="img" aria-label={text} title={text}>
      {parts.filter((p) => p.value > 0).map((p) => (
        <span key={p.key} className={p.cls} style={{ flex: `${p.value} 1 0%` }} />
      ))}
    </div>
  )
}

/** Findings by severity for one scan: a mini bar plus lettered counts. */
function FindingCounts({ counts, bar = true, complete = true }: { counts: Record<string, number>; bar?: boolean; complete?: boolean }) {
  const shown = SEVERITIES.filter((s) => counts[s])
  // Nothing found by a scan that did not finish is not a clean result.
  if (!shown.length) return <span className="muted">{complete ? 'clean' : 'incomplete'}</span>
  const text = shown.map((s) => `${counts[s]} ${s}`).join(', ')
  return (
    <span aria-label={text}>
      {bar && <SegBar parts={SEVERITIES.map((s) => ({ key: s, cls: `s-${s} mini`, label: SEV_LABEL[s], value: counts[s] ?? 0 }))} />}
      <span className="cnt" aria-hidden="true" style={bar ? undefined : { marginTop: 0 }}>
        {shown.map((s) => <i key={s}><span className={`key s-${s}`} />{SEV_LETTER[s]} <b>{counts[s]}</b></i>)}
      </span>
    </span>
  )
}

function Sparkline({ values, label, width = 112, height = 34 }: { values: number[]; label: string; width?: number; height?: number }) {
  if (values.length < 2) return null
  const max = Math.max(...values), min = Math.min(...values)
  const span = Math.max(1, max - min)
  const px = (i: number) => 3 + (i / (values.length - 1)) * (width - 6)
  const py = (v: number) => height - 4 - ((v - min) / span) * (height - 8)
  const pts = values.map((v, i) => `${px(i).toFixed(1)},${py(v).toFixed(1)}`)
  const line = `M${pts.join('L')}`
  const wash = `${line}L${px(values.length - 1).toFixed(1)},${height}L${px(0).toFixed(1)},${height}Z`
  const last = values[values.length - 1]
  return (
    <svg className="spark" width={width} height={height} viewBox={`0 0 ${width} ${height}`} role="img"
      aria-label={`${label}: from ${values[0]} to ${last}`}>
      <path d={wash} className="spark-wash" />
      <path d={line} className="spark-line" />
      <circle cx={px(values.length - 1)} cy={py(last)} r={3.5} className="spark-dot" />
    </svg>
  )
}

/** A ring meter for a single ratio. The label carries the value for readers. */
function Ring({ ratio, label, children }: { ratio: number; label: string; children: ReactNode }) {
  const r = 34, c = 2 * Math.PI * r, size = 84
  const clamped = Math.max(0, Math.min(1, ratio))
  return (
    <div className="ring">
      <svg width={size} height={size} viewBox={`0 0 ${size} ${size}`} role="img" aria-label={label}>
        <circle cx={size / 2} cy={size / 2} r={r} className="ring-track" strokeWidth={8} />
        <circle cx={size / 2} cy={size / 2} r={r} className="ring-fill" strokeWidth={8}
          strokeDasharray={c} strokeDashoffset={c * (1 - clamped)} transform={`rotate(-90 ${size / 2} ${size / 2})`} />
        <text x="50%" y="50%" dy="0.36em" textAnchor="middle" className="ring-pct">{Math.round(clamped * 100)}%</text>
      </svg>
      <div className="ring-body">{children}</div>
    </div>
  )
}

/** Signed change; up is bad for open issues, so up reads as worse. */
function Delta({ value }: { value: number }) {
  if (value === 0) return <span className="delta">no change</span>
  const worse = value > 0
  return (
    <span className={`delta ${worse ? 'worse' : 'better'}`}>
      <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="3" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true">
        {worse ? <path d="M12 19V5M5 12l7-7 7 7" /> : <path d="M12 5v14M5 12l7 7 7-7" />}
      </svg>
      {Math.abs(value)}
    </span>
  )
}
