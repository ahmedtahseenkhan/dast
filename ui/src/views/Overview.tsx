import { useMemo, useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { api, hasRole } from '../api'
import type { Issue, Scan, Schedule, Severity, Target, Trend, TrendDay } from '../types'
import { SEVERITIES } from '../types'
import { ForecastPanel } from './ForecastPanel'
import { TrendPanel } from './TrendChart'
import { phasePercent } from './ScanDetail'
import {
  Empty, Icon, Notice, SEV_RANK, SeverityBadge, Site, StatusPill, clickableProps, errText, fmtDateTime, friendlyError,
  relWhen, usePolling,
} from '../ui'

/* The overview opens with a sentence, not a title: the worst thing that is true
 * right now. Then one exposure scale (how much is open and how bad), the trend,
 * where to look first, and the fleet (how fresh the picture is). A section with
 * nothing to say is not drawn. Every mark is backed by a visible number, so
 * colour is never the only channel. */

const SEV_LABEL: Record<Severity, string> = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low', info: 'Info' }
const SEV_LETTER: Record<Severity, string> = { critical: 'C', high: 'H', medium: 'M', low: 'L', info: 'I' }
const CLOSED = new Set(['false_positive', 'fixed', 'accepted_risk'])
const RUNNING = new Set(['queued', 'running', 'cancelling'])
const FAILED = new Set(['failed', 'refused', 'stopped', 'cancelled'])
const DAY_MS = 86_400_000
/** Squares drawn in the fleet map before it says "+N more". */
const MAX_CELLS = 160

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

const hasCounts = (c: Record<string, number> | null | undefined): boolean => !!c && SEVERITIES.some((s) => c[s])

const count = (n: number, word: string): string => `${n.toLocaleString()} ${word}${n === 1 ? '' : 's'}`

/** "22 Nov": the day a scan ran, short enough for a log column. */
function shortDay(iso: string | null | undefined): string {
  if (!iso) return '—'
  const d = new Date(iso)
  return Number.isNaN(d.getTime()) ? '—' : d.toLocaleDateString(undefined, { day: 'numeric', month: 'short' })
}

/** "5 days ago", "3h ago": how long since, in words. */
function sinceText(iso: string | null | undefined): string {
  const d = ageDays(iso)
  if (d === null) return '—'
  if (d < 1 / 24) return `${Math.max(1, Math.round(d * 1440))}m ago`
  if (d < 1) return `${Math.floor(d * 24)}h ago`
  const days = Math.floor(d)
  return `${days} day${days === 1 ? '' : 's'} ago`
}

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
    return [...seen.values()].slice(0, 8)
  }, [open])

  const scanNow = async (s: Surface) => {
    if (!s.targetId) return
    setBusy(s.id); setActionErr(null)
    try { const scan = await api.scanTarget(s.targetId); nav(`/scans/${scan.id}`) }
    catch (e) { setActionErr(errText(e)) } finally { setBusy(null) }
  }

  const lastActivity = useMemo(() => scans.reduce<string | null>((best, s) => {
    const at = s.finished_at ?? s.started_at
    return at && (!best || new Date(at).getTime() > new Date(best).getTime()) ? at : best
  }, null), [scans])
  // The fleet map: every target as one square, stalest last, capped so a large
  // estate stays a glanceable block rather than a wall.
  const cells = useMemo(() => [...surfaces]
    .sort((a, b) => FRESH_ORDER.indexOf(freshness(a.last?.finishedAt ?? a.last?.at)) - FRESH_ORDER.indexOf(freshness(b.last?.finishedAt ?? b.last?.at))
      || a.name.localeCompare(b.name))
    .slice(0, MAX_CELLS), [surfaces])

  if (err && !loaded) return <Notice error={err} />
  const nothingYet = loaded && scans.length === 0 && targets.length === 0
  const total = open.length
  const noun = targets.length ? 'target' : 'host'
  const weekDelta = week ? week.to - week.from : 0
  const today = new Date().toLocaleDateString(undefined, { weekday: 'short', day: 'numeric', month: 'short', year: 'numeric' })

  return (
    <div className="dash">
      {/* ---- briefing: the state of things in a sentence */}
      <header className="brief">
        <div>
          <p className="eyebrow">
            <span>{today}</span>
            <span>{count(surfaces.length, noun)}</span>
            {lastActivity && <span>last scan {sinceText(lastActivity)}</span>}
          </p>
          <h2 className="brief-h">
            <Headline loaded={loaded} nothingYet={nothingYet} total={total} counts={counts} overdue={overdue} />
          </h2>
          {loaded && !nothingYet && (
            <p className="brief-sub">
              <b>{total.toLocaleString()}</b> open across <b>{surfaces.length.toLocaleString()}</b> {noun}{surfaces.length === 1 ? '' : 's'}
              {week && weekDelta !== 0 && <>, {weekDelta > 0 ? 'up' : 'down'} from <b>{week.from.toLocaleString()}</b> a week ago</>}.
              {failedSurfaces > 0 && <> <b>{failedSurfaces}</b> {noun}{failedSurfaces === 1 ? '' : 's'} failed {failedSurfaces === 1 ? 'its' : 'their'} last scan.</>}
            </p>
          )}
          {(overdue > 0 || failed7d > 0 || freshCounts.never > 0) && (
            <nav className="flags" aria-label="Needs attention">
              {overdue > 0 && <Link to="/issues?overdue=1" className="flag bad"><b>{overdue}</b> past {overdue === 1 ? 'its' : 'their'} SLA <span className="go" aria-hidden="true">→</span></Link>}
              {failed7d > 0 && <Link to="/scans" className="flag warn"><b>{failed7d}</b> scan{failed7d === 1 ? '' : 's'} failed this week <span className="go" aria-hidden="true">→</span></Link>}
              {freshCounts.never > 0 && <Link to="/targets" className="flag warn"><b>{freshCounts.never}</b> target{freshCounts.never === 1 ? '' : 's'} never scanned <span className="go" aria-hidden="true">→</span></Link>}
            </nav>
          )}
        </div>
        <div className="brief-side">
          <div className={`live${running.length ? ' on' : ''}`} role="status" aria-live="polite">
            <span className={`pulse${running.length ? ' on' : ''}`} aria-hidden="true" />
            {running.length ? `${count(running.length, 'scan')} running` : 'Scanner idle'}
          </div>
          <div className="next-line">
            {upNext[0]
              ? <>Next: <b>{targetName(upNext[0].target_id) ?? upNext[0].target ?? hostOf(upNext[0].seed_url)}</b> {relWhen(upNext[0].next_run_at)}{upNext.length > 1 && <> · <Link to="/schedules">{enabledSchedules} scheduled</Link></>}</>
              : enabledSchedules ? <Link to="/schedules">{count(enabledSchedules, 'schedule')}, nothing due</Link>
                : <Link to="/schedules">No recurring scans yet</Link>}
          </div>
        </div>
      </header>
      <Notice error={err} />
      <Notice error={actionErr} />

      {nothingYet && (
        <div className="welcome">
          <div>
            <h3>Start with one URL</h3>
            <p>{canOperate
              ? 'Paste a URL to run your first scan, or save a target so schedules and CI can scan it by name. This page fills in as results arrive.'
              : 'This page fills in once an operator runs the first scan.'}</p>
          </div>
          {canOperate && <Link to="/new"><button><Icon.scan /> New scan</button></Link>}
        </div>
      )}

      {/* ---- in progress: drawn only while something runs */}
      {running.length > 0 && (
        <section className="card runs" aria-label="Scans in progress">
          {running.map((s) => {
            const pct = phasePercent(s.result)
            const name = hostOf(s.seed_url)
            return (
              <Link key={s.id} to={`/scans/${s.id}`} className="run-row">
                <b><Site url={s.seed_url} /></b>
                <div className="progress-track" role="progressbar" aria-valuemin={0} aria-valuemax={100} aria-valuenow={Math.round(pct)}
                  aria-label={`Scan of ${name}`}>
                  <div style={{ width: `${pct}%` }} />
                </div>
                <span className="ph">{s.status === 'running' ? `${s.result?.phase ?? 'running'} · ${Math.round(pct)}%` : s.status}</span>
              </Link>
            )
          })}
        </section>
      )}

      {/* ---- exposure: one scale, read left to right */}
      <section className="card exposure" aria-label="Open issues by severity">
        <div className="exp-total">
          <div className="lbl l"><span id="dash-open">Open issues</span><Link to="/issues">All issues</Link></div>
          <div className="big" aria-labelledby="dash-open">{total.toLocaleString()}</div>
          <div className="foot">
            <span>{week ? (weekDelta === 0 ? 'No change in 7 days' : <><Delta value={weekDelta} /> in 7 days</>) : <>&nbsp;</>}</span>
            {week && week.series.some((v) => v > 0) && <Sparkline values={week.series} label={`Open issues over the last ${week.series.length} days`} />}
          </div>
        </div>
        <div className="exp-scale">
          <div className="top">
            <div className="lbl">Share by severity</div>
            <SegBar parts={SEVERITIES.map((s) => ({ key: s, cls: `s-${s}`, label: SEV_LABEL[s], value: counts[s] }))} />
          </div>
          <div className="exp-cols" role="list">
            {SEVERITIES.map((s) => {
              const d = week?.delta[s] ?? 0
              return (
                <Link key={s} role="listitem" to={`/issues?severity=${s}`} className={`exp-col${counts[s] ? '' : ' zero'}`}
                  aria-label={`${counts[s]} open ${SEV_LABEL[s].toLowerCase()} issue${counts[s] === 1 ? '' : 's'}${
                    week ? `, ${d === 0 ? 'unchanged' : `${d > 0 ? 'up' : 'down'} ${Math.abs(d)}`} since last week` : ''}`}>
                  <div className="lbl l"><span className={`key s-${s}`} aria-hidden="true" />{SEV_LABEL[s]}</div>
                  <div className="n">{counts[s].toLocaleString()}</div>
                  <div className="d" aria-hidden="true">{week && (d === 0 ? '—' : <><Delta value={d} /> 7d</>)}</div>
                </Link>
              )
            })}
          </div>
        </div>
      </section>

      <div className="dash-grid">
        <div className="a-trend"><TrendPanel /></div>

        {/* ---- where to look first */}
        <section className="card a-risks" aria-labelledby="dash-risks">
          <div className="card-h">
            <span id="dash-risks" style={{ flex: 1 }}>Fix first</span>
            <Link to="/issues">All issues</Link>
          </div>
          {topRisks.length === 0 ? <p className="list-empty">{loaded ? 'No open issues.' : 'Loading…'}</p> : (
            <div className="flush">
              {topRisks.map((i) => (
                <Link key={i.fingerprint} to={`/issues?severity=${i.severity}&target=${encodeURIComponent(hostOf(i.target_url))}`} className="risk">
                  <SeverityBadge severity={i.severity} />
                  <span style={{ minWidth: 0 }}>
                    <div className="t" title={i.title}>{i.title}</div>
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
        </section>

        {/* ---- scan log */}
        <section className="card a-log" aria-labelledby="dash-log">
          <div className="card-h">
            <span id="dash-log" style={{ flex: 1 }}>Scan log</span>
            <Link to="/scans">All scans</Link>
          </div>
          {scans.length === 0 ? (
            <p className="list-empty">No scans yet. {canOperate && <Link to="/new">Run the first one →</Link>}</p>
          ) : (
            <div>
              {[...scans].reverse().slice(0, 7).map((s) => {
                const reason = FAILED.has(s.status) ? (friendlyError(s.error) || friendlyError(s.result?.stop_reason)) : null
                const live = RUNNING.has(s.status)
                return (
                  <div key={s.id} className="log-row"
                    {...clickableProps(() => nav(`/scans/${s.id}`), `Open scan of ${hostOf(s.seed_url)}`)}>
                    <span className="when" title={fmtDateTime(s.started_at)}>{shortDay(s.started_at)}</span>
                    <span className="who"><Site url={s.seed_url} /></span>
                    {live ? <span className="pill running"><span className="spinner" /> {s.status}</span> : <StatusPill status={s.status} />}
                    {/* Second line: what it found and how long it took, or why it stopped. */}
                    <span className="sub">
                      {!live && hasCounts(s.result?.findings_by_severity) && <FindingCounts counts={s.result!.findings_by_severity!} bar={false} />}
                      {s.finished_at && <span>{fmtDuration(s.started_at, s.finished_at)}</span>}
                      {reason && <span className="why" title={reason}>{reason}</span>}
                    </span>
                  </div>
                )
              })}
            </div>
          )}
        </section>

        {/* ---- fleet: coverage map, then the ledger */}
        <section className="card a-fleet" aria-labelledby="dash-fleet">
          <div className="card-h">
            <span id="dash-fleet" style={{ flex: 1 }}>{targets.length ? 'Targets' : 'Scanned hosts'}</span>
            {targets.length > inventory.length
              ? <Link to="/targets">All {targets.length} targets</Link>
              : !targets.length && canOperate ? <button className="ghost sm" onClick={() => nav('/new', { state: { newTarget: true } })}>Save a target</button> : null}
          </div>
          {surfaces.length > 0 && (
            <div className="fleet-strip">
              <div className="cov">
                <span className="n">{covered}<small>/{surfaces.length}</small></span>
                <span className="lbl">scanned in the last 30 days</span>
              </div>
              <div className="waffle" role="list" aria-label={`One square per ${noun}, coloured by time since its last scan`}>
                {cells.map((s) => {
                  const fr = freshness(s.last?.finishedAt ?? s.last?.at)
                  const bad = !!s.last && FAILED.has(s.last.status)
                  const label = `${s.name}: ${s.last ? `last scan ${sinceText(s.last.finishedAt ?? s.last.at)}${bad ? `, ${s.last.status}` : ''}` : 'never scanned'}`
                  return <Link key={s.id} role="listitem" to={s.last ? `/scans/${s.last.id}` : '/targets'}
                    className={`cell s-${fr}${bad ? ' failed' : ''}`} title={label} aria-label={label} />
                })}
                {surfaces.length > cells.length && <Link to="/targets" className="lbl" style={{ marginLeft: 6 }}>+{surfaces.length - cells.length} more</Link>}
              </div>
              <ul className="keys" aria-label={`${noun}s by time since last scan`}>
                {FRESH_ORDER.filter((f) => freshCounts[f] > 0 || f === 'fresh').map((f) => (
                  <li key={f}><span className={`key s-${f}`} aria-hidden="true" />{FRESH_LABEL[f]} <b>{freshCounts[f]}</b></li>
                ))}
                {failedSurfaces > 0 && <li><span className="cell sm s-never failed" aria-hidden="true" />Last scan failed <b>{failedSurfaces}</b></li>}
              </ul>
            </div>
          )}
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
                  const at = s.last?.finishedAt ?? s.last?.at ?? null
                  return (
                    <tr key={s.id} className="clickable"
                      {...clickableProps(() => nav(s.last ? `/scans/${s.last.id}` : '/targets'), `Open ${s.name}`)}>
                      <td>
                        <div className="name">
                          <span className={`cell s-${fr}${lastFailed ? ' failed' : ''}`} aria-hidden="true" />
                          {s.targetId ? s.name : <Site url={s.url} name={s.name} />} <span className="chip">{s.kind === 'api' ? 'API' : 'Web'}</span>
                        </div>
                        <div className="url mono">{s.url}</div>
                      </td>
                      <td>
                        {!s.last ? <span className="muted">never</span> : (
                          <span className={stampCls} title={fmtDateTime(at)}>
                            {(lastFailed || fr === 'stale') && <Icon.alert />}
                            {shortDay(at)} <small>{sinceText(at)}</small>
                            {lastRunning ? <span className="pill running">{s.last.status}</span> : lastFailed && <StatusPill status={s.last.status} />}
                          </span>
                        )}
                        {s.last && lastFailed && s.last.reason && (
                          <div className="reason" title={s.last.reason}>{s.last.reason}</div>
                        )}
                      </td>
                      <td>
                        {s.last && !lastRunning ? <FindingCounts counts={s.last.counts} complete={s.last.complete} /> : <span className="muted">—</span>}
                      </td>
                      <td className="num muted">{lastRunning ? '…' : fmtDuration(s.last?.at, s.last?.finishedAt)}</td>
                      <td className="num">{s.scans30 ? count(s.scans30, 'scan') : <span className="muted">—</span>}</td>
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
        </section>

        <div className="a-fore"><ForecastPanel /></div>
      </div>
    </div>
  )
}

/** The page's opening line: the worst thing that is true right now. */
function Headline({ loaded, nothingYet, total, counts, overdue }: {
  loaded: boolean; nothingYet: boolean; total: number; counts: Record<Severity, number>; overdue: number
}) {
  if (!loaded) return <>Reading the latest results…</>
  if (nothingYet) return <>Nothing scanned yet.</>
  if (total === 0) return <>No open issues.</>
  // Each sentence is its own line; the second is the quieter one.
  const late = overdue > 0
    ? <span className="then">{overdue.toLocaleString()} issue{overdue === 1 ? ' is' : 's are'} past {overdue === 1 ? 'its' : 'their'} deadline.</span>
    : null
  if (counts.critical > 0)
    return <><span><em>{counts.critical.toLocaleString()} critical</em> issue{counts.critical === 1 ? '' : 's'} open.</span>{late}</>
  if (counts.high > 0)
    return <><span><em className="high">{counts.high.toLocaleString()} high-severity</em> issue{counts.high === 1 ? '' : 's'} open.</span>{late}</>
  const top = counts.medium > 0 ? 'medium' : counts.low > 0 ? 'low' : 'informational'
  return <><span>{total.toLocaleString()} open issue{total === 1 ? '' : 's'}, none above {top}.</span>{late}</>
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

function Sparkline({ values, label, width = 96, height = 30 }: { values: number[]; label: string; width?: number; height?: number }) {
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
      <rect x={px(values.length - 1) - 3} y={py(last) - 3} width={6} height={6} className="spark-dot" />
    </svg>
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
