import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { api } from '../api'
import type { Forecast, ForecastIssue, ForecastModel } from '../types'
import { Card, Notice, SeverityBadge, errText } from '../ui'

const BAND_LABEL: Record<string, string> = {
  overdue: 'Overdue', likely: 'Likely to miss SLA', at_risk: 'At risk', on_track: 'On track',
  unknown: 'Not enough history', no_deadline: 'No deadline',
}

const hostOf = (url: string) => { try { return new URL(url).host } catch { return url } }
const day = (iso: string | null) =>
  iso ? new Date(`${iso}T00:00:00Z`).toLocaleDateString(undefined, { day: 'numeric', month: 'short', year: 'numeric', timeZone: 'UTC' }) : '—'

function fixTime(m: ForecastModel, which: 'median_days' | 'p80_days'): string {
  // A borrowed (all-severities) curve says nothing about how fast *this* severity is
  // fixed — show no number rather than imply criticals take as long as lows.
  if (m.basis === 'pooled') return '—'
  const v = m[which]
  if (v != null) return `${Math.round(v)} d`
  if (m.basis && m.longest_days != null) return `> ${Math.round(m.longest_days)} d`
  return '—'
}

/** Kaplan–Meier forecast over the organisation's own triage history: typical fix
 *  times, which open issues will likely miss their SLA, and where the backlog is
 *  heading. Statistics, not a model — the footnote says how. */
export function ForecastPanel() {
  const [f, setF] = useState<Forecast | null>(null)
  const [err, setErr] = useState<string | null>(null)
  useEffect(() => {
    let alive = true
    api.forecast().then((x) => { if (alive) { setF(x); setErr(null) } })
      .catch((e) => { if (alive) setErr(errText(e)) })
    return () => { alive = false }
  }, [])

  if (err) return <Card title="Remediation forecast"><Notice error={err} /></Card>
  if (!f) return null
  if (f.flow.open_now === 0 && f.models.length === 0) return null
  const s = f.summary
  // The four tiles partition the open issues that have a deadline and a forecast.
  const soon = s.likely_within_horizon ?? 0
  const tiles: { key: string; n: number; label: string; sub?: string; to?: string; tone?: string }[] = [
    { key: 'overdue', n: s.overdue ?? 0, label: 'Overdue now', to: '/issues?overdue=1', tone: 'var(--crit)' },
    { key: 'likely', n: s.likely ?? 0, label: 'Likely to miss SLA', tone: 'var(--high)',
      sub: soon ? `${soon} due in the next ${s.horizon_days ?? 30} days` : undefined },
    { key: 'at_risk', n: s.at_risk ?? 0, label: 'At risk' },
    { key: 'on_track', n: s.on_track ?? 0, label: 'On track' },
  ]
  // One row per finding per site, not per URL: a header check seen on thirty
  // paths is one thing to fix, and the row shows no path, so thirty copies read
  // as a rendering bug. The API ranks the list; the first of each group keeps its place.
  const urgent = collapseByTitleAndHost(
    f.issues.filter((i) => i.band === 'overdue' || i.band === 'likely' || i.band === 'at_risk'),
  ).slice(0, 6)
  const modelled = f.models.filter((m) => m.basis)

  return (
    <Card title="Remediation forecast" right={<span className="muted" style={{ fontSize: 12 }}>from your own fix history</span>}>
      {f.notes.map((n) => <p key={n} className="hint" style={{ marginTop: 0 }}>{n}</p>)}
      <div className="grid g-4" style={{ gap: 12 }}>
        {tiles.map((t) => {
          const body = (
            <>
              <div className="tile-n" style={{ fontSize: 26, fontWeight: 700, color: t.n && t.tone ? t.tone : undefined }}>{t.n}</div>
              <div className="muted" style={{ fontSize: 12 }}>{t.label}</div>
              {t.sub && <div style={{ fontSize: 11.5, marginTop: 2 }}>{t.sub}</div>}
            </>
          )
          return t.to && t.n ? <Link key={t.key} to={t.to} className="kpi card" style={{ textDecoration: 'none', color: 'inherit' }}>{body}</Link>
            : <div key={t.key} className="kpi card">{body}</div>
        })}
      </div>

      {(s.unknown ?? 0) > 0 && (
        <p className="hint" style={{ margin: '8px 0 0' }}>
          {s.unknown} more can’t be forecast yet: their deadlines are further out than any fix on record.
        </p>
      )}
      <p style={{ margin: '14px 0 0', fontSize: 13.5 }}>{f.flow.sentence}</p>

      <div className="grid g-2" style={{ marginTop: 14, alignItems: 'start' }}>
        <div style={{ overflowX: 'auto' }}>
          <div className="section-label" style={{ marginTop: 0 }}>Typical time to fix</div>
          {modelled.length === 0 ? <p className="muted" style={{ fontSize: 13 }}>Appears once a few issues have been fixed.</p> : (
            <table className="tbl">
              <thead><tr><th>Severity</th><th>Half fixed by</th><th>80% fixed by</th><th>Based on</th></tr></thead>
              <tbody>
                {modelled.map((m) => (
                  <tr key={m.severity}>
                    <td><SeverityBadge severity={m.severity} /></td>
                    <td>{fixTime(m, 'median_days')}</td>
                    <td>{fixTime(m, 'p80_days')}</td>
                    <td className="muted" style={{ fontSize: 12 }}>
                      {m.basis === 'pooled'
                        ? `${m.events} fixed so far — too few; forecasts use all severities`
                        : `${m.events} fixed, ${m.censored} open`}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
        <div>
          <div className="section-label" style={{ marginTop: 0 }}>Most likely to miss their deadline</div>
          {urgent.length === 0 ? <p className="muted" style={{ fontSize: 13 }}>Nothing at risk.</p> : (
            <div>{urgent.map((i) => <UrgentRow key={i.fingerprint} i={i} />)}</div>
          )}
        </div>
      </div>
      <p className="hint" style={{ marginTop: 12 }}>
        Kaplan–Meier estimate over your triage history. Issues still open count as “not fixed yet”, so slow
        fixes are not hidden; a chance to miss is conditioned on how long the issue has already been open.
      </p>
    </Card>
  )
}

/** A step-function estimate from a few dozen fixes cannot honestly say 100% or 0%. */
function chanceText(p: number): string {
  if (p >= 0.95) return 'very likely to miss'
  if (p <= 0.05) return 'unlikely to miss'
  return `${Math.round(p * 100)}% chance to miss`
}

function collapseByTitleAndHost(issues: ForecastIssue[]): (ForecastIssue & { urls: number })[] {
  const seen = new Map<string, ForecastIssue & { urls: number }>()
  for (const i of issues) {
    const key = `${i.title}\u0000${hostOf(i.target_url)}`
    const cur = seen.get(key)
    if (cur) cur.urls++
    else seen.set(key, { ...i, urls: 1 })
  }
  return [...seen.values()]
}

function UrgentRow({ i }: { i: ForecastIssue & { urls: number } }) {
  const chance = i.p_breach != null ? chanceText(i.p_breach) : BAND_LABEL[i.band]
  return (
    <Link to={`/issues?target=${encodeURIComponent(hostOf(i.target_url))}`} className="risk">
      <SeverityBadge severity={i.severity} />
      <span style={{ minWidth: 0 }}>
        <div className="t">{i.title}</div>
        <div className="w">{hostOf(i.target_url)}{i.urls > 1 ? ` · ${i.urls} URLs` : ''} · due {day(i.due)}{i.predicted_fix ? ` · likely fixed ${day(i.predicted_fix)}` : ''}</div>
      </span>
      <span className="age">{i.band === 'overdue' ? <span className="over">overdue</span> : chance}</span>
    </Link>
  )
}
