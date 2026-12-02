import { type KeyboardEvent, type PointerEvent, useEffect, useMemo, useRef, useState } from 'react'
import { api } from '../api'
import type { Severity, Trend, TrendDay, Workspace } from '../types'
import { SEVERITIES } from '../types'
import { Empty, errText, Notice } from '../ui'

/* Chart form: a stacked area of open issues by severity (part-to-whole over time:
 * the top edge is the open total, each band a severity), band edges drawn as 2px
 * lines in the series colour over a soft wash. The secondary view, new vs fixed
 * per day, is two lines on one axis. Colours are chart-local tokens (`.trend` in
 * theme.css) stepped from the app's severity hues and run through the dataviz
 * palette validator per theme; identity never rides on colour alone (legend with
 * letters, right-edge labels, tooltip, table view). */

const SEV_LABEL: Record<Severity, string> = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low', info: 'Info' }
const SEV_LETTER: Record<Severity, string> = { critical: 'C', high: 'H', medium: 'M', low: 'L', info: 'I' }
const RANGES = [30, 90, 180] as const
type View = 'open' | 'flow'

const PLOT_H = 220
const AXIS_H = 26
const PAD_L = 40
const LABEL_W = 92
const PAD_T = 10

function niceMax(v: number): { max: number; step: number } {
  if (v <= 0) return { max: 4, step: 1 }
  const rough = v / 4
  const mag = 10 ** Math.floor(Math.log10(rough))
  const norm = rough / mag
  const step = (norm <= 1 ? 1 : norm <= 2 ? 2 : norm <= 5 ? 5 : 10) * mag
  return { max: Math.ceil(v / step) * step, step }
}

const fmtDay = (iso: string, withYear = false) =>
  new Date(`${iso}T00:00:00Z`).toLocaleDateString(undefined, { month: 'short', day: 'numeric', ...(withYear ? { year: 'numeric' } : {}), timeZone: 'UTC' })

const openTotal = (d: TrendDay) => SEVERITIES.reduce((n, s) => n + (d.open[s] ?? 0), 0)

function useWidth<T extends HTMLElement>(): [React.RefObject<T>, number] {
  const ref = useRef<T>(null)
  const [w, setW] = useState(640)
  useEffect(() => {
    const el = ref.current
    if (!el || typeof ResizeObserver === 'undefined') return
    const ro = new ResizeObserver(([e]) => setW(Math.max(280, Math.floor(e.contentRect.width))))
    ro.observe(el)
    return () => ro.disconnect()
  }, [])
  return [ref, w]
}

/** Standalone, the panel carries its own range and workspace controls. The
 *  dashboard drives both from its scope bar instead (`days`, `workspaceId`) and
 *  asks for `compact`: no totals and no time-to-fix line, since the dashboard
 *  shows those in panels of its own. */
export function TrendPanel({ days: fixedDays, workspaceId, compact = false }: {
  days?: number; workspaceId?: string; compact?: boolean
} = {}) {
  const [ownDays, setDays] = useState<(typeof RANGES)[number]>(90)
  const [ownWorkspace, setWorkspace] = useState('')
  const [workspaces, setWorkspaces] = useState<Workspace[]>([])
  const days = fixedDays ?? ownDays
  const workspace = workspaceId ?? ownWorkspace
  const ownScope = fixedDays === undefined && workspaceId === undefined
  const [trend, setTrend] = useState<Trend | null>(null)
  const [loading, setLoading] = useState(true)
  const [err, setErr] = useState<string | null>(null)
  const [view, setView] = useState<View>('open')
  const [asTable, setAsTable] = useState(false)

  useEffect(() => {
    if (ownScope) api.listWorkspaces().then(setWorkspaces).catch(() => setWorkspaces([]))
  }, [ownScope])
  useEffect(() => {
    let alive = true
    setLoading(true)
    api.trend(days, workspace || undefined)
      .then((t) => { if (alive) { setTrend(t); setErr(null) } })
      .catch((e) => { if (alive) setErr(errText(e)) })
      .finally(() => { if (alive) setLoading(false) })
    return () => { alive = false }
  }, [days, workspace])

  const hasHistory = !!trend && trend.days.some((d) => openTotal(d) > 0 || d.new > 0 || d.fixed > 0)

  return (
    <section className="card trend" aria-labelledby="trend-title">
      <div className="card-h">
        <span id="trend-title" style={{ flex: 1 }}>Findings over time</span>
        {loading && trend && <span className="spinner" role="status" aria-label="Refreshing" />}
      </div>
      <div className="card-b">
        {/* One filter row above everything it scopes. */}
        <div className="toolbar" style={{ marginBottom: 12 }}>
          {ownScope && (
            <div className="seg" role="radiogroup" aria-label="Time range">
              {RANGES.map((r) => (
                <button key={r} type="button" role="radio" aria-checked={days === r} className={days === r ? 'on' : ''} onClick={() => setDays(r)}>
                  {r} days
                </button>
              ))}
            </div>
          )}
          {ownScope && workspaces.length > 0 && (
            <>
              <label className="sr-only" htmlFor="trend-ws">Workspace</label>
              <select id="trend-ws" value={workspace} onChange={(e) => setWorkspace(e.target.value)} style={{ width: 'auto' }}>
                <option value="">All workspaces</option>
                {workspaces.map((w) => <option key={w.id} value={w.id}>{w.name}</option>)}
              </select>
            </>
          )}
          <div className="seg" role="radiogroup" aria-label="Measure">
            <button type="button" role="radio" aria-checked={view === 'open'} className={view === 'open' ? 'on' : ''} onClick={() => setView('open')}>Open by severity</button>
            <button type="button" role="radio" aria-checked={view === 'flow'} className={view === 'flow' ? 'on' : ''} onClick={() => setView('flow')}>New vs fixed</button>
          </div>
          <span className="grow" />
          <button type="button" className="ghost sm" aria-pressed={asTable} onClick={() => setAsTable(!asTable)} disabled={!hasHistory}>
            {asTable ? 'View as chart' : 'View as table'}
          </button>
        </div>

        <Notice error={err} />
        {!trend ? (!err && <p className="muted" role="status"><span className="spinner" /> Loading…</p>) : (
          <div style={{ opacity: loading ? 0.55 : 1, transition: 'opacity .15s' }}>
            {!compact && <Totals trend={trend} />}
            {!hasHistory ? (
              <Empty>No findings history yet. The trend fills in as scans complete and issues are triaged.</Empty>
            ) : asTable ? (
              <TrendTable days={trend.days} view={view} />
            ) : view === 'open' ? (
              <OpenChart days={trend.days} plotH={compact ? 300 : undefined} />
            ) : (
              <FlowChart days={trend.days} plotH={compact ? 300 : undefined} />
            )}
            {!compact && <Mttr mttr={trend.mttr_days} />}
          </div>
        )}
      </div>
    </section>
  )
}

function Totals({ trend }: { trend: Trend }) {
  const t = trend.totals
  return (
    <div className="trend-totals">
      <div><span className="l">Open now</span><span className="n">{t.open.toLocaleString()}</span></div>
      <div><span className="l">New, last 7 days</span><span className="n">{t.new_last_7d.toLocaleString()}</span></div>
      <div><span className="l">Fixed, last 7 days</span><span className="n">{t.fixed_last_7d.toLocaleString()}</span></div>
    </div>
  )
}

function Mttr({ mttr }: { mttr: Record<string, number | null> }) {
  const fmt = (v: number | null | undefined) => (v === null || v === undefined ? '—' : `${v < 10 ? v.toFixed(1) : Math.round(v)} day${v === 1 ? '' : 's'}`)
  return (
    <div className="trend-mttr">
      <span className="section-label" style={{ margin: 0 }}>Mean time to fix</span>
      <ul>
        {SEVERITIES.map((s) => (
          <li key={s}>
            <span className={`trend-key sev-${s}`} aria-hidden="true" />
            <span className="muted">{SEV_LABEL[s]}</span> <b>{fmt(mttr[s])}</b>
          </li>
        ))}
      </ul>
    </div>
  )
}

/* ------------------------------------------------------------ geometry */

function useXScale(n: number, width: number) {
  const plotW = Math.max(120, width - PAD_L - LABEL_W)
  const x = (i: number) => PAD_L + (n <= 1 ? plotW / 2 : (i / (n - 1)) * plotW)
  const indexAt = (px: number) => {
    if (n <= 1) return 0
    return Math.max(0, Math.min(n - 1, Math.round(((px - PAD_L) / plotW) * (n - 1))))
  }
  return { plotW, x, indexAt }
}

function xTicks(days: TrendDay[]): number[] {
  const n = days.length
  if (n <= 1) return [0]
  const count = Math.min(5, n)
  return Array.from({ length: count }, (_, k) => Math.round((k / (count - 1)) * (n - 1)))
}

function Axes({ days, max, step, y, x, plotW, plotH }: {
  days: TrendDay[]; max: number; step: number; y: (v: number) => number; x: (i: number) => number; plotW: number; plotH: number
}) {
  const ticks: number[] = []
  for (let v = 0; v <= max + 1e-9; v += step) ticks.push(v)
  const xt = xTicks(days)
  return (
    <g className="trend-axes" aria-hidden="true">
      {ticks.map((v) => (
        <g key={v}>
          <line x1={PAD_L} x2={PAD_L + plotW} y1={y(v)} y2={y(v)} className={v === 0 ? 'base' : 'grid'} />
          <text x={PAD_L - 8} y={y(v)} dy="0.32em" textAnchor="end">{v.toLocaleString()}</text>
        </g>
      ))}
      {xt.map((i, k) => (
        <text key={i} x={x(i)} y={PAD_T + plotH + 18} textAnchor={k === 0 ? 'start' : k === xt.length - 1 ? 'end' : 'middle'}>
          {fmtDay(days[i].date)}
        </text>
      ))}
    </g>
  )
}

/** Crosshair + one tooltip listing every series at the hovered day; arrow keys
 *  move it when the chart has focus. */
function useHover(n: number, indexAt: (px: number) => number) {
  const [idx, setIdx] = useState<number | null>(null)
  const svgRef = useRef<SVGSVGElement>(null)
  const onMove = (e: PointerEvent<SVGSVGElement>) => {
    const r = svgRef.current?.getBoundingClientRect()
    if (!r) return
    const vbX = ((e.clientX - r.left) / r.width) * (svgRef.current?.viewBox.baseVal.width || r.width)
    setIdx(indexAt(vbX))
  }
  const onKey = (e: KeyboardEvent<SVGSVGElement>) => {
    if (e.key === 'ArrowLeft' || e.key === 'ArrowRight' || e.key === 'Home' || e.key === 'End') {
      e.preventDefault()
      setIdx((cur) => {
        const c = cur ?? n - 1
        if (e.key === 'Home') return 0
        if (e.key === 'End') return n - 1
        return Math.max(0, Math.min(n - 1, c + (e.key === 'ArrowLeft' ? -1 : 1)))
      })
    } else if (e.key === 'Escape') setIdx(null)
  }
  const bind = {
    ref: svgRef,
    tabIndex: 0,
    onPointerMove: onMove,
    onPointerLeave: () => setIdx(null),
    onFocus: () => setIdx((c) => c ?? n - 1),
    onBlur: () => setIdx(null),
    onKeyDown: onKey,
  }
  return { idx, bind }
}

function Tooltip({ day, left, width, rows }: {
  day: TrendDay; left: number; width: number; rows: { key: string; cls: string; label: string; value: number }[]
}) {
  const flip = left > width * 0.6
  return (
    <div className="trend-tip" role="status" aria-live="polite"
      style={flip ? { right: `${((width - left) / width) * 100}%`, marginRight: 12 } : { left: `${(left / width) * 100}%`, marginLeft: 12 }}>
      <div className="trend-tip-date">{fmtDay(day.date, true)}</div>
      {rows.map((r) => (
        <div key={r.key} className="trend-tip-row">
          <span className={`trend-linekey ${r.cls}`} aria-hidden="true" />
          <b>{r.value.toLocaleString()}</b>
          <span className="muted">{r.label}</span>
        </div>
      ))}
    </div>
  )
}

function Legend({ items }: { items: { key: string; cls: string; label: string; line?: boolean }[] }) {
  return (
    <ul className="trend-legend" aria-label="Legend">
      {items.map((i) => (
        <li key={i.key}>
          <span className={`${i.line ? 'trend-linekey' : 'trend-key'} ${i.cls}`} aria-hidden="true" />
          {i.label}
        </li>
      ))}
    </ul>
  )
}

/** Right-edge labels at each series' last value; ones that would collide are
 *  dropped (the legend and tooltip still name them). */
function EndLabels({ items, xEnd }: { items: { key: string; y: number; text: string }[]; xEnd: number }) {
  const placed: { key: string; y: number; text: string }[] = []
  for (const it of [...items].sort((a, b) => a.y - b.y)) {
    if (placed.every((p) => Math.abs(p.y - it.y) >= 14)) placed.push(it)
  }
  return (
    <g className="trend-endlabels" aria-hidden="true">
      {placed.map((p) => <text key={p.key} x={xEnd + 8} y={p.y} dy="0.32em">{p.text}</text>)}
    </g>
  )
}

/* ------------------------------------------------------------ open view */

function OpenChart({ days, plotH = PLOT_H }: { days: TrendDay[]; plotH?: number }) {
  const [wrapRef, width] = useWidth<HTMLDivElement>()
  const n = days.length
  const { plotW, x, indexAt } = useXScale(n, width)
  const { max, step } = niceMax(Math.max(...days.map(openTotal)))
  const y = (v: number) => PAD_T + plotH - (v / max) * plotH
  const { idx, bind } = useHover(n, indexAt)

  // Cumulative stack, most severe at the baseline.
  const stacks = useMemo(() => days.map((d) => {
    let acc = 0
    return SEVERITIES.map((s) => { const lo = acc; acc += d.open[s] ?? 0; return [lo, acc] as const })
  }), [days])

  const bands = SEVERITIES.map((s, si) => {
    const top = days.map((_, i) => `${x(i).toFixed(1)},${y(stacks[i][si][1]).toFixed(1)}`)
    const bottom = days.map((_, i) => `${x(i).toFixed(1)},${y(stacks[i][si][0]).toFixed(1)}`).reverse()
    const hasAny = days.some((d) => (d.open[s] ?? 0) > 0)
    return { s, area: `M${top.join('L')}L${bottom.join('L')}Z`, edge: `M${top.join('L')}`, hasAny }
  })
  const last = days[n - 1]
  const summary = `Open issues over the last ${n} days, stacked by severity. Latest (${fmtDay(last.date)}): ${
    SEVERITIES.map((s) => `${last.open[s] ?? 0} ${s}`).join(', ')}; ${openTotal(last)} open in total.`

  return (
    <figure className="trend-figure" ref={wrapRef}>
      <Legend items={SEVERITIES.map((s) => ({ key: s, cls: `sev-${s}`, label: `${SEV_LETTER[s]} · ${SEV_LABEL[s]}` }))} />
      <div style={{ position: 'relative' }}>
        <svg viewBox={`0 0 ${width} ${PAD_T + plotH + AXIS_H}`} width="100%" height={PAD_T + plotH + AXIS_H}
          role="img" aria-label={`${summary} Use the left and right arrow keys to read each day.`} className="trend-svg" {...bind}>
          <Axes plotH={plotH} days={days} max={max} step={step} y={y} x={x} plotW={plotW} />
          {bands.map((b) => b.hasAny && <path key={`a-${b.s}`} d={b.area} className={`trend-wash sev-${b.s}`} />)}
          {/* Edges top-down so each band's line sits on its own wash; the surface
              underlay is the 2px gap between touching bands. */}
          {[...bands].reverse().map((b) => b.hasAny && (
            <g key={`e-${b.s}`}>
              <path d={b.edge} className="trend-gap" />
              <path d={b.edge} className={`trend-edge sev-${b.s}`} />
            </g>
          ))}
          <EndLabels xEnd={PAD_L + plotW} items={SEVERITIES.filter((s) => (last.open[s] ?? 0) > 0).map((s, _k) => {
            const si = SEVERITIES.indexOf(s)
            const [lo, hi] = stacks[n - 1][si]
            return { key: s, y: (y(lo) + y(hi)) / 2, text: `${SEV_LETTER[s]} ${(last.open[s] ?? 0).toLocaleString()}` }
          })} />
          {idx !== null && (
            <g aria-hidden="true">
              <line x1={x(idx)} x2={x(idx)} y1={PAD_T} y2={PAD_T + plotH} className="trend-crosshair" />
              {SEVERITIES.map((s, si) => (days[idx].open[s] ?? 0) > 0 && (
                <circle key={s} cx={x(idx)} cy={y(stacks[idx][si][1])} r={4} className={`trend-dot sev-${s}`} />
              ))}
            </g>
          )}
        </svg>
        {idx !== null && (
          <Tooltip day={days[idx]} left={x(idx)} width={width} rows={[
            ...[...SEVERITIES].reverse().map((s) => ({ key: s, cls: `sev-${s}`, label: SEV_LABEL[s], value: days[idx].open[s] ?? 0 })),
            { key: 'total', cls: 'total', label: 'Open in total', value: openTotal(days[idx]) },
          ]} />
        )}
      </div>
    </figure>
  )
}

/* ------------------------------------------------------------ flow view */

function FlowChart({ days, plotH = PLOT_H }: { days: TrendDay[]; plotH?: number }) {
  const [wrapRef, width] = useWidth<HTMLDivElement>()
  const n = days.length
  const { plotW, x, indexAt } = useXScale(n, width)
  const { max, step } = niceMax(Math.max(...days.map((d) => Math.max(d.new, d.fixed))))
  const y = (v: number) => PAD_T + plotH - (v / max) * plotH
  const { idx, bind } = useHover(n, indexAt)
  const series = [
    { key: 'new', cls: 'flow-new', label: 'New', get: (d: TrendDay) => d.new },
    { key: 'fixed', cls: 'flow-fixed', label: 'Fixed', get: (d: TrendDay) => d.fixed },
  ]
  const line = (get: (d: TrendDay) => number) => `M${days.map((d, i) => `${x(i).toFixed(1)},${y(get(d)).toFixed(1)}`).join('L')}`
  const last = days[n - 1]
  const totalNew = days.reduce((a, d) => a + d.new, 0)
  const totalFixed = days.reduce((a, d) => a + d.fixed, 0)
  const summary = `Issues found and fixed per day over the last ${n} days: ${totalNew} new and ${totalFixed} fixed in total.`

  return (
    <figure className="trend-figure" ref={wrapRef}>
      <Legend items={series.map((s) => ({ key: s.key, cls: s.cls, label: `${s.label} per day`, line: true }))} />
      <div style={{ position: 'relative' }}>
        <svg viewBox={`0 0 ${width} ${PAD_T + plotH + AXIS_H}`} width="100%" height={PAD_T + plotH + AXIS_H}
          role="img" aria-label={`${summary} Use the left and right arrow keys to read each day.`} className="trend-svg" {...bind}>
          <Axes plotH={plotH} days={days} max={max} step={step} y={y} x={x} plotW={plotW} />
          {series.map((s) => <path key={s.key} d={line(s.get)} className={`trend-line ${s.cls}`} />)}
          {series.map((s) => <circle key={`end-${s.key}`} cx={x(n - 1)} cy={y(s.get(last))} r={4} className={`trend-dot ${s.cls}`} />)}
          <EndLabels xEnd={PAD_L + plotW} items={series.map((s) => ({ key: s.key, y: y(s.get(last)), text: `${s.label} ${s.get(last)}` }))} />
          {idx !== null && (
            <g aria-hidden="true">
              <line x1={x(idx)} x2={x(idx)} y1={PAD_T} y2={PAD_T + plotH} className="trend-crosshair" />
              {series.map((s) => <circle key={s.key} cx={x(idx)} cy={y(s.get(days[idx]))} r={4} className={`trend-dot ${s.cls}`} />)}
            </g>
          )}
        </svg>
        {idx !== null && (
          <Tooltip day={days[idx]} left={x(idx)} width={width} rows={[
            ...series.map((s) => ({ key: s.key, cls: s.cls, label: s.label, value: s.get(days[idx]) })),
            { key: 'accepted', cls: 'total', label: 'Accepted risk', value: days[idx].accepted },
            { key: 'dismissed', cls: 'total', label: 'False positive', value: days[idx].dismissed ?? 0 },
          ]} />
        )}
      </div>
    </figure>
  )
}

/* ------------------------------------------------------------ table view */

function TrendTable({ days, view }: { days: TrendDay[]; view: View }) {
  const rows = [...days].reverse()
  return (
    <div style={{ maxHeight: 320, overflow: 'auto', border: '1px solid var(--line-2)', borderRadius: 'var(--r)' }}>
      <table className="tbl trend-table">
        <caption className="sr-only">{view === 'open' ? 'Open issues per day by severity, newest first' : 'New and fixed issues per day, newest first'}</caption>
        <thead>
          <tr>
            <th scope="col">Date</th>
            {view === 'open'
              ? <>{SEVERITIES.map((s) => <th key={s} scope="col" className="num">{SEV_LABEL[s]}</th>)}<th scope="col" className="num">Open</th></>
              : <><th scope="col" className="num">New</th><th scope="col" className="num">Fixed</th><th scope="col" className="num">Accepted</th></>}
          </tr>
        </thead>
        <tbody>
          {rows.map((d) => (
            <tr key={d.date}>
              <th scope="row" style={{ fontWeight: 500 }}>{fmtDay(d.date, true)}</th>
              {view === 'open'
                ? <>{SEVERITIES.map((s) => <td key={s} className="num">{d.open[s] ?? 0}</td>)}<td className="num"><b>{openTotal(d)}</b></td></>
                : <><td className="num">{d.new}</td><td className="num">{d.fixed}</td><td className="num">{d.accepted}</td></>}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}
