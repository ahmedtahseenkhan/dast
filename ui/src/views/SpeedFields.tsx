import { useEffect, useState } from 'react'
import { api } from '../api'
import type { ScanLimits, ScanSpeed } from '../types'

/* How fast a scan works and how long it may run. Concurrency changes only how many
 * tests run at once, never which; a time limit or request budget can cut a scan short,
 * and the report then says what it did not test. Blank fields keep the deployment's
 * defaults, which are shown in the placeholders. */

let cache: Promise<ScanLimits> | null = null

export function useScanLimits(): ScanLimits | null {
  const [limits, setLimits] = useState<ScanLimits | null>(null)
  useEffect(() => {
    let stop = false
    cache = cache ?? api.scanLimits()
    cache.then((l) => { if (!stop) setLimits(l) }).catch(() => { cache = null })
    return () => { stop = true }
  }, [])
  return limits
}

/** Only the fields that were set; null when none were (the defaults apply). */
export function speedBody(speed: ScanSpeed): ScanSpeed | null {
  const out: ScanSpeed = {}
  for (const [k, v] of Object.entries(speed) as [keyof ScanSpeed, number | undefined][]) {
    if (v != null && Number.isFinite(v)) out[k] = v
  }
  return Object.keys(out).length ? out : null
}

/** Why the settings cannot be sent, or null. */
export function speedProblem(speed: ScanSpeed, limits: ScanLimits | null): string | null {
  const t = speed.time_limit_minutes
  if (t != null && (t < 5 || (limits && t > limits.time_limit_minutes_max))) {
    return `Time limit must be between 5 and ${limits?.time_limit_minutes_max ?? '…'} minutes on this server.`
  }
  const b = speed.request_budget
  if (b != null && (b < 100 || (limits && b > limits.request_budget_max))) {
    return `Request budget must be between 100 and ${limits?.request_budget_max.toLocaleString() ?? '…'}.`
  }
  return null
}

/** One line for the scan brief: "5 at once · 30 min · 25,000 requests". */
export function speedSummary(speed: ScanSpeed, limits: ScanLimits | null): string {
  const c = speed.concurrency ?? limits?.concurrency_default
  const t = speed.time_limit_minutes ?? limits?.time_limit_minutes_default
  const b = speed.request_budget ?? limits?.request_budget_default
  return [
    c != null ? `${c} at once` : null,
    t != null ? `${t} min limit` : null,
    b != null ? `${b.toLocaleString()} requests` : null,
  ].filter(Boolean).join(' · ')
}

const num = (v: string): number | undefined => (v.trim() === '' ? undefined : Number(v))

export function SpeedFields({ idPrefix, value, onChange, limits, compact = false }: {
  idPrefix: string
  value: ScanSpeed
  onChange: (next: ScanSpeed) => void
  limits: ScanLimits | null
  /** Concurrency and time limit only (a narrow form). */
  compact?: boolean
}) {
  const set = (k: keyof ScanSpeed, v: number | undefined) => onChange({ ...value, [k]: v })
  const max = limits?.concurrency_max ?? 8
  const choices = Array.from({ length: max }, (_, i) => i + 1)
  return (
    <>
      <div>
        <label className="fld" htmlFor={`${idPrefix}-conc`}>Tests at once</label>
        <select id={`${idPrefix}-conc`} value={value.concurrency ?? ''}
          onChange={(e) => set('concurrency', num(e.target.value))}>
          <option value="">Server default{limits ? ` (${limits.concurrency_default})` : ''}</option>
          {choices.map((n) => <option key={n} value={n}>{n === 1 ? '1 (one at a time, gentlest)' : n}</option>)}
        </select>
      </div>
      <div>
        <label className="fld" htmlFor={`${idPrefix}-time`}>Time limit (minutes)</label>
        <input id={`${idPrefix}-time`} type="number" min={5} max={limits?.time_limit_minutes_max}
          value={value.time_limit_minutes ?? ''}
          placeholder={limits ? `default ${limits.time_limit_minutes_default}, max ${limits.time_limit_minutes_max}` : 'server default'}
          onChange={(e) => set('time_limit_minutes', num(e.target.value))} />
      </div>
      {!compact && (
        <>
          <div>
            <label className="fld" htmlFor={`${idPrefix}-browser`}>Browser pages at once</label>
            <select id={`${idPrefix}-browser`} value={value.browser_concurrency ?? ''}
              onChange={(e) => set('browser_concurrency', num(e.target.value))}>
              <option value="">Server default{limits ? ` (${limits.browser_concurrency_default})` : ''}</option>
              {choices.map((n) => <option key={n} value={n}>{n}</option>)}
            </select>
          </div>
          <div>
            <label className="fld" htmlFor={`${idPrefix}-budget`}>Request budget</label>
            <input id={`${idPrefix}-budget`} type="number" min={100} max={limits?.request_budget_max}
              value={value.request_budget ?? ''}
              placeholder={limits ? `default ${limits.request_budget_default.toLocaleString()}` : 'server default'}
              onChange={(e) => set('request_budget', num(e.target.value))} />
          </div>
        </>
      )}
    </>
  )
}

/** "About 6 min left · stops by 21:40 at the latest" for a running phase. */
export function etaText(r: { eta_seconds?: number; deadline_at?: string } | null | undefined): string {
  if (!r) return ''
  const parts: string[] = []
  if (r.eta_seconds != null) {
    const m = Math.round(r.eta_seconds / 60)
    parts.push(m < 1 ? 'under a minute left' : `about ${m} min left`)
  }
  if (r.deadline_at) {
    const at = new Date(r.deadline_at)
    if (!Number.isNaN(at.getTime())) {
      parts.push(`stops by ${at.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })} at the latest`)
    }
  }
  return parts.join(' · ')
}
