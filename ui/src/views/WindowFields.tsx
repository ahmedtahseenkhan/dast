import type { ScanWindow } from '../types'

/* When a target may be scanned: days and hours in a time zone. A scan started outside
 * the window waits for it; one running when it closes stops, and (by default) the rest
 * is tested in the next window. */

const DAYS = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun']

const localZone = (): string => {
  try { return Intl.DateTimeFormat().resolvedOptions().timeZone || 'UTC' } catch { return 'UTC' }
}

const ZONES = Array.from(new Set([localZone(), 'UTC', 'Asia/Karachi', 'Asia/Dubai', 'Asia/Riyadh',
  'Europe/London', 'Europe/Berlin', 'America/New_York', 'America/Los_Angeles', 'Asia/Singapore']))

export const DEFAULT_WINDOW: ScanWindow = {
  days: [0, 1, 2, 3, 4], start: '22:00', end: '06:00', timezone: localZone(), continue_next: true,
}

export function windowSummary(w: ScanWindow | null | undefined): string {
  if (!w) return 'Any time'
  const days = w.days.length === 7 ? 'every day' : w.days.map((d) => DAYS[d]).join(', ')
  return `${days} ${w.start}–${w.end} ${w.timezone}`
}

export function WindowFields({ idPrefix, value, onChange }: {
  idPrefix: string
  value: ScanWindow | null
  onChange: (next: ScanWindow | null) => void
}) {
  const on = value !== null
  const w = value ?? DEFAULT_WINDOW
  const set = (patch: Partial<ScanWindow>) => onChange({ ...w, ...patch })
  return (
    <div>
      <label className="check">
        <input type="checkbox" checked={on} onChange={(e) => onChange(e.target.checked ? DEFAULT_WINDOW : null)} />
        Only scan within a time window
      </label>
      {on && (
        <div style={{ marginTop: 10 }}>
          <div className="seg" role="group" aria-label="Days the window opens">
            {DAYS.map((d, i) => {
              const picked = w.days.includes(i)
              return (
                <button key={d} type="button" className={picked ? 'on' : ''} aria-pressed={picked}
                  onClick={() => {
                    const days = picked ? w.days.filter((x) => x !== i) : [...w.days, i].sort()
                    if (days.length) set({ days })
                  }}>{d}</button>
              )
            })}
          </div>
          <div className="row row-wrap" style={{ marginTop: 10, alignItems: 'flex-end' }}>
            <div>
              <label className="fld" htmlFor={`${idPrefix}-start`}>Opens</label>
              <input id={`${idPrefix}-start`} type="time" value={w.start} onChange={(e) => set({ start: e.target.value })} />
            </div>
            <div>
              <label className="fld" htmlFor={`${idPrefix}-end`}>Closes</label>
              <input id={`${idPrefix}-end`} type="time" value={w.end} onChange={(e) => set({ end: e.target.value })} />
            </div>
            <div>
              <label className="fld" htmlFor={`${idPrefix}-tz`}>Time zone</label>
              <select id={`${idPrefix}-tz`} value={w.timezone} onChange={(e) => set({ timezone: e.target.value })}>
                {ZONES.map((z) => <option key={z} value={z}>{z}</option>)}
              </select>
            </div>
          </div>
          <label className="check" style={{ marginTop: 10 }}>
            <input type="checkbox" checked={w.continue_next} onChange={(e) => set({ continue_next: e.target.checked })} />
            Carry on in the next window when it closes mid-scan
          </label>
          <p className="hint" style={{ margin: '6px 0 0' }}>A closing time before the opening time runs past midnight.
            A scan started outside the window waits for it; one still running when it closes stops and says so.</p>
        </div>
      )}
    </div>
  )
}
