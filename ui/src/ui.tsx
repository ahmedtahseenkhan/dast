import { type KeyboardEvent, type ReactNode, useEffect, useId, useRef, useState } from 'react'
import { SEVERITIES } from './types'

/* ------------------------------------------------------------------ icons */
const S = { width: 17, height: 17, viewBox: '0 0 24 24', fill: 'none', stroke: 'currentColor',
  strokeWidth: 1.8, strokeLinecap: 'round' as const, strokeLinejoin: 'round' as const }
export const Icon = {
  overview: () => (<svg {...S}><rect x="3" y="3" width="7" height="9" rx="1.5"/><rect x="14" y="3" width="7" height="5" rx="1.5"/><rect x="14" y="12" width="7" height="9" rx="1.5"/><rect x="3" y="16" width="7" height="5" rx="1.5"/></svg>),
  scan: () => (<svg {...S}><path d="M3 7V5a2 2 0 0 1 2-2h2M17 3h2a2 2 0 0 1 2 2v2M21 17v2a2 2 0 0 1-2 2h-2M7 21H5a2 2 0 0 1-2-2v-2"/><path d="M3 12h18"/></svg>),
  list: () => (<svg {...S}><path d="M8 6h13M8 12h13M8 18h13M3 6h.01M3 12h.01M3 18h.01"/></svg>),
  bug: () => (<svg {...S}><path d="M8 2l1.5 2.5M16 2l-1.5 2.5"/><rect x="8" y="6" width="8" height="12" rx="4"/><path d="M8 10H4M20 10h-4M8 14H3M21 14h-5M12 18v3"/></svg>),
  report: () => (<svg {...S}><path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><path d="M14 2v6h6M9 13h6M9 17h6"/></svg>),
  download: () => (<svg {...S}><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4M7 10l5 5 5-5M12 15V3"/></svg>),
  stop: () => (<svg {...S}><rect x="5" y="5" width="14" height="14" rx="2.5"/></svg>),
  trash: () => (<svg {...S}><path d="M3 6h18M8 6V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6M10 11v6M14 11v6"/></svg>),
  rerun: () => (<svg {...S}><path d="M3 12a9 9 0 0 1 15-6.7L21 8M21 3v5h-5M21 12a9 9 0 0 1-15 6.7L3 16M3 21v-5h5"/></svg>),
  org: () => (<svg {...S}><rect x="9" y="3" width="6" height="5" rx="1.2"/><rect x="3" y="16" width="6" height="5" rx="1.2"/><rect x="15" y="16" width="6" height="5" rx="1.2"/><path d="M12 8v4M6 16v-2h12v2"/></svg>),
  clock: () => (<svg {...S}><circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/></svg>),
  moon: () => (<svg {...S}><path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z"/></svg>),
  target: () => (<svg {...S}><circle cx="12" cy="12" r="8"/><circle cx="12" cy="12" r="3"/><path d="M12 2v4M12 18v4M2 12h4M18 12h4"/></svg>),
  phone: () => (<svg {...S}><rect x="7" y="2" width="10" height="20" rx="2"/><path d="M11 18h2"/></svg>),
  sliders: () => (<svg {...S}><path d="M4 6h10M18 6h2M4 12h4M12 12h8M4 18h12M20 18h0"/><circle cx="16" cy="6" r="2"/><circle cx="10" cy="12" r="2"/><circle cx="18" cy="18" r="2"/></svg>),
  key: () => (<svg {...S}><circle cx="8" cy="15" r="4"/><path d="m10.8 12.2 9.2-9.2M17 6l3 3M14 9l2 2"/></svg>),
  stack: () => (<svg {...S}><path d="M12 3 3 7.5l9 4.5 9-4.5z"/><path d="m3 12 9 4.5 9-4.5M3 16.5 12 21l9-4.5"/></svg>),
  alert: () => (<svg {...S}><path d="M10.3 3.9 1.8 18a2 2 0 0 0 1.7 3h17a2 2 0 0 0 1.7-3L13.7 3.9a2 2 0 0 0-3.4 0z"/><path d="M12 9v4M12 17h.01"/></svg>),
  external: () => (<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="M15 3h6v6M10 14 21 3M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/></svg>),
  refresh: () => (<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="M3 12a9 9 0 0 1 15-6.7L21 8M21 3v5h-5M21 12a9 9 0 0 1-15 6.7L3 16M3 21v-5h5"/></svg>),
}

/* ------------------------------------------------------------- primitives */

/** "host:port" of a URL, with the port only when it is not the scheme's default. */
export function siteOf(url: string | null | undefined): string {
  if (!url) return ''
  try { return new URL(url).host } catch { return url }
}

/** A site's name with its port set apart as a tag, so the app on :3000 and its API
 *  on :8000 never read as the same thing. A non-default port is always shown, even
 *  when the scan's stored target name is the bare host. */
export function Site({ url, name }: { url: string | null | undefined; name?: string | null }) {
  let host = name || ''
  let port = ''
  try {
    const u = new URL(url ?? '')
    port = u.port
    if (!host || host === u.hostname || host === u.host) host = u.hostname
  } catch { host = host || url || '' }
  return (
    <span className="site">
      {host}{port && <span className="port" title={`Port ${port}`}><span className="sr-only">, port </span>{port}</span>}
    </span>
  )
}
export function SeverityBadge({ severity }: { severity: string }) {
  const s = severity.toLowerCase()
  return <span className={`badge sev-${s}`}>{s}</span>
}

export function StatusPill({ status }: { status: string }) {
  return <span className={`pill ${status}`}>{status}</span>
}

/** Turn a raw backend error into a plain-English message with a hint. */
export function friendlyError(raw?: string | null): string | null {
  if (!raw) return null
  const s = raw.toLowerCase()
  const authAt = s.indexOf('authentication_failed')
  if (authAt >= 0) {
    // The scanner says which fields it submitted and where — far more useful than a
    // canned hint, so pass it through rather than replacing it.
    const detail = raw.slice(authAt + 'authentication_failed'.length).replace(/^[:\s]+/, '').trim()
    return detail
      ? `Login failed — ${detail}`
      : 'Login failed — check the username and password, and that the login URL is the page that holds the login form.'
  }
  if (s.includes('connecterror') || s.includes('all connection attempts') || s.includes('unreachable'))
    return "Couldn't reach the target — check the URL is reachable from the scanner."
  if (s.includes('out of scope') || s.includes('scopeerror'))
    return 'Target is out of scope for this scan.'
  if (s.includes('not authorized') || s.includes('unauthorizedtarget'))
    return 'Target is not authorized — authorize it before scanning.'
  if (s.includes('time limit') || s.includes('budget') || s.includes('cancel'))
    return raw // governance messages are already readable
  return raw.length > 160 ? raw.slice(0, 160) + '…' : raw
}

export function Card({ title, right, children, pad = true, className }: {
  title?: ReactNode; right?: ReactNode; children: ReactNode; pad?: boolean; className?: string
}) {
  return (
    <section className={className ? `card ${className}` : 'card'}>
      {title && (
        <div className="card-h">
          <span className="grow-title" style={{ flex: 1 }}>{title}</span>
          {right}
        </div>
      )}
      <div className={pad ? 'card-b' : ''}>{children}</div>
    </section>
  )
}

export function Notice({ error, ok, preWrap = false }: { error?: string | null; ok?: string | null; preWrap?: boolean }) {
  const extra = preWrap ? ' pre-wrap' : ''
  if (error) return <div className={`notice err${extra}`}>{error}</div>
  if (ok) return <div className={`notice ok${extra}`}>{ok}</div>
  return null
}

export function Empty({ children }: { children: ReactNode }) {
  return (
    <div className="empty">
      <Icon.bug />
      <div>{children}</div>
    </div>
  )
}

const SEV_ABBR: Record<string, string> = { critical: 'C', high: 'H', medium: 'M', low: 'L', info: 'I' }

function sevSummary(counts: Record<string, number>): string {
  const parts = SEVERITIES.filter((s) => counts[s]).map((s) => `${counts[s]} ${s}`)
  return parts.length ? parts.join(', ') : 'no findings'
}

/** Stacked severity bar from a {critical,high,...} count map. Exposed to assistive
 *  tech as one labelled image; sighted users get the breakdown on hover. */
export function SevBar({ counts, width = '100%' }: { counts: Record<string, number>; width?: string }) {
  const total = SEVERITIES.reduce((n, s) => n + (counts[s] || 0), 0)
  const label = `Severity breakdown: ${sevSummary(counts)}`
  if (!total) return <div className="sevbar" style={{ width }} role="img" aria-label={label} />
  return (
    <div className="sevbar" style={{ width }} role="img" aria-label={label} title={label}>
      {SEVERITIES.map((s) =>
        counts[s] ? (
          <span key={s} className={`sev-${s}`} style={{ width: `${(counts[s] / total) * 100}%` }} />
        ) : null,
      )}
    </div>
  )
}

/** Count chips per severity. Each chip carries a letter (C/H/M/L/I) next to the
 *  colored dot so severity is never conveyed by color alone, plus the full word
 *  for screen readers. */
export function SevChips({ counts }: { counts: Record<string, number> }) {
  const shown = SEVERITIES.filter((s) => counts[s])
  if (!shown.length) return <span className="muted" aria-label="no findings">—</span>
  return (
    <span style={{ display: 'inline-flex', gap: 6 }} aria-label={sevSummary(counts)}>
      {shown.map((s) => (
        <span key={s} className="chip" title={`${counts[s]} ${s}`} aria-hidden="true">
          <span className={`dot sev-${s}`} /> <b style={{ fontSize: 10.5 }}>{SEV_ABBR[s]}</b> {counts[s]}
        </span>
      ))}
    </span>
  )
}

/** Poll `fn` every `ms` while the tab is visible; pause when hidden and refresh
 *  once on return. Background tabs otherwise hammer the API indefinitely. */
export function usePolling(fn: () => void | Promise<void>, ms: number, deps: unknown[] = []) {
  useEffect(() => {
    let stopped = false
    let timer: number | undefined
    const run = async () => {
      if (stopped) return
      if (document.visibilityState === 'visible') {
        try { await fn() } catch { /* callers surface their own errors */ }
      }
      if (!stopped) timer = window.setTimeout(run, ms)
    }
    const onVisible = () => {
      if (document.visibilityState === 'visible' && !stopped) {
        window.clearTimeout(timer)
        run()
      }
    }
    run()
    document.addEventListener('visibilitychange', onVisible)
    return () => {
      stopped = true
      window.clearTimeout(timer)
      document.removeEventListener('visibilitychange', onVisible)
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, deps)
}

/** Props that make a non-button element (a table row, a list item) operable from
 *  the keyboard: focusable, Enter/Space activate, announced as a link. */
export function clickableProps(onActivate: () => void, label?: string) {
  return {
    role: 'link' as const,
    tabIndex: 0,
    'aria-label': label,
    onClick: onActivate,
    onKeyDown: (e: KeyboardEvent<HTMLElement>) => {
      if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); onActivate() }
    },
  }
}

/* ----------------------------------------------------------------- utils */
export function relTime(iso: string | null): string {
  if (!iso) return '—'
  const d = new Date(iso).getTime()
  const s = Math.round((Date.now() - d) / 1000)
  if (s < 60) return `${s}s ago`
  if (s < 3600) return `${Math.floor(s / 60)}m ago`
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`
  return new Date(iso).toLocaleDateString()
}

export const SEV_RANK: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 }

/** Message text of anything thrown. */
export const errText = (e: unknown): string => String(e instanceof Error ? e.message : e)

/** `value`, but only after it has stopped changing for `ms`. */
export function useDebounced<T>(value: T, ms = 300): T {
  const [v, setV] = useState(value)
  useEffect(() => {
    const t = window.setTimeout(() => setV(value), ms)
    return () => window.clearTimeout(t)
  }, [value, ms])
  return v
}

/** Copies `text`; confirms with a polite status message rather than a dialog. */
export function CopyButton({ text, label = 'Copy', className = 'ghost sm' }: {
  text: string; label?: string; className?: string
}) {
  const [state, setState] = useState<'idle' | 'copied' | 'failed'>('idle')
  useEffect(() => {
    if (state === 'idle') return
    const t = window.setTimeout(() => setState('idle'), 2000)
    return () => window.clearTimeout(t)
  }, [state])
  const copy = async () => {
    try { await navigator.clipboard.writeText(text); setState('copied') } catch { setState('failed') }
  }
  return (
    <span style={{ display: 'inline-flex', alignItems: 'center', gap: 6 }}>
      <button type="button" className={className} onClick={copy}>{label}</button>
      <span role="status" className="muted" style={{ fontSize: 12 }}>
        {state === 'copied' ? 'Copied' : state === 'failed' ? 'Copy blocked by the browser' : ''}
      </span>
    </span>
  )
}

/** Local date and time, for tooltips and detail panes. */
export function fmtDateTime(iso: string | null | undefined): string {
  if (!iso) return '—'
  const d = new Date(iso)
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleString()
}

/** A <input type=date> value (YYYY-MM-DD) as the ISO datetime the API expects (end of that day, UTC). */
export function dateToIso(d: string): string | undefined {
  return /^\d{4}-\d{2}-\d{2}$/.test(d) ? `${d}T23:59:59Z` : undefined
}

/** A time relative to now in either direction ("in 3h", "5m ago"). */
export function relWhen(iso: string | null | undefined): string {
  if (!iso) return '—'
  const t = new Date(iso).getTime()
  if (Number.isNaN(t)) return iso
  const diff = Math.round((t - Date.now()) / 1000)
  if (diff <= 0) return relTime(iso)
  if (diff < 60) return `in ${diff}s`
  if (diff < 3600) return `in ${Math.floor(diff / 60)}m`
  if (diff < 86400) return `in ${Math.floor(diff / 3600)}h`
  return `in ${Math.floor(diff / 86400)}d`
}

/** A modal confirmation built on the native <dialog> (focus trap, Escape to cancel),
 *  used instead of window.confirm(). */
export function ConfirmDialog({ open, title, children, confirmLabel = 'Confirm', busy = false, error, onConfirm, onCancel }: {
  open: boolean; title: string; children?: ReactNode; confirmLabel?: string; busy?: boolean
  error?: string | null; onConfirm: () => void; onCancel: () => void
}) {
  const ref = useRef<HTMLDialogElement>(null)
  const titleId = useId()
  useEffect(() => {
    const d = ref.current
    if (!d) return
    if (open && !d.open) {
      if (typeof d.showModal === 'function') d.showModal()
      else d.setAttribute('open', '')
    }
    if (!open && d.open) d.close()
  }, [open])
  return (
    <dialog ref={ref} className="dialog" aria-labelledby={titleId}
      onCancel={(e) => { e.preventDefault(); if (!busy) onCancel() }}>
      <h3 id={titleId}>{title}</h3>
      {children && <div className="dialog-b">{children}</div>}
      <Notice error={error} />
      <div className="dialog-f">
        <button type="button" className="ghost" onClick={onCancel} disabled={busy}>Cancel</button>
        <button type="button" onClick={onConfirm} disabled={busy}>
          {busy ? <><span className="spinner" /> Working…</> : confirmLabel}
        </button>
      </div>
    </dialog>
  )
}

/** How long a scan ran: "42s", "6m 05s", "1h 14m"; "—" until it has finished. */
export function fmtDuration(start: string | null | undefined, end: string | null | undefined): string {
  if (!start || !end) return '—'
  return fmtMs(new Date(end).getTime() - new Date(start).getTime())
}

/** A length of time in milliseconds, in the same form as fmtDuration. */
export function fmtMs(ms: number | null | undefined): string {
  if (ms === null || ms === undefined || !Number.isFinite(ms) || ms < 0) return '—'
  const s = Math.round(ms / 1000)
  if (s < 60) return `${s}s`
  const m = Math.floor(s / 60)
  if (m < 60) return `${m}m ${String(s % 60).padStart(2, '0')}s`
  return `${Math.floor(m / 60)}h ${String(m % 60).padStart(2, '0')}m`
}
