import type { ReactNode } from 'react'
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
  moon: () => (<svg {...S}><path d="M21 12.8A9 9 0 1 1 11.2 3a7 7 0 0 0 9.8 9.8z"/></svg>),
  external: () => (<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="M15 3h6v6M10 14 21 3M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/></svg>),
  refresh: () => (<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"><path d="M3 12a9 9 0 0 1 15-6.7L21 8M21 3v5h-5M21 12a9 9 0 0 1-15 6.7L3 16M3 21v-5h5"/></svg>),
}

/* ------------------------------------------------------------- primitives */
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
  if (s.includes('authentication_failed') || s.includes('login'))
    return 'Login failed — check the username, password, and the CSRF field name (e.g. user_token).'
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

export function Card({ title, right, children, pad = true }: {
  title?: ReactNode; right?: ReactNode; children: ReactNode; pad?: boolean
}) {
  return (
    <section className="card">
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

export function Notice({ error, ok }: { error?: string | null; ok?: string | null }) {
  if (error) return <div className="notice err">{error}</div>
  if (ok) return <div className="notice ok">{ok}</div>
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

/** Stacked severity bar from a {critical,high,...} count map. */
export function SevBar({ counts, width = '100%' }: { counts: Record<string, number>; width?: string }) {
  const total = SEVERITIES.reduce((n, s) => n + (counts[s] || 0), 0)
  if (!total) return <div className="sevbar" style={{ width }} />
  return (
    <div className="sevbar" style={{ width }} title={SEVERITIES.map((s) => `${s}: ${counts[s] || 0}`).join('  ')}>
      {SEVERITIES.map((s) =>
        counts[s] ? (
          <span key={s} className={`sev-${s}`} style={{ width: `${(counts[s] / total) * 100}%` }} />
        ) : null,
      )}
    </div>
  )
}

/** Small colored count chips per severity. */
export function SevChips({ counts }: { counts: Record<string, number> }) {
  const shown = SEVERITIES.filter((s) => counts[s])
  if (!shown.length) return <span className="muted">—</span>
  return (
    <span style={{ display: 'inline-flex', gap: 6 }}>
      {shown.map((s) => (
        <span key={s} className="chip" title={s}>
          <span className={`dot sev-${s}`} /> {counts[s]}
        </span>
      ))}
    </span>
  )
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
