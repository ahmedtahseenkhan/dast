import { useEffect, useState } from 'react'
import { api } from '../api'
import type { ExecutiveBrief } from '../types'
import { Card, SevBar, SeverityBadge } from '../ui'

/* The scan page opens with the executive brief's verdict instead of a bare
 * severity bar: the posture, the one-sentence headline, and what an attacker could
 * do with what was found, grouped by business impact. It is the same brief the
 * executive summary renders (reports/executive.py), so the two never disagree.
 * The wording is fixed templates over the scan's data, never alarm copy: a
 * posture says how serious the open findings are, not that the site "is hacked". */

const SEVS = ['critical', 'high', 'medium', 'low', 'info'] as const
/** Impact lines shown before "show all". */
const FIRST = 4

export function PosturePanel({ scanId, counts }: { scanId: string; counts: Record<string, number> }) {
  const [brief, setBrief] = useState<ExecutiveBrief | null>(null)
  const [failed, setFailed] = useState(false)
  const [all, setAll] = useState(false)

  useEffect(() => {
    let stop = false
    setBrief(null); setFailed(false)
    api.executiveBrief(scanId)
      .then((b) => { if (!stop) setBrief(b) })
      .catch(() => { if (!stop) setFailed(true) })
    return () => { stop = true }
  }, [scanId])

  const cats = brief?.categories ?? []
  const shown = all ? cats : cats.slice(0, FIRST)

  return (
    <Card className="posture" title="Posture">
      <div className="posture-top">
        <div className="posture-verdict">
          {brief ? (
            <>
              <span className={`posture-tag p-${brief.posture}`}>{brief.posture_label}</span>
              <p className="posture-head">{brief.headline}</p>
              {brief.overview.map((line) => <p key={line} className="posture-sub">{line}</p>)}
              {brief.change && <p className="posture-sub">{brief.change}</p>}
            </>
          ) : failed ? (
            <p className="muted" style={{ margin: 0 }}>The summary could not be built for this scan. The findings below are unaffected.</p>
          ) : (
            <p className="muted" style={{ margin: 0 }}><span className="spinner" /> Reading the results…</p>
          )}
        </div>
        <div className="posture-scale">
          <SevBar counts={counts} />
          <div className="posture-counts">
            {SEVS.map((s) => (
              <span key={s} className={counts[s] ? '' : 'zero'}>
                <span className={`dot sev-${s}`} aria-hidden="true" /> <b>{counts[s] || 0}</b> <span className="muted">{s}</span>
              </span>
            ))}
          </div>
        </div>
      </div>

      {cats.length > 0 && (
        <div className="posture-impact">
          <div className="section-label">What an attacker could do with these findings</div>
          <ul>
            {shown.map((c) => (
              <li key={c.key}>
                <SeverityBadge severity={c.worst} />
                <span className="t">
                  <b>{c.title}</b> <span className="muted">· {c.count} issue{c.count === 1 ? '' : 's'}</span>
                  <span className="i">{c.impact}</span>
                </span>
              </li>
            ))}
          </ul>
          {cats.length > FIRST && (
            <button type="button" className="ghost sm" onClick={() => setAll(!all)}>
              {all ? 'Show fewer' : `Show all ${cats.length} impact areas`}
            </button>
          )}
        </div>
      )}

      {brief && brief.not_covered.length > 0 && (
        <details className="posture-gaps">
          <summary>Not covered by this scan ({brief.not_covered.length})</summary>
          <ul>{brief.not_covered.map((n) => <li key={n}>{n}</li>)}</ul>
        </details>
      )}
    </Card>
  )
}
