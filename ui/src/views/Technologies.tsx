import { Fragment, useEffect, useMemo, useState } from 'react'
import { Link } from 'react-router-dom'
import { api } from '../api'
import type { Technology } from '../types'
import { Card, Empty, Notice, SeverityBadge, SevChips, fmtDateTime } from '../ui'

/* What runs where. One row per technology across every host the user can see,
 * read from each host's newest finished scan: the hosts, the versions a response
 * disclosed, and how many hosts run a version with known CVEs.
 *
 * A table, not a treemap: the questions are "which of my hosts run X" and "which
 * versions are out of date", and both are answered by reading a row. */

const LAYERS: { key: string; label: string }[] = [
  { key: '', label: 'All' }, { key: 'server', label: 'Servers' }, { key: 'cdn', label: 'CDN' },
  { key: 'platform', label: 'Platforms' }, { key: 'frontend', label: 'Frontend' }, { key: 'library', label: 'Libraries' },
]
const LAYER_LABEL: Record<string, string> = {
  server: 'Server', cdn: 'CDN', platform: 'Platform', frontend: 'Frontend', library: 'Library',
}

export function Technologies() {
  const [rows, setRows] = useState<Technology[] | null>(null)
  const [err, setErr] = useState<string | null>(null)
  const [layer, setLayer] = useState('')
  const [onlyOutdated, setOnlyOutdated] = useState(false)
  const [q, setQ] = useState('')
  const [open, setOpen] = useState<string | null>(null)

  useEffect(() => {
    let stop = false
    api.technologies()
      .then((r) => { if (!stop) setRows(r) })
      .catch((e) => { if (!stop) setErr(String(e instanceof Error ? e.message : e)) })
    return () => { stop = true }
  }, [])

  const shown = useMemo(() => (rows ?? []).filter((t) =>
    (!layer || t.layer === layer)
    && (!onlyOutdated || t.outdated_hosts + t.unconfirmed_hosts > 0)
    && (!q.trim() || t.label.toLowerCase().includes(q.trim().toLowerCase())
      || t.hosts.some((h) => h.host.includes(q.trim().toLowerCase())))), [rows, layer, onlyOutdated, q])

  const summary = useMemo(() => {
    const all = rows ?? []
    const hosts = new Set(all.flatMap((t) => t.hosts.map((h) => h.host)))
    const outdatedHosts = new Set(all.flatMap((t) => t.hosts.filter((h) => h.status === 'outdated').map((h) => h.host)))
    return { techs: all.length, hosts: hosts.size, outdatedHosts: outdatedHosts.size,
      outdatedTechs: all.filter((t) => t.outdated_hosts > 0).length }
  }, [rows])

  return (
    <>
      <div className="page-head">
        <h2>Technologies</h2>
        <p>What each host runs, read from its newest finished scan. A version appears only where a response
          disclosed it, and "outdated" only where the vulnerability feed matched that version.</p>
      </div>
      <Notice error={err} />

      {rows && rows.length > 0 && (
        <p className="tech-sum">
          <b>{summary.techs}</b> technologies on <b>{summary.hosts}</b> host{summary.hosts === 1 ? '' : 's'}.{' '}
          {summary.outdatedHosts > 0
            ? <><b className="bad">{summary.outdatedHosts}</b> host{summary.outdatedHosts === 1 ? ' runs' : 's run'} a version with known CVEs,
              across <b>{summary.outdatedTechs}</b> technolog{summary.outdatedTechs === 1 ? 'y' : 'ies'}.</>
            : 'No disclosed version matches a known CVE.'}
        </p>
      )}

      <div className="toolbar">
        <input type="text" placeholder="Search technology or host…" aria-label="Search technologies" value={q}
          onChange={(e) => setQ(e.target.value)} style={{ width: 280 }} />
        <div className="seg" role="group" aria-label="Layer">
          {LAYERS.map((l) => (
            <button key={l.key} type="button" className={layer === l.key ? 'on' : ''} aria-pressed={layer === l.key}
              onClick={() => setLayer(l.key)}>{l.label}</button>
          ))}
        </div>
        <label className="check" style={{ fontSize: 13 }}>
          <input type="checkbox" checked={onlyOutdated} onChange={(e) => setOnlyOutdated(e.target.checked)} /> Only with known CVEs
        </label>
      </div>

      <Card pad={false}>
        {rows === null && !err ? <p className="list-empty"><span className="spinner" /> Loading…</p>
          : rows && rows.length === 0 ? <Empty>No technologies yet. They appear once a scan finishes.</Empty>
            : shown.length === 0 ? <Empty>No technology matches these filters.</Empty> : (
              <div className="scroll-x"><table className="tbl tech">
                <thead>
                  <tr>
                    <th>Technology</th><th className="num">Hosts</th><th>Versions seen</th>
                    <th>Known CVEs</th><th>Open issues on these hosts</th>
                  </tr>
                </thead>
                <tbody>
                  {shown.map((t) => {
                    const expanded = open === t.tech
                    return (
                      <Fragment key={t.tech}>
                        <tr className="clickable" aria-expanded={expanded} tabIndex={0}
                          onClick={() => setOpen(expanded ? null : t.tech)}
                          onKeyDown={(e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); setOpen(expanded ? null : t.tech) } }}>
                          <td>
                            <span className="tech-caret" aria-hidden="true">{expanded ? '▾' : '▸'}</span>
                            <b>{t.label}</b> <span className="chip">{LAYER_LABEL[t.layer] ?? t.layer}</span>
                          </td>
                          <td className="num">{t.host_count}</td>
                          <td>{t.versions.length ? <span className="tech-vers">{t.versions.map((v) => <code key={v}>{v}</code>)}</span>
                            : <span className="muted">not disclosed</span>}</td>
                          <td>
                            {t.outdated_hosts > 0 ? (
                              <span className="tech-cve">{t.worst && <SeverityBadge severity={t.worst} />}
                                <span><b>{t.outdated_hosts}</b> of {t.host_count} host{t.host_count === 1 ? '' : 's'}</span></span>
                            ) : t.unconfirmed_hosts > 0 ? (
                              <span className="muted" title="A distribution build: fixes may be backported without a version change">
                                {t.unconfirmed_hosts} to check against the installed package</span>
                            ) : <span className="muted">none matched</span>}
                          </td>
                          <td>{Object.values(t.open_counts).some(Boolean) ? <SevChips counts={t.open_counts} /> : <span className="muted">none</span>}</td>
                        </tr>
                        {expanded && (
                          <tr className="tech-detail">
                            <td colSpan={5}>
                              <table className="tbl inner">
                                <thead><tr><th>Host</th><th>Version</th><th>Status</th><th>Seen because</th><th>Scan</th></tr></thead>
                                <tbody>
                                  {t.hosts.map((h) => (
                                    <tr key={h.host}>
                                      <td className="mono">{h.host}</td>
                                      <td>{h.versions.length ? h.versions.map((v) => <code key={v}>{v}</code>) : <span className="muted">—</span>}</td>
                                      <td>
                                        {h.status === 'outdated' ? <span className="tech-cve">{h.worst && <SeverityBadge severity={h.worst} />}{h.cves} known CVE{h.cves === 1 ? '' : 's'}</span>
                                          : h.status === 'unconfirmed' ? <span className="muted">distribution build: check the package</span>
                                            : <span className="muted">no match</span>}
                                      </td>
                                      <td className="muted" style={{ fontSize: 12.5 }}>{h.evidence.length ? h.evidence.slice(0, 3).join(' · ') : '—'}</td>
                                      <td><Link to={`/scans/${h.scan_id}`} title={fmtDateTime(h.scanned_at)}>Open scan</Link></td>
                                    </tr>
                                  ))}
                                </tbody>
                              </table>
                            </td>
                          </tr>
                        )}
                      </Fragment>
                    )
                  })}
                </tbody>
              </table></div>
            )}
      </Card>
    </>
  )
}
