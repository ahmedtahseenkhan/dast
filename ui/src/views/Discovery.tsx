import { useEffect, useMemo, useState } from 'react'
import { useNavigate } from 'react-router-dom'
import { api, hasRole } from '../api'
import type { DiscoveredHost, DiscoveryView } from '../types'
import { Card, Empty, Notice, errText, relTime, usePolling } from '../ui'

/* Hosts found under the organisation's domains, ranked by which to scan first.
 *
 * One row per host: the exposure score as a bar and a number (the reasons open on
 * click), what DNS says, what its home page showed, when it was seen and scanned, and
 * what to do with it. Discovery reads certificate logs and DNS; earlier scans say more.
 * Only a host already authorized for scanning is ever sent a request (its home page,
 * once per run, when the setting is on). */

const BAND_INK: Record<string, string> = { high: 'var(--crit-ink)', medium: 'var(--med-ink)', low: 'var(--ink-3)' }
const BAND_FILL: Record<string, string> = { high: 'var(--crit)', medium: 'var(--med)', low: 'var(--ink-3)' }

export function Discovery() {
  const nav = useNavigate()
  const canEdit = hasRole('operator')
  const [view, setView] = useState<DiscoveryView | null>(null)
  const [err, setErr] = useState<string | null>(null)
  const [ok, setOk] = useState<string | null>(null)
  const [seeds, setSeeds] = useState('')
  const [exclusions, setExclusions] = useState('')
  const [includeTargets, setIncludeTargets] = useState(true)
  const [checkAuthorized, setCheckAuthorized] = useState(true)
  const [q, setQ] = useState('')
  const [band, setBand] = useState('')
  const [showIgnored, setShowIgnored] = useState(false)
  const [open, setOpen] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)

  async function load(fillSettings = false) {
    try {
      const v = await api.getDiscovery()
      setView(v)
      if (fillSettings) {
        setSeeds(v.settings.seeds.join('\n'))
        setExclusions(v.settings.exclusions.join('\n'))
        setIncludeTargets(v.settings.include_targets)
        setCheckAuthorized(v.settings.check_authorized)
      }
    } catch (e) { setErr(errText(e)) }
  }
  useEffect(() => { void load(true) }, [])
  // While a run is going, follow it.
  usePolling(() => { if (view?.run?.state === 'running') void load() }, 3000, [view?.run?.state])

  const shown = useMemo(() => (view?.hosts ?? []).filter((h) =>
    (showIgnored || h.status !== 'ignored') && (!band || h.band === band)
    && (!q.trim() || h.host.includes(q.trim().toLowerCase()))), [view, q, band, showIgnored])
  const counts = useMemo(() => {
    const live = (view?.hosts ?? []).filter((h) => h.status !== 'ignored')
    return { all: live.length, high: live.filter((h) => h.band === 'high').length,
      unscanned: live.filter((h) => !h.last_scanned).length,
      ignored: (view?.hosts ?? []).length - live.length }
  }, [view])

  async function save() {
    setBusy(true); setErr(null); setOk(null)
    try {
      await api.saveDiscoverySettings({ seeds: seeds.split(/[\s,]+/).filter(Boolean),
        exclusions: exclusions.split(/[\s,]+/).filter(Boolean), include_targets: includeTargets,
        check_authorized: checkAuthorized })
      await load(true)
      setOk('Saved.')
    } catch (e) { setErr(errText(e)) } finally { setBusy(false) }
  }
  async function run() {
    setBusy(true); setErr(null); setOk(null)
    try { await api.runDiscovery(); await load() } catch (e) { setErr(errText(e)) } finally { setBusy(false) }
  }
  async function setStatus(h: DiscoveredHost, status: 'new' | 'ignored') {
    try { await api.setDiscoveredStatus(h.host, status); await load() } catch (e) { setErr(errText(e)) }
  }
  const scan = (h: DiscoveredHost) => nav('/new', { state: { newTarget: true, prefill: { url: `https://${h.host}/` } } })

  const r = view?.run
  return (
    <>
      <div className="page-head">
        <h2>Discovery</h2>
        <p>Hosts under your domains, found in public certificate logs and DNS, ranked by which to scan first. The
          score comes from the host&apos;s name, its DNS and what earlier scans found. A host you have already
          authorized for scanning also gets its home page fetched once per run; no other host is sent anything.
          Scanning one still needs its own authorization.</p>
      </div>
      <Notice error={err} ok={ok} />
      <div className="disc-wrap"><div className="disc-top">
        <Card title="Where to look">
          <div className="row row-wrap" style={{ alignItems: 'flex-start' }}>
            <div style={{ flex: '1 1 220px' }}>
              <label className="fld" htmlFor="disc-seeds">Domains</label>
              <textarea id="disc-seeds" rows={4} value={seeds} disabled={!canEdit} placeholder={'example.com\nexample.org'}
                style={{ fontFamily: 'var(--font-mono)', fontSize: 12 }} onChange={(e) => setSeeds(e.target.value)} />
            </div>
            <div style={{ flex: '1 1 220px' }}>
              <label className="fld" htmlFor="disc-excl">Skip</label>
              <textarea id="disc-excl" rows={4} value={exclusions} disabled={!canEdit} placeholder={'*.dev.example.com\nlegacy.example.com'}
                style={{ fontFamily: 'var(--font-mono)', fontSize: 12 }} onChange={(e) => setExclusions(e.target.value)} />
            </div>
          </div>
          <label className="check" style={{ marginTop: 10 }}>
            <input type="checkbox" checked={includeTargets} disabled={!canEdit} onChange={(e) => setIncludeTargets(e.target.checked)} />
            Also look under the domains of saved targets and scanned hosts
          </label>
          <label className="check" style={{ marginTop: 6 }}>
            <input type="checkbox" checked={checkAuthorized} disabled={!canEdit} onChange={(e) => setCheckAuthorized(e.target.checked)} />
            Fetch the home page of hosts already authorized for scanning (one request each per run)
          </label>
          {canEdit && <div style={{ marginTop: 12 }}><button type="button" className="ghost sm" disabled={busy} onClick={save}>Save</button></div>}
        </Card>
        <Card title="Runs" right={canEdit && (
          <button type="button" className="sm" disabled={busy || r?.state === 'running'} onClick={run}>
            {r?.state === 'running' ? <><span className="spinner" /> Running</> : 'Run discovery'}
          </button>
        )}>
          <dl className="kv" style={{ marginTop: 0 }}>
            <dt>Looks under</dt><dd className="mono">{view?.roots.length ? view.roots.join(', ') : 'nothing yet'}</dd>
            <dt>Certificate logs</dt>
            <dd>{view?.certificate_logs ? 'On: each domain is sent to public certificate logs' : 'Off (an admin setting): DNS only'}</dd>
            <dt>Last run</dt>
            <dd>{r ? <>{r.state === 'running' ? 'running since' : r.state === 'interrupted' ? 'interrupted, started' : 'finished'} {relTime(r.finished_at ?? r.started_at)}:
              {' '}{r.hosts} hosts, {r.new_hosts} new{r.checked ? `, ${r.checked} checked` : ''}</> : 'never'}</dd>
          </dl>
          {r && r.errors.length > 0 && (
            <details><summary className="muted" style={{ fontSize: 12.5, cursor: 'pointer' }}>{r.errors.length} lookup problems</summary>
              <ul className="mono" style={{ fontSize: 12, margin: '6px 0 0', paddingLeft: 16 }}>{r.errors.map((e) => <li key={e}>{e}</li>)}</ul>
            </details>
          )}
        </Card>
      </div></div>

      <Card title={`Hosts (${counts.all})`} pad={false} right={
        <span className="count">{counts.high} high · {counts.unscanned} never scanned{counts.ignored ? ` · ${counts.ignored} ignored` : ''}</span>
      }>
        <div className="toolbar" style={{ padding: '12px 16px 0' }}>
          <input type="text" placeholder="Search hosts" aria-label="Search hosts" value={q} onChange={(e) => setQ(e.target.value)}
            style={{ maxWidth: 260 }} />
          <div className="seg" role="group" aria-label="Exposure">
            {[['', 'All'], ['high', 'High'], ['medium', 'Medium'], ['low', 'Low']].map(([k, label]) => (
              <button key={k} type="button" className={band === k ? 'on' : ''} onClick={() => setBand(k)}>{label}</button>
            ))}
          </div>
          <label className="check"><input type="checkbox" checked={showIgnored} onChange={(e) => setShowIgnored(e.target.checked)} /> Show ignored</label>
          <div className="grow" />
          <button type="button" className="ghost sm" onClick={() => api.downloadDiscoveryCsv().catch((e) => setErr(errText(e)))}>CSV</button>
        </div>
        {!view ? <p className="muted" style={{ padding: 16 }}>Loading…</p> : shown.length === 0 ? (
          <div style={{ padding: 16 }}><Empty>{view.hosts.length ? 'No host matches.' : 'Nothing discovered yet. Add a domain and run discovery.'}</Empty></div>
        ) : (
          <div className="scroll-x">
            <table className="tbl disc-tbl">
              <thead><tr>
                <th>Host</th><th>Exposure</th><th>DNS</th><th>Home page</th><th>Seen</th><th>Last scanned</th><th />
              </tr></thead>
              <tbody>
                {shown.map((h) => (
                  <tr key={h.host} className={h.status === 'ignored' ? 'muted' : undefined}>
                    <td>
                      <span className="mono" style={{ whiteSpace: 'nowrap' }}>{h.host}</span>
                      {h.is_target && <span className="chip" style={{ marginLeft: 8 }}>target</span>}
                      {h.status === 'ignored' && <span className="chip" style={{ marginLeft: 8 }}>ignored</span>}
                    </td>
                    <td style={{ minWidth: 220 }}>
                      <button type="button" className="disc-score" aria-expanded={open === h.host}
                        onClick={() => setOpen(open === h.host ? null : h.host)}>
                        <span className="bl-track"><i style={{ width: `${h.score}%`, background: BAND_FILL[h.band] }} /></span>
                        <b className="mono" style={{ color: BAND_INK[h.band] }}>{h.score}</b>
                        <span className="mono muted" style={{ fontSize: 11 }}>{h.band}</span>
                      </button>
                      {open === h.host && (
                        <ul className="disc-reasons">{h.reasons.map((x) => <li key={x}>{x}</li>)}</ul>
                      )}
                    </td>
                    <td className="mono" style={{ fontSize: 12 }}>
                      {h.addresses.slice(0, 2).join(', ') || <span className="muted">no address</span>}
                      {h.cname.length > 0 && <div className="muted">→ {h.cname[h.cname.length - 1]}</div>}
                    </td>
                    <td style={{ fontSize: 12.5, maxWidth: 260 }}><Answer a={h.answer} /></td>
                    <td className="muted" style={{ fontSize: 12.5, whiteSpace: 'nowrap' }}>{relTime(h.last_seen)}</td>
                    <td className="muted" style={{ fontSize: 12.5, whiteSpace: 'nowrap' }}>{h.last_scanned ? relTime(h.last_scanned) : 'never'}</td>
                    <td style={{ whiteSpace: 'nowrap', textAlign: 'right' }}>
                      {canEdit && h.status !== 'ignored' && (
                        <>
                          <button type="button" className="ghost sm" onClick={() => scan(h)}>Scan</button>{' '}
                          <button type="button" className="ghost sm" onClick={() => setStatus(h, 'ignored')}>Ignore</button>
                        </>
                      )}
                      {canEdit && h.status === 'ignored' && (
                        <button type="button" className="ghost sm" onClick={() => setStatus(h, 'new')}>Restore</button>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
    </>
  )
}

/** What a host's home page showed, or why there is nothing to show. */
function Answer({ a }: { a: DiscoveredHost['answer'] }) {
  if (!a) {
    return <span className="muted" title="Only hosts already authorized for scanning are fetched">not fetched</span>
  }
  if (!a.answered) return <span className="muted" title={a.error || undefined}>no answer</span>
  const marks = [a.listing && 'directory listing', a.default_page && 'default page',
    a.sign_in_form && 'sign-in form', a.plain_http_only && 'HTTP only'].filter(Boolean) as string[]
  return (
    <>
      <span className="mono">{a.status}</span>{a.title ? <> · <span title={a.title}>{a.title.length > 40 ? `${a.title.slice(0, 40)}…` : a.title}</span></> : null}
      {(marks.length > 0 || a.server) && (
        <div className="muted" style={{ fontSize: 11.5 }}>{[...marks, a.server].filter(Boolean).join(' · ')}</div>
      )}
    </>
  )
}
