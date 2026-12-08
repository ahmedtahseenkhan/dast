import { Fragment, type KeyboardEvent, useCallback, useEffect, useId, useMemo, useState } from 'react'
import { Link, useNavigate, useParams } from 'react-router-dom'
import { api, hasRole } from '../api'
import type {
  ApiCoverage, ApiCoverageStatus, ApiDrift, ComplianceReport, ComplianceStandard, DiffRow, Finding,
  FixSnippet, StackTech,
  Scan, ScanDiff, ScanPrefill, ScanResult, SurfaceDiff, SurfaceDiffRow,
} from '../types'
import { TRIAGE_STATUSES } from '../types'
import { ExportMenu } from './ExportMenu'
import { PosturePanel } from './PosturePanel'
import {
  Card, ConfirmDialog, CopyButton, Empty, Icon, Notice, SEV_RANK, SeverityBadge, Site, StatusPill, fmtDuration, friendlyError,
} from '../ui'
import { etaText } from './SpeedFields'
import { SharePanel } from './SharePanel'
import { definitionLabel } from './Targets'
import { TicketControl, useTrackers } from './Tickets'
import type { Integration } from '../types'

const TERMINAL = new Set(['completed', 'failed', 'refused', 'stopped', 'cancelled'])

/** The HTTP status of the response that proved a finding, when the check recorded one. */
function httpStatus(f: Finding): number | null {
  const e = f.evidence || {}
  const v = e.status ?? e.status_code ?? e.response_status
  return typeof v === 'number' ? v : null
}

function cweUrl(cwe: string): string | null {
  const n = (cwe || '').toUpperCase().replace('CWE-', '').trim()
  return /^\d+$/.test(n) ? `https://cwe.mitre.org/data/definitions/${n}.html` : null
}
// Each phase owns a band of the bar rather than a single value. A scan spends
// nearly all its time in `crawling` and `testing`, so a one-value-per-phase bar
// parks on 45 and then 80 for minutes at a stretch and reads as a hang. Progress
// within a band is interpolated from the phase_done/phase_total the backend
// reports as it works.
const PHASE_BAND: Record<string, [number, number]> = {
  authenticating: [8, 15],
  crawling: [15, 45],
  testing: [45, 97],
}

export function phasePercent(r: { phase?: string; phase_done?: number; phase_total?: number } | null | undefined): number {
  const band = PHASE_BAND[r?.phase ?? '']
  if (!band) return 8 // queued, or a phase this build doesn't know about
  const [from, to] = band
  const total = r?.phase_total ?? 0
  const done = r?.phase_done ?? 0
  if (total <= 0) return from
  return from + (to - from) * Math.min(1, done / total)
}

/** A scan's settings as New Scan pre-fill values (secrets are never available). */
const scanPrefill = (scan: Scan): ScanPrefill => ({
  url: scan.seed_url, depth: scan.max_depth, pages: scan.max_pages,
  active: scan.active, dynamic: scan.dynamic, profile: scan.profile,
  authorized_by: scan.authorized_by, login: scan.login,
  workspace_id: scan.workspace_id, rate_limit_rps: scan.rate_limit_rps, exclude_paths: scan.exclude_paths,
  additional_origins: scan.additional_origins,
})

export function ScanDetail() {
  const { id = '' } = useParams()
  const nav = useNavigate()
  const [scan, setScan] = useState<Scan | null>(null)
  const [findings, setFindings] = useState<Finding[]>([])
  const [err, setErr] = useState<string | null>(null)
  // Failures of one-off actions (re-run, delete, cancel, downloads) show inline
  // instead of a browser alert() dialog.
  const [actionErr, setActionErr] = useState<string | null>(null)
  const fail = (e: unknown) => setActionErr(String(e instanceof Error ? e.message : e))
  const canOperate = hasRole('operator')
  const [sharing, setSharing] = useState(false)
  const [workspaceName, setWorkspaceName] = useState<string | null>(null)
  const [assetHost, setAssetHost] = useState<string | null>(null)

  const loadFindings = useCallback(async () => {
    try { setFindings(await api.getFindings(id)) } catch { /* ignore */ }
  }, [id])

  useEffect(() => {
    let stop = false
    let timer: number | undefined
    const tick = async () => {
      try {
        const s = await api.getScan(id)
        if (stop) return
        setScan(s)
        if (TERMINAL.has(s.status)) await loadFindings()
        else timer = window.setTimeout(tick, 1500)
      } catch (e) {
        if (!stop) setErr(String(e instanceof Error ? e.message : e))
      }
    }
    tick()
    return () => { stop = true; if (timer) window.clearTimeout(timer) }
  }, [id, loadFindings])

  const wsId = scan?.workspace_id ?? null
  const assetId = scan?.asset_id ?? null
  useEffect(() => {
    if (!wsId) { setWorkspaceName(null); return }
    let stop = false
    api.getWorkspace(wsId).then((w) => { if (!stop) setWorkspaceName(w.name) }).catch(() => { if (!stop) setWorkspaceName(null) })
    return () => { stop = true }
  }, [wsId])
  useEffect(() => {
    if (!assetId) { setAssetHost(null); return }
    let stop = false
    api.getAsset(assetId).then((a) => { if (!stop) setAssetHost(a.host) }).catch(() => { if (!stop) setAssetHost(null) })
    return () => { stop = true }
  }, [assetId])

  if (err) return <Notice error={err} />
  if (!scan) return <p className="muted"><span className="spinner" /> Loading…</p>

  const r = scan.result
  const running = !TERMINAL.has(scan.status)
  const sev = r?.findings_by_severity ?? {}

  return (
    <>
      <div className="page-head" style={{ display: 'flex', alignItems: 'flex-start', gap: 12 }}>
        <div style={{ flex: 1 }}>
          <h2 style={{ marginBottom: 6 }}><Site url={scan.seed_url} name={scan.target} /></h2>
          <p className="mono" style={{ fontSize: 13 }}>{scan.seed_url}</p>
          {scan.continues && (
            <p className="hint" style={{ marginTop: 2 }}>
              Continues <Link to={`/scans/${scan.continues}`}>a stopped scan</Link>: the inputs it did not reach, on
              the pages it found, with the same settings and login.
            </p>
          )}
          {scan.retest_of && (
            <p className="hint" style={{ marginTop: 2 }}>
              Retest of the open findings of <Link to={`/scans/${scan.retest_of}`}>an earlier scan</Link>:
              only their checks, pages and inputs, with that scan's settings and login.
            </p>
          )}
          {scan.incremental_of && (
            <p className="hint" style={{ marginTop: 2 }}>
              Changed pages only, compared with <Link to={`/scans/${scan.incremental_of}`}>an earlier scan</Link>:
              the whole site crawled and passively checked; only new or changed pages attacked.
            </p>
          )}
          {(scan.api_definition || scan.saved_target_id) && (
            <p className="hint" style={{ marginTop: 2 }}>
              {scan.api_definition && <>API definition: {definitionLabel(scan.api_definition)}
                {scan.api_definition.filename ? ` (${scan.api_definition.filename})` : ''}</>}
              {scan.api_definition && scan.saved_target_id && ' · '}
              {scan.saved_target_id && <Link to="/targets">from a saved target</Link>}
            </p>
          )}
          {(scan.workspace_id || scan.asset_id) && (
            <p style={{ fontSize: 12.5, marginTop: 6, display: 'flex', gap: 8, flexWrap: 'wrap' }}>
              {scan.workspace_id && (
                <Link to="/org" className="chip" title="Workspace">Workspace: {workspaceName ?? scan.workspace_id.slice(0, 8)}</Link>
              )}
              {scan.asset_id && (
                <Link to="/org?tab=assets" className="chip" title="Asset inventory entry">Asset: {assetHost ?? scan.asset_id.slice(0, 8)}</Link>
              )}
              {scan.rate_limit_rps != null && <span className="chip" title="Per-scan request-rate ceiling">{scan.rate_limit_rps} req/s</span>}
            </p>
          )}
        </div>
        <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
          {running
            ? <span className="pill running"><span className="spinner" style={{ marginRight: 6, verticalAlign: -2 }} />{r?.phase ?? scan.status}</span>
            : <StatusPill status={scan.status} />}
          {!running && <ExportMenu scanId={scan.id} onError={setActionErr} />}
          {!running && canOperate && (
            <>
              <button className="ghost sm" aria-expanded={sharing} aria-controls="share-panel"
                title="Create a read-only link to this report" onClick={() => setSharing(!sharing)}>
                <Icon.external /> Share
              </button>
              <button className="ghost sm" title="Open New Scan pre-filled with this config (add a login, tweak, re-run)"
                onClick={() => nav('/new', { state: { prefill: scanPrefill(scan) } })}>
                <Icon.scan /> Edit &amp; re-run
              </button>
              <button className="ghost sm" title="Run this exact scan again"
                onClick={() => api.rerunScan(id).then((n) => nav(`/scans/${n.id}`)).catch(fail)}>
                <Icon.rerun /> Re-run
              </button>
              {scan.status === 'stopped' && ((r?.inputs_untested?.length ?? 0) > 0
                || (r?.passes ?? []).some((p) => p.state !== 'done')) && (
                <button className="ghost sm" title="Test what this scan did not reach, with the same settings and login"
                  onClick={() => api.continueScan(id).then((n) => nav(`/scans/${n.id}`)).catch(fail)}>
                  <Icon.rerun /> Continue
                </button>
              )}
              {!scan.retest_of && !scan.continues && !scan.incremental_of
                && ['completed', 'stopped'].includes(scan.status)
                && (r?.pages_crawled ?? 0) > 0 && (
                <button className="ghost sm"
                  title="Crawl the whole site again but attack only pages that are new or whose inputs changed since this scan. Findings on unchanged pages are carried, not re-tested."
                  onClick={() => api.incrementalScan(id).then((n) => nav(`/scans/${n.id}`)).catch(fail)}>
                  <Icon.rerun /> Scan changed pages
                </button>
              )}
              {!scan.retest_of && (
                <button className="ghost sm"
                  title="Re-run only the checks of this scan's open findings, on their pages and inputs, to see which fixes held"
                  onClick={() => api.retestScan(id).then((n) => nav(`/scans/${n.id}`)).catch(fail)}>
                  <Icon.rerun /> Retest open findings
                </button>
              )}
              <button className="ghost sm" title="Delete this scan"
                onClick={() => { if (confirm('Delete this scan and its findings?')) api.deleteScan(id).then(() => nav('/scans')).catch(fail) }}>
                <Icon.trash /> Delete
              </button>
            </>
          )}
        </div>
      </div>

      {sharing && !running && canOperate && (
        <div id="share-panel" style={{ marginBottom: 16 }}><SharePanel scanId={scan.id} onClose={() => setSharing(false)} /></div>
      )}
      <Notice error={actionErr} />
      {scan.error && <Notice error={friendlyError(scan.error)} />}
      {/* Every way a scan can fall short (failed, stopped, lost its session, never
          reached the target), from the server's completeness rule — not stop_reason
          alone, which left a failed or logged-out scan with no warning at all. */}
      {!running && scan.completeness && !scan.completeness.complete && (
        <Notice error={`${scan.completeness.reason} Results are partial: no findings here does not mean none exist.`} />
      )}
      {!running && r?.note && <Notice error={r.note} />}
      {!running && canOperate && Boolean(scan.addable_origins?.length) && (
        <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap', margin: '12px 0 16px' }}>
          <button className="sm" onClick={() => nav('/new', { state: { prefill: {
            ...scanPrefill(scan), origins_from_block: true,
            additional_origins: [...new Set([...(scan.additional_origins ?? []), ...scan.addable_origins!])] } } })}>
            <Icon.scan /> {scan.addable_origins!.length === 1 ? 'Add this address' : 'Add these addresses'} &amp; re-run
          </button>
          <span className="mono" style={{ fontSize: 12.5, overflowWrap: 'anywhere' }}>{scan.addable_origins!.join(', ')}</span>
          <span className="hint" style={{ margin: 0 }}>Opens the form. Nothing is scanned until you confirm authorization.</span>
        </div>
      )}

      {running ? (
        <Card
          title="Progress"
          right={
            scan.status === 'cancelling' ? (
              <span className="muted" style={{ fontSize: 12 }}>
                <span className="spinner" style={{ marginRight: 6, verticalAlign: -2 }} />Cancelling…
              </span>
            ) : canOperate ? (
              <button
                className="ghost sm"
                onClick={() => api.cancelScan(id).then(setScan).catch(fail)}
              >
                <Icon.stop /> Cancel scan
              </button>
            ) : null
          }
        >
          <div className="progress-track">
            <div style={{ width: `${phasePercent(r)}%`, transition: 'width .4s ease' }} />
          </div>
          <p className="muted" style={{ marginTop: 10 }}>
            {r?.phase === 'authenticating' && 'Logging in…'}
            {r?.phase === 'crawling' && `Crawling the target for links, forms and inputs… ${r?.phase_done ?? 0} page${(r?.phase_done ?? 0) === 1 ? '' : 's'} so far`}
            {r?.phase === 'testing' && `Testing ${r?.injectable_inputs ?? ''} inputs across ${r?.pages_crawled ?? ''} pages… ${r?.phase_done ?? 0}/${r?.phase_total ?? '?'} checks done`}
            {r?.phase === 'testing' && etaText(r) && <><br />{etaText(r)}</>}
            {r?.phase === 'waiting' && `Waiting for its scan window (${r?.window ?? ''}): starts ${r?.not_before ? new Date(r.not_before).toLocaleString() : 'when it opens'}.`}
            {!r?.phase && 'Queued…'}
          </p>
        </Card>
      ) : (
        <div className="grid g-4" style={{ marginBottom: 16 }}>
          <Card pad={false}><div className="kpi"><div className="l">Findings</div><div className="n">{r?.findings ?? findings.length}</div></div></Card>
          <Card pad={false}><div className="kpi"><div className="l">Pages crawled</div><div className="n">{r?.pages_crawled ?? '—'}</div>
            <div className="hint">{r?.links_found != null ? `${r.links_found} link${r.links_found === 1 ? '' : 's'} found` : ''}{r?.requests_sent != null ? ` · ${r.requests_sent} requests` : ''}</div></div></Card>
          <Card pad={false}><div className="kpi"><div className="l">Inputs tested</div><div className="n">{inputsTested(r)}</div>
            <div className="hint">{r?.injectable_inputs != null ? `${r.injectable_inputs} found` : ''}</div></div></Card>
          <Card pad={false}><div className="kpi"><div className="l">Authenticated</div><div className="n">{r?.authenticated ? 'Yes' : 'No'}</div>
            <div className="hint">{fmtDuration(scan.started_at, scan.finished_at)} · {scan.dynamic ? 'JS rendering on' : 'JS rendering off'}</div>
            {r?.identities && r.identities.length > 0 && (
              <div className="hint" title="Other accounts the access-control checks compared with this one">
                Other accounts: {r.identities.map((i, k) => (
                  <Fragment key={i.label}>
                    {k > 0 && ', '}
                    <span style={i.signed_in ? undefined : { color: 'var(--high-ink)' }}
                      title={i.signed_in ? `${i.level}: signed in` : i.detail || 'could not sign in'}>
                      {i.label}{i.signed_in ? '' : ' (not signed in)'}
                    </span>
                  </Fragment>
                ))}
              </div>
            )}</div></Card>
        </div>
      )}

      {!running && <CoveragePanel scan={scan} />}
      {!running && scan.result?.incremental && <IncrementalPanel inc={scan.result.incremental} />}
      {!running && <RelatedHostsPanel scan={scan} />}

      {!running && (
        <>
          <PosturePanel scanId={scan.id} counts={sev} />

          <div style={{ height: 16 }} />
          <DiffPanel scanId={scan.id} retest={Boolean(scan.retest_of)} />
          <SurfaceDiffPanel scanId={scan.id} />

          <FindingsPanel findings={findings} onChange={loadFindings} canTriage={canOperate} />

          <div style={{ height: 16 }} />
          <CompliancePanel scanId={scan.id} />
        </>
      )}
    </>
  )
}

/** The target domain's other hosts, which this scan did not test. Says where the
 *  scan stopped: in a client engagement another vendor's critical finding was on
 *  a subdomain the report never named. Each can be scanned as its own
 *  target (it needs its own authorization; credentials are not carried over). */
function RelatedHostsPanel({ scan }: { scan: Scan }) {
  const nav = useNavigate()
  const canOperate = hasRole('operator')
  const [asking, setAsking] = useState(false)
  const [authBy, setAuthBy] = useState(scan.authorized_by ?? '')
  const [attested, setAttested] = useState(false)
  const [busy, setBusy] = useState(false)
  const [formErr, setFormErr] = useState<string | null>(null)
  const [results, setResults] = useState<{ host: string; id?: string; error?: string }[]>([])
  const rel = scan.result?.related_hosts
  if (!rel || (!rel.hosts.length && !rel.root)) return null
  // Hosts come from certificate logs and links: they serve HTTPS. Copying this
  // scan's scheme sent http:// targets that stopped at their own upgrade redirect.
  const proto = 'https:'
  const scanHost = (host: string) => nav('/new', { state: { prefill: {
    url: `${proto}//${host}/`, active: scan.active, profile: scan.profile,
    authorized_by: scan.authorized_by, workspace_id: scan.workspace_id,
  } } })
  /** One scan per listed host, through the same /quickscan call New scan makes (it
   *  records the authorization and starts the scan). This scan's settings carry over;
   *  its login does not — each host is a different application. */
  const scanAll = async () => {
    setBusy(true)
    const out: { host: string; id?: string; error?: string }[] = []
    for (const h of rel.hosts) {
      try {
        const started = await api.quickscan({
          target_url: `${proto}//${h.host}/`, authorized_by: authBy.trim(), confirm: true,
          max_depth: scan.max_depth ?? 2, max_pages: scan.max_pages ?? 50,
          active: scan.active ?? true, dynamic: scan.dynamic ?? false,
          profile: scan.profile || 'deep',
          ...(scan.workspace_id ? { workspace_id: scan.workspace_id } : {}),
          ...(scan.rate_limit_rps ? { rate_limit_rps: scan.rate_limit_rps } : {}),
        })
        out.push({ host: h.host, id: started.id })
      } catch (e) {
        out.push({ host: h.host, error: friendlyError(e instanceof Error ? e.message : String(e)) ?? 'refused' })
      }
      setResults([...out])
    }
    setBusy(false)
    setAsking(false)
  }
  const note = rel.lookup === 'off'
    ? 'Certificate-log lookup is switched off in Settings; only hosts the pages link to are listed.'
    : rel.lookup.startsWith('failed') || rel.lookup.startsWith('partial')
      ? `The certificate logs could not be fully read (${rel.lookup}); the list may be incomplete.`
      : 'From links on the scanned pages, public certificate logs and DNS. Only hosts that resolve today.'
  const n = rel.hosts.length
  return (
    <Card title={`Other hosts of ${rel.root || 'this site'} — not tested`}
      right={<span style={{ display: 'flex', gap: 10, alignItems: 'center' }}>
        <span className="muted" style={{ fontSize: 12 }}>{n + rel.more} found</span>
        {canOperate && n > 1 && (
          <button className="sm" onClick={() => { setAttested(false); setFormErr(null); setAsking(true) }} disabled={busy}>
            <Icon.scan /> Scan all {n}
          </button>
        )}
      </span>}>
      <p className="muted" style={{ margin: '0 0 10px', fontSize: 13 }}>
        This scan tested only its own target. Nothing on these hosts was tested. {note}
      </p>
      {results.length > 0 && (
        <div style={{ margin: '0 0 12px' }}>
          <Notice ok={`Started ${results.filter((r) => r.id).length} of ${results.length} scans.`} />
          <ul style={{ margin: '8px 0 0', paddingLeft: 18, fontSize: 13 }}>
            {results.map((r) => (
              <li key={r.host}>
                <span className="mono">{r.host}</span>{' — '}
                {r.id ? <Link to={`/scans/${r.id}`}>open scan</Link> : <span className="muted">not started: {r.error}</span>}
              </li>
            ))}
          </ul>
        </div>
      )}
      {rel.hosts.length === 0 ? <p className="muted" style={{ margin: 0 }}>No other live host found.</p> : (
        <table className="tbl rel-hosts">
          <thead><tr><th>Host</th><th>Found in</th><th>Addresses</th><th /></tr></thead>
          <tbody>
            {rel.hosts.map((h) => (
              <tr key={h.host}>
                <td className="mono rel-host">{h.host}</td>
                <td className="rel-src">{h.sources.join(', ')}</td>
                <td className="mono muted rel-addr" style={{ fontSize: 12 }}>{h.addresses.slice(0, 3).join(', ')}</td>
                <td className="rel-act" style={{ textAlign: 'right' }}>
                  <button className="ghost sm" onClick={() => scanHost(h.host)}><Icon.scan /> Scan this host</button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {rel.more > 0 && <p className="muted" style={{ margin: '8px 0 0', fontSize: 12 }}>…and {rel.more} more not listed.</p>}
      <ConfirmDialog open={asking} title={`Scan all ${n} hosts of ${rel.root || 'this site'}?`}
        confirmLabel={`Start ${n} scans`} busy={busy}
        error={formErr}
        onCancel={() => setAsking(false)}
        onConfirm={() => {
          if (!authBy.trim()) setFormErr('Enter who authorized the testing.')
          else if (!attested) setFormErr('Tick the box to confirm the owner authorized all these hosts.')
          else { setFormErr(null); void scanAll() }
        }}>
        <p style={{ marginTop: 0 }}>
          Each host gets its own scan with this scan's settings ({scan.active ? 'active' : 'passive'}, {scan.policy_name ?? scan.profile ?? 'Full scan'} policy).
          Logins are not carried over: each host is a different application.
        </p>
        <p className="mono" style={{ fontSize: 12.5, overflowWrap: 'anywhere' }}>{rel.hosts.map((h) => h.host).join(', ')}</p>
        <label style={{ display: 'block', margin: '10px 0 6px', fontSize: 13 }}>Authorized by
          <input value={authBy} onChange={(e) => setAuthBy(e.target.value)} placeholder="name or email of who authorized it"
            style={{ display: 'block', width: '100%', marginTop: 4 }} />
        </label>
        <label style={{ display: 'flex', gap: 8, alignItems: 'flex-start', fontSize: 13 }}>
          <input type="checkbox" checked={attested} onChange={(e) => setAttested(e.target.checked)} />
          <span>The owner of <b>all</b> these hosts has authorized me to test them. A subdomain can belong to another
            company (a hosting provider, a SaaS vendor); leave it out if you are not sure.</span>
        </label>
      </ConfirmDialog>
    </Card>
  )
}

/** What this scan could and could not test — and the one-click way to test more.
 *  A "1 page crawled" with no explanation reads as broken; the backend already
 *  knows why (an SPA without a browser, no credentials, an unreachable OAST
 *  collaborator, a WAF interstitial) and says so here. */
function CoveragePanel({ scan }: { scan: Scan }) {
  const nav = useNavigate()
  const r = scan.result
  const warnings = r?.coverage_warnings ?? []
  const prefill = (over: Record<string, unknown>) => ({ ...scanPrefill(scan), ...over })
  const rerunWith = (over: Record<string, unknown>) => nav('/new', { state: { prefill: prefill(over) } })

  const remedy = (w: string) => {
    const t = w.toLowerCase()
    if (t.startsWith('the target rate-limited the scanner')) {
      // Half the current ceiling (or a conservative 2 req/s when none was set).
      const lower = scan.rate_limit_rps ? Math.max(0.5, Math.round(scan.rate_limit_rps * 5) / 10) : 2
      return <button className="ghost sm" onClick={() => rerunWith({ rate_limit_rps: lower })}><Icon.rerun /> Lower rate limit &amp; re-run</button>
    }
    if (t.includes('javascript rendering') || t.includes('single-page application'))
      return <button className="ghost sm" onClick={() => rerunWith({ dynamic: true })}><Icon.rerun /> Enable JS rendering &amp; re-run</button>
    if (t.includes('no credentials'))
      return <button className="ghost sm" onClick={() => rerunWith({})}><Icon.scan /> Add credentials &amp; re-run</button>
    if (t.includes('passive scan only'))
      return <button className="ghost sm" onClick={() => rerunWith({ active: true })}><Icon.rerun /> Run active checks</button>
    if (t.includes('session was lost'))
      return <button className="ghost sm" onClick={() => rerunWith({})}><Icon.scan /> Re-run with fresh credentials</button>
    if (t.includes('out-of-band'))
      return <span className="hint">Server setting: DAST_OAST_BASE_URL</span>
    return null
  }
  const automated = warnings.filter((w) => !/manual/i.test(w))
  const manual = warnings.filter((w) => /manual/i.test(w))
  const policy = r?.policy
  const profileLine = [
    `${policy?.name ?? scan.policy_name ?? r?.profile ?? scan.profile ?? 'Full scan'} policy`
      + (policy && !policy.full ? ` (${policy.checks.length} of ${policy.catalog_size} checks)` : ''),
    `depth ${scan.max_depth ?? '—'}`,
    `up to ${scan.max_pages ?? '—'} pages`,
    scan.active ? 'active checks' : 'passive only',
    scan.dynamic ? 'JS rendering on' : 'JS rendering off',
    r?.speed ? `${r.speed.concurrency} at once, ${Math.round(r.speed.time_limit_seconds / 60)} min limit` : null,
  ].filter(Boolean).join(' · ')

  return (
    <>
      <Card title="Coverage" right={<span className="muted" style={{ fontSize: 12 }}>{profileLine}</span>}>
        {r?.waf_challenge && (
          <Notice error={`The target answered with a ${r.waf_challenge} bot-challenge page instead of the application. These results describe the WAF, not the target — allow-list the scanner at the WAF and re-run.`} />
        )}
        {automated.length === 0 && !r?.waf_challenge && (
          <p className="muted" style={{ margin: 0 }}>No configuration gaps — every automated check class ran.</p>
        )}
        {automated.length > 0 && (
          <ul style={{ margin: 0, paddingLeft: 0, listStyle: 'none', display: 'grid', gap: 10 }}>
            {automated.map((w) => (
              <li key={w} style={{ display: 'flex', gap: 12, alignItems: 'flex-start', flexWrap: 'wrap' }}>
                <span style={{ flex: '1 1 420px', fontSize: 13 }}>{w}</span>
                {remedy(w)}
              </li>
            ))}
          </ul>
        )}
        {policy && !policy.full && policy.excluded.length > 0 && (
          <details style={{ marginTop: 12 }}>
            <summary className="muted" style={{ cursor: 'pointer', fontSize: 13 }}>
              {policy.excluded.length} checks left out by the {policy.name} policy
            </summary>
            <p className="mono" style={{ fontSize: 12, lineHeight: 1.7, margin: '8px 0 0' }}>
              {policy.excluded.join(' · ')}
            </p>
          </details>
        )}
        <ApiDriftNote drift={r?.api_drift} />
        <ApiCoverageTable coverage={r?.api_coverage} />
        <ScanHealth scan={scan} />
        <DetectedStack stack={r?.stack} />
        {manual.length > 0 && (
          <details style={{ marginTop: 12 }}>
            <summary className="muted" style={{ cursor: 'pointer', fontSize: 12.5 }}>
              {manual.length} categor{manual.length === 1 ? 'y' : 'ies'} need a manual tester
            </summary>
            <ul style={{ margin: '8px 0 0', paddingLeft: 18, fontSize: 12.5 }} className="muted">
              {manual.map((w) => <li key={w}>{w}</li>)}
            </ul>
          </details>
        )}
      </Card>
      <div style={{ height: 16 }} />
    </>
  )
}

/** What the API's contract gained or lost since the last scan of this target.
 *
 *  The point is not novelty for its own sake: a previous scan that came back clean
 *  said nothing about routes that did not exist yet, and a new endpoint is exactly
 *  the one nobody has reviewed. */
function ApiDriftNote({ drift }: { drift?: ApiDrift | null }) {
  if (!drift || (!drift.added.length && !drift.removed.length)) return null
  return (
    <div className="notice" style={{ marginTop: 14 }}>
      <strong>The API definition changed since the last scan.</strong>
      {drift.added.length > 0 && (
        <div style={{ marginTop: 6 }}>
          <span className="chip warn">{drift.added.length} new</span>{' '}
          {drift.added.slice(0, 8).map((op) => <code key={op} style={{ marginRight: 8 }}>{op}</code>)}
          {drift.added.length > 8 && <span className="muted">…</span>}
          <div className="muted" style={{ fontSize: 12.5, marginTop: 4 }}>
            Earlier scans say nothing about these routes.
          </div>
        </div>
      )}
      {drift.removed.length > 0 && (
        <div style={{ marginTop: 6 }}>
          <span className="chip">{drift.removed.length} gone</span>{' '}
          {drift.removed.slice(0, 8).map((op) => <code key={op} style={{ marginRight: 8 }}>{op}</code>)}
          {drift.removed.length > 8 && <span className="muted">…</span>}
          <div className="muted" style={{ fontSize: 12.5, marginTop: 4 }}>
            No longer declared. Findings about them from earlier scans may be stale —
            or the endpoint is still deployed and merely undocumented.
          </div>
        </div>
      )}
    </div>
  )
}

const COVERAGE_MEANING: Record<ApiCoverageStatus, string> = {
  tested: 'Reached and testable — findings here are meaningful.',
  needs_credentials: 'Refused the scanner (401/403). Nothing here was tested — check the credentials.',
  not_found: 'Not found (404). Not deployed at this base URL, or the base URL is wrong.',
  rejected: 'Rejected the request its own definition describes. Payloads sent here were graded by the validator, not the application.',
  server_error: 'Failed with a server error on its own documented request. Later probes hit the same broken handler.',
  unreachable: 'Could not be reached at all.',
  refused: 'Answered by a rate limiter, the CDN\'s error page, a bot challenge or a WAF — not the API — even after a retry. Nothing here was tested.',
  not_baselined: 'A write operation — not sent, because confirming it would change real data. Its inputs were still fuzzed.',
}

const COVERAGE_TONE: Record<ApiCoverageStatus, string> = {
  tested: 'ok', needs_credentials: 'warn', not_found: 'warn', rejected: 'warn',
  server_error: 'warn', unreachable: 'warn', refused: 'warn', not_baselined: '',
}

/** Which declared endpoints the scan actually reached.
 *
 *  Without this, an API scan's "no findings" is unreadable: an endpoint that
 *  rejected our sample request with 422 produces exactly the same empty result as
 *  one that was tested thoroughly and is sound. The table is the difference between
 *  a clean bill of health and a list of things nobody looked at. */
/** The technologies the scan detected — what the per-finding fixes are written for.
 *  Implied entries (PHP under WordPress) are left out; the evidence is one click away. */
function DetectedStack({ stack }: { stack?: StackTech[] }) {
  const seen = (stack ?? []).filter((t) => t.evidence.some((e) => !e.startsWith('implied by')))
  if (seen.length === 0) return null
  return (
    <div style={{ marginTop: 12, fontSize: 13 }}>
      <span className="muted">Technology detected: </span>
      {seen.map((t) => <span key={t.tech} className="chip" style={{ marginRight: 6 }}>{t.label}</span>)}
      <details style={{ marginTop: 6 }}>
        <summary className="muted" style={{ fontSize: 12, cursor: 'pointer' }}>How was this detected?</summary>
        <ul style={{ margin: '6px 0 0', paddingLeft: 18, fontSize: 12 }}>
          {seen.map((t) => (
            <li key={t.tech}><b>{t.label}</b> <span className="muted">— {t.evidence.join('; ')}</span></li>
          ))}
        </ul>
      </details>
    </div>
  )
}

/** Fix snippets for the stack the scan detected, each saying where it goes and what
 *  the technology was detected from. Written from rules, not generated. */
function StackFixes({ fixes }: { fixes?: FixSnippet[] }) {
  if (!fixes || fixes.length === 0) return null
  return (
    <div style={{ marginTop: 12 }}>
      <div className="section-label">Fix for this stack</div>
      {fixes.map((x) => (
        <div key={`${x.tech}-${x.where}`} style={{ marginTop: 8 }}>
          <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap', fontSize: 12.5 }}>
            <b>{x.label}</b>
            <span className="muted">{x.where}</span>
            {x.because && <span className="muted" style={{ fontSize: 11.5 }}>· detected from {x.because}</span>}
            <span style={{ marginLeft: 'auto' }}><CopyButton text={x.code} /></span>
          </div>
          <pre className="code" style={{ marginTop: 4 }}>{x.code}</pre>
          {x.note && <p className="hint" style={{ marginTop: 4 }}>{x.note}</p>}
        </div>
      ))}
    </div>
  )
}

function ApiCoverageTable({ coverage }: { coverage?: ApiCoverage | null }) {
  const [open, setOpen] = useState(false)
  if (!coverage || coverage.total === 0) return null
  const untested = coverage.endpoints.filter(
    (e) => e.status !== 'tested' && e.status !== 'not_baselined')
  const pct = Math.round((coverage.tested / coverage.total) * 100)

  return (
    <div style={{ marginTop: 14 }}>
      <div style={{ display: 'flex', gap: 10, alignItems: 'center', flexWrap: 'wrap' }}>
        <strong style={{ fontSize: 13 }}>API endpoints reached</strong>
        <span className={`chip ${untested.length ? 'warn' : 'ok'}`}>
          {coverage.tested} / {coverage.total} ({pct}%)
        </span>
        <button className="ghost sm" onClick={() => setOpen((v) => !v)}>
          {open ? 'Hide' : 'Show'} per-endpoint detail
        </button>
      </div>
      {untested.length > 0 && (
        <p className="hint" style={{ marginTop: 6 }}>
          {untested.length} endpoint{untested.length === 1 ? '' : 's'} could not be
          tested. For those, the absence of findings means nothing was checked.
        </p>
      )}
      {open && (
        <table className="tbl" style={{ marginTop: 10 }}>
          <thead>
            <tr>
              <th style={{ width: 80 }}>Method</th>
              <th>Path</th>
              <th style={{ width: 70 }}>Code</th>
              <th>Result</th>
            </tr>
          </thead>
          <tbody>
            {coverage.endpoints.map((e) => (
              <tr key={e.operation}>
                <td><span className="badge sev-info">{e.method}</span></td>
                <td><code>{e.path}</code></td>
                <td className="muted">{e.status_code ?? '—'}</td>
                <td style={{ fontSize: 12.5 }}>
                  <span className={`chip ${COVERAGE_TONE[e.status] ?? ''}`}>
                    {e.status.replace(/_/g, ' ')}
                  </span>
                  <div className="muted" style={{ marginTop: 4 }}>
                    {COVERAGE_MEANING[e.status]}
                  </div>
                  {e.detail && (
                    <div style={{ marginTop: 4, fontFamily: 'var(--font-mono)', fontSize: 11.5 }}>
                      {e.detail}
                    </div>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  )
}

/** OAST reachability, rate limiting and re-verification: facts about how the scan
 *  ran that change how far its "nothing found" can be trusted. */
function ScanHealth({ scan }: { scan: Scan }) {
  const r = scan.result
  const oast = r?.oast
  const backoff = r?.backoff_events ?? {}
  const limited = [...new Set([...(r?.rate_limited_hosts ?? []), ...Object.keys(backoff)])]
  const rv = r?.reverified
  if (!oast && limited.length === 0 && !rv) return null

  let oastLine: string | null = null
  if (oast) {
    if (!oast.configured) oastLine = 'Off: no out-of-band collaborator is configured (DAST_OAST_BASE_URL), so blind SSRF / injection callbacks cannot be detected.'
    else if (!oast.reachable_by_target) oastLine = `Configured${oast.base_url_host ? ` at ${oast.base_url_host}` : ''}, but not reachable from the target, so blind callbacks cannot arrive.`
    else oastLine = `Enabled and reachable by the target${oast.base_url_host ? ` (${oast.base_url_host})` : ''}.`
  }
  return (
    <dl className="kv" style={{ marginBottom: 0, borderTop: '1px solid var(--line-2)', paddingTop: 12, marginTop: 12 }}>
      {oastLine && (
        <>
          <dt>Out-of-band (OAST)</dt>
          <dd>
            <span className={`chip ${oast?.configured && oast.reachable_by_target ? 'ok' : 'warn'}`} style={{ marginRight: 8 }}>
              {oast?.configured && oast.reachable_by_target ? 'on' : 'off'}
            </span>
            {oastLine}
          </dd>
        </>
      )}
      {limited.length > 0 && (
        <>
          <dt>Rate limited</dt>
          <dd>
            <span style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
              {limited.map((h) => (
                <span key={h} className="chip mono" title="The target answered 429/503 and the scanner slowed down">
                  {h}{backoff[h] ? ` · backed off ${backoff[h]}×` : ''}
                </span>
              ))}
            </span>
            <span className="hint" style={{ display: 'block' }}>Slowed-down hosts may have been tested less deeply within the time budget.</span>
          </dd>
        </>
      )}
      {rv && (
        <>
          <dt>Re-verification</dt>
          <dd>{rv.confirmed} of {rv.attempted} high/critical finding{rv.attempted === 1 ? '' : 's'} re-verified</dd>
        </>
      )}
    </dl>
  )
}

const DIFF_GROUPS: { key: 'regressed' | 'new' | 'severity_increased' | 'fixed' | 'not_retested'; label: string; hint: string }[] = [
  { key: 'regressed', label: 'Regressed', hint: 'was fixed, or seen in an earlier scan, and is back' },
  { key: 'new', label: 'New', hint: 'first time seen on this target' },
  { key: 'severity_increased', label: 'Severity up', hint: 'present before, now rated higher' },
  { key: 'fixed', label: 'Fixed', hint: 'in the previous scan, not in this one' },
  { key: 'not_retested', label: 'Not re-tested', hint: 'in the previous scan; this scan did not finish, tested less, or never reached it, so it never checked' },
]

/** This scan against the previous scan of the same target: what changed. Hidden
 *  entirely for a first scan, where there is nothing to compare against. */
function DiffPanel({ scanId, retest = false }: { scanId: string; retest?: boolean }) {
  const [diff, setDiff] = useState<ScanDiff | null>(null)
  const [err, setErr] = useState<string | null>(null)
  const [open, setOpen] = useState<string | null>(null)

  useEffect(() => {
    let stop = false
    api.getDiff(scanId)
      .then((d) => { if (!stop) setDiff(d) })
      .catch((e) => { if (!stop) setErr(String(e instanceof Error ? e.message : e)) })
    return () => { stop = true }
  }, [scanId])

  if (err) return <><Notice error={`Comparison unavailable: ${err}`} /><div style={{ height: 16 }} /></>
  if (!diff || !diff.has_baseline) return null

  const s = diff.summary
  // Not re-tested is a change in what is known: never "No change" (report-claims R34).
  const changed = s.new + s.regressed + s.fixed + s.severity_increased + (s.not_retested ?? 0)
  const coverage = [...new Set([...(diff.not_comparable ?? []), ...(diff.coverage_collapsed ?? [])])]
  return (
    <>
      <Card title={retest ? 'Retest results' : 'Since last scan'} right={
        <span style={{ display: 'flex', gap: 10, alignItems: 'center', flexWrap: 'wrap' }}>
          {diff.baseline_scan_id && (
            <Link to={`/scans/${diff.baseline_scan_id}`} className="muted" style={{ fontSize: 12 }}>
              {retest ? 'Compared with the scan it retested →' : 'Compared with previous scan →'}
            </Link>
          )}
          <button className="ghost sm" title="Open the scan-to-scan comparison as a report"
            onClick={() => api.openDiffHtml(scanId, diff.baseline_scan_id ?? undefined).catch((e) => setErr(String(e instanceof Error ? e.message : e)))}>
            <Icon.external /> Diff (HTML)
          </button>
        </span>
      }>
        {changed === 0 ? (
          <p className="muted" style={{ margin: 0 }}>No change: the same {s.unchanged} finding{s.unchanged === 1 ? '' : 's'} as the previous scan.</p>
        ) : (
          <>
            <div className="grid g-4">
              {DIFF_GROUPS.map((g) => (
                <button key={g.key} type="button" className={`ghost ${open === g.key ? 'on' : ''}`}
                  aria-expanded={open === g.key} disabled={s[g.key] === 0}
                  onClick={() => setOpen(open === g.key ? null : g.key)}
                  style={{ display: 'block', textAlign: 'left', padding: '10px 12px', height: 'auto' }}
                  title={g.hint}>
                  <div className="muted" style={{ fontSize: 11.5, fontWeight: 600, textTransform: 'uppercase' }}>{g.label}</div>
                  <div style={{ fontSize: 22, fontWeight: 700 }}>{s[g.key]}</div>
                </button>
              ))}
            </div>
            <p className="hint" style={{ marginTop: 8 }}>{s.unchanged} unchanged.</p>
            {coverage.length > 0 && (
              <p className="hint" style={{ marginTop: 4 }}>
                This scan tested less than the previous one: {coverage.join('; ')}.
              </p>
            )}
            {open && (
              <ul style={{ listStyle: 'none', padding: 0, margin: '10px 0 0', display: 'grid', gap: 6 }}>
                {(diff[open as (typeof DIFF_GROUPS)[number]['key']] as DiffRow[]).map((row) => (
                  <li key={`${row.fingerprint}|${row.param ?? ''}`} style={{ display: 'flex', gap: 10, alignItems: 'center', flexWrap: 'wrap' }}>
                    <SeverityBadge severity={row.severity} />
                    {row.previous_severity && <span className="muted" style={{ fontSize: 12 }}>was {row.previous_severity}</span>}
                    <span style={{ fontWeight: 600 }}>{row.title}</span>
                    <span className="muted mono" style={{ fontSize: 12 }}>{row.target_url.replace(/^https?:\/\//, '')}{row.param ? ` · ${row.param}` : ''}</span>
                  </li>
                ))}
              </ul>
            )}
          </>
        )}
      </Card>
      <div style={{ height: 16 }} />
    </>
  )
}

/** How the reachable attack surface (endpoints + injectable inputs) changed since
 *  the baseline scan. Rendered only when there is a baseline; collapsed by default
 *  so it sits quietly beneath the finding diff. Added endpoints are marked "+" and
 *  removed ones "−" so the change never rides on colour alone. */
function SurfaceDiffPanel({ scanId }: { scanId: string }) {
  const [diff, setDiff] = useState<SurfaceDiff | null>(null)
  const [err, setErr] = useState<string | null>(null)
  const [open, setOpen] = useState<'added' | 'removed' | null>(null)

  useEffect(() => {
    let stop = false
    api.surfaceDiff(scanId)
      .then((d) => { if (!stop) setDiff(d) })
      .catch((e) => { if (!stop) setErr(String(e instanceof Error ? e.message : e)) })
    return () => { stop = true }
  }, [scanId])

  if (err) return <><Notice error={`Surface comparison unavailable: ${err}`} /><div style={{ height: 16 }} /></>
  // No baseline to compare against, or nothing changed: stay out of the way.
  if (!diff || diff.baseline_scan_id === null) return null
  const s = diff.summary
  if (s.added === 0 && s.removed === 0) return null

  const rows = open ? diff[open] : []
  const where = (r: SurfaceDiffRow) =>
    `${r.url_template.replace(/^https?:\/\//, '')}${r.param ? ` · ${r.param}${r.location ? ` (${r.location})` : ''}` : ''}`

  return (
    <>
      <Card title="Surface changes" right={
        <button className="ghost sm" title="Open the reachable-surface comparison as a report"
          onClick={() => api.openSurfaceDiffHtml(scanId, diff.baseline_scan_id ?? undefined).catch((e) => setErr(String(e instanceof Error ? e.message : e)))}>
          <Icon.external /> Surface diff (HTML)
        </button>
      }>
        <p className="hint" style={{ marginTop: 0 }}>
          Endpoints and inputs the crawler reached this time versus the previous scan. {s.unchanged} unchanged.
        </p>
        <div className="grid g-2">
          <button type="button" className={`ghost ${open === 'added' ? 'on' : ''}`} aria-expanded={open === 'added'}
            disabled={s.added === 0} onClick={() => setOpen(open === 'added' ? null : 'added')}
            style={{ display: 'block', textAlign: 'left', padding: '10px 12px', height: 'auto' }}
            title="Reachable now, not in the previous scan">
            <div style={{ fontSize: 11.5, fontWeight: 600, textTransform: 'uppercase', color: 'var(--high)' }}>
              <span aria-hidden="true">+</span> Added
            </div>
            <div style={{ fontSize: 22, fontWeight: 700 }}>{s.added}</div>
          </button>
          <button type="button" className={`ghost ${open === 'removed' ? 'on' : ''}`} aria-expanded={open === 'removed'}
            disabled={s.removed === 0} onClick={() => setOpen(open === 'removed' ? null : 'removed')}
            style={{ display: 'block', textAlign: 'left', padding: '10px 12px', height: 'auto' }}
            title="In the previous scan, not reachable now">
            <div style={{ fontSize: 11.5, fontWeight: 600, textTransform: 'uppercase', color: 'var(--ok)' }}>
              <span aria-hidden="true">−</span> Removed
            </div>
            <div style={{ fontSize: 22, fontWeight: 700 }}>{s.removed}</div>
          </button>
        </div>
        {open && (
          <ul style={{ listStyle: 'none', padding: 0, margin: '10px 0 0', display: 'grid', gap: 6 }}>
            {rows.map((r, i) => (
              <li key={`${open}|${r.method}|${r.url_template}|${r.param ?? ''}|${i}`}
                style={{ display: 'flex', gap: 10, alignItems: 'center', flexWrap: 'wrap' }}>
                <span className="chip" aria-label={open === 'added' ? 'added' : 'removed'}
                  style={{ color: open === 'added' ? 'var(--high)' : 'var(--ok)', fontWeight: 700 }}>
                  <span aria-hidden="true">{open === 'added' ? '+' : '−'}</span> {open}
                </span>
                <span className="chip mono">{r.method}</span>
                <span className="mono" style={{ fontSize: 12 }}>{where(r)}</span>
              </li>
            ))}
          </ul>
        )}
      </Card>
      <div style={{ height: 16 }} />
    </>
  )
}

function CompliancePanel({ scanId }: { scanId: string }) {
  const [report, setReport] = useState<ComplianceReport | null>(null)
  const [err, setErr] = useState<string | null>(null)
  const [loading, setLoading] = useState(false)

  const load = useCallback(async () => {
    setLoading(true)
    setErr(null)
    try {
      setReport(await api.getCompliance(scanId))
    } catch (e) {
      setErr(String(e instanceof Error ? e.message : e))
    } finally {
      setLoading(false)
    }
  }, [scanId])

  useEffect(() => {
    load()
  }, [load])

  return (
    <Card
      title="Compliance"
      right={
        report && (
          <span style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
            <button
              className="ghost sm"
              title="Download the control mapping as CSV"
              onClick={() => { setErr(null); api.downloadComplianceCsv(scanId).catch((e) => setErr(String(e instanceof Error ? e.message : e))) }}
            >
              <Icon.download /> CSV
            </button>
            <button
              className="ghost sm"
              title="Download the compliance report as PDF"
              onClick={() => { setErr(null); api.downloadCompliancePdf(scanId).catch((e) => setErr(String(e instanceof Error ? e.message : e))) }}
            >
              <Icon.download /> PDF
            </button>
            <button
              className="ghost sm"
              title="Open the full compliance report (control-mapped, with attestation)"
              onClick={() => api.openComplianceHtml(scanId).catch((e) => setErr(String(e instanceof Error ? e.message : e)))}
            >
              <Icon.external /> Full report
            </button>
          </span>
        )
      }
    >
      {loading && <p className="muted"><span className="spinner" /> Loading…</p>}
      {err && <Notice error={err} />}
      {report && (
        <>
          <p className="muted" style={{ fontSize: 12.5, marginTop: 0 }}>{report.disclaimer}</p>
          <div className="grid g-3" style={{ marginTop: 12 }}>
            {report.standards.map((s) => <StandardTile key={s.key} s={s} />)}
          </div>
        </>
      )}
    </Card>
  )
}

function StandardTile({ s }: { s: ComplianceStandard }) {
  const gaps = s.summary.gaps
  const toConfirm = s.summary.to_confirm ?? 0
  return (
    <div className="card" style={{ padding: 14 }}>
      <div style={{ display: 'flex', alignItems: 'baseline', gap: 8 }}>
        <b style={{ fontSize: 13.5 }}>{s.name}</b>
        <span className="grow" style={{ flex: 1 }} />
        <span className={`pill ${gaps ? 'running' : ''}`} style={{ fontSize: 11 }}>
          {gaps ? `${gaps} gap${gaps > 1 ? 's' : ''}` : toConfirm ? `${toConfirm} to confirm` : 'no issues'}
        </span>
      </div>
      <div className="muted" style={{ fontSize: 12, marginTop: 8 }}>
        {s.summary.no_issues}/{s.summary.controls} controls clean
        {toConfirm > 0 && ` · ${toConfirm} to confirm (inferred findings only)`}
        {s.summary.unmapped_findings > 0 && ` · ${s.summary.unmapped_findings} outside scope`}
      </div>
      {gaps > 0 && (
        <ul style={{ margin: '8px 0 0', paddingLeft: 16, fontSize: 12 }}>
          {s.controls
            .filter((c) => c.status === 'gap')
            .slice(0, 4)
            .map((c) => (
              <li key={c.id}>
                <code style={{ fontSize: 11 }}>{c.id}</code> {c.title}
              </li>
            ))}
        </ul>
      )}
    </div>
  )
}

/** Similar findings (same check and title) shown as one expandable group. */
interface FindingGroup { key: string; members: Finding[]; worst: Finding['severity'] }

function groupFindings(sorted: Finding[]): FindingGroup[] {
  const byKey = new Map<string, FindingGroup>()
  for (const f of sorted) {
    const key = `${f.check_id}\u0000${f.title}`
    const g = byKey.get(key)
    if (g) {
      g.members.push(f)
      if (SEV_RANK[f.severity] < SEV_RANK[g.worst]) g.worst = f.severity
    } else {
      byKey.set(key, { key, members: [f], worst: f.severity })
    }
  }
  return [...byKey.values()].sort(
    (a, b) => (SEV_RANK[a.worst] - SEV_RANK[b.worst]) || (b.members.length - a.members.length),
  )
}

/** Distinct locations of a group: hosts when they differ, otherwise paths. */
function summariseLocations(members: Finding[]): string {
  const parsed = members.map((f) => {
    try { const u = new URL(f.target_url); return { host: u.host, path: u.pathname || '/' } }
    catch { return { host: '', path: f.target_url } }
  })
  const hosts = [...new Set(parsed.map((p) => p.host).filter(Boolean))]
  const values = hosts.length > 1 ? hosts : [...new Set(parsed.map((p) => p.path))]
  const head = values.slice(0, 3).join(', ')
  return values.length > 3 ? `${head} +${values.length - 3} more` : head
}

function findingKey(f: Finding, i: number): string {
  // fingerprint alone repeats across instances of one issue; param and
  // position keep keys unique so expand state stays on the right row.
  return `${f.fingerprint}|${f.target_url}|${f.param ?? ''}|${i}`
}

function FindingsPanel({ findings, onChange, canTriage }: {
  findings: Finding[]; onChange: () => void; canTriage: boolean
}) {
  const [q, setQ] = useState('')
  const [sevFilter, setSevFilter] = useState('all')
  const [grouped, setGrouped] = useState(true)
  const trackers = useTrackers()

  const shown = useMemo(() => {
    return findings
      .filter((f) => sevFilter === 'all' || f.severity === sevFilter)
      .filter((f) => {
        if (!q.trim()) return true
        const s = q.toLowerCase()
        return (f.title + f.target_url + f.check_id + (f.param || '')).toLowerCase().includes(s)
      })
      .sort((a, b) => (SEV_RANK[a.severity] - SEV_RANK[b.severity]) || b.confidence - a.confidence)
  }, [findings, q, sevFilter])

  const groups = useMemo(() => groupFindings(shown), [shown])

  const row = (f: Finding, key: string) => (
    <FindingRow key={key} f={f} onChange={onChange} canTriage={canTriage} trackers={trackers} />
  )

  return (
    <Card title={`Findings (${findings.length})`} pad={false}>
      <div style={{ padding: '12px 14px', borderBottom: '1px solid var(--line-2)', display: 'flex', gap: 10, flexWrap: 'wrap', alignItems: 'center' }}>
        <input type="text" placeholder="Search findings…" aria-label="Search findings" value={q} onChange={(e) => setQ(e.target.value)}
          style={{ flex: 1, minWidth: 180 }} />
        <div className="seg" role="group" aria-label="Group similar findings">
          <button type="button" className={grouped ? 'on' : ''} aria-pressed={grouped} onClick={() => setGrouped(true)}
            title="Collapse findings with the same check and title into one row">Group similar</button>
          <button type="button" className={grouped ? '' : 'on'} aria-pressed={!grouped} onClick={() => setGrouped(false)}>Show all</button>
        </div>
        <div className="seg">
          {['all', 'critical', 'high', 'medium', 'low'].map((s) => (
            <button key={s} className={sevFilter === s ? 'on' : ''} onClick={() => setSevFilter(s)}>{s}</button>
          ))}
        </div>
      </div>
      <div style={{ padding: 14 }}>
        {shown.length === 0
          ? <Empty>No findings match.</Empty>
          : grouped
            ? groups.map((g) => g.members.length === 1
              ? row(g.members[0], `single|${g.key}|${findingKey(g.members[0], 0)}`)
              : <FindingGroupRow key={`group|${g.key}`} group={g} renderRow={row} />)
            : shown.map((f, i) => row(f, findingKey(f, i)))}
      </div>
    </Card>
  )
}

function FindingGroupRow({ group, renderRow }: {
  group: FindingGroup; renderRow: (f: Finding, key: string) => JSX.Element
}) {
  const [open, setOpen] = useState(false)
  const first = group.members[0]
  // useId, not the fingerprint: members of a group can share a fingerprint and param.
  const bodyId = `finding-group${useId()}`
  const locations = summariseLocations(group.members)
  return (
    <div className={`finding ${group.worst}`}>
      <button type="button" className="finding-h" aria-expanded={open} aria-controls={bodyId}
        onClick={() => setOpen((o) => !o)}>
        <span aria-hidden="true" style={{ width: 12, color: 'var(--ink-3)' }}>{open ? '−' : '+'}</span>
        <SeverityBadge severity={group.worst} />
        <span className="t">{first.title}</span>
        <span className="chip">{group.members.length} locations</span>
        <span className="locs" title={locations}>{locations}</span>
        <span className="grow" />
        <code style={{ fontSize: 12 }}>{first.check_id}</code>
      </button>
      {open && (
        <div className="finding-group-b" id={bodyId}>
          {group.members.map((f, i) => renderRow(f, `${group.key}|${findingKey(f, i)}`))}
        </div>
      )}
    </div>
  )
}

/** Statuses that record a risk decision: an audit trail needs the reason. */
const NEEDS_NOTE = new Set(['false_positive', 'accepted_risk'])

function FindingRow({ f, onChange, canTriage, trackers }: {
  f: Finding; onChange: () => void; canTriage: boolean; trackers: Integration[]
}) {
  const [open, setOpen] = useState(false)
  const [busy, setBusy] = useState<string | null>(null)
  const [err, setErr] = useState<string | null>(null)
  const [pending, setPending] = useState<string | null>(null) // status awaiting a note
  const [note, setNote] = useState('')
  const [retestMsg, setRetestMsg] = useState<string | null>(null)
  const [regressed, setRegressed] = useState(false)
  const [assignee, setAssignee] = useState(f.assignee ?? '')
  const [savedAssignee, setSavedAssignee] = useState(f.assignee ?? '')
  // Follow the server's value after a reload, unless the user has unsaved edits.
  const serverAssignee = f.assignee ?? ''
  const [lastServerAssignee, setLastServerAssignee] = useState(serverAssignee)
  if (serverAssignee !== lastServerAssignee) {
    // Render-time sync (React's documented pattern for derived state).
    setLastServerAssignee(serverAssignee)
    if (assignee === savedAssignee) setAssignee(serverAssignee)
    setSavedAssignee(serverAssignee)
  }
  const [assigneeMsg, setAssigneeMsg] = useState<string | null>(null)
  const bodyId = `finding-body${useId()}`

  const run = async (kind: string, fn: () => Promise<unknown>) => {
    setBusy(kind); setErr(null)
    try { await fn(); onChange() }
    catch (e) { setErr(String(e instanceof Error ? e.message : e)) }
    finally { setBusy(null) }
  }
  const retest = () => run('retest', async () => {
    const r = await api.retest(f.fingerprint)
    setRegressed(Boolean(r.regressed))
    setRetestMsg(
      !r.retested ? `Retest not run: ${r.reason ?? 'unavailable'}`
        : r.still_present ? 'Retest: still present.' : 'Retest: no longer observed.',
    )
  })
  const triage = (status: string) => {
    if (NEEDS_NOTE.has(status)) { setPending(status); setNote(''); return }
    run('triage', () => api.setTriage(f.fingerprint, status))
  }
  const confirmNote = () => {
    if (!pending || !note.trim()) return
    const status = pending
    run('triage', () => api.setTriage(f.fingerprint, status, note.trim())).then(() => setPending(null))
  }
  // The bulk endpoint keeps the current status and note, so changing the owner never
  // trips the "note required" rule for a false positive / accepted risk.
  const saveAssignee = () => run('assignee', async () => {
    setAssigneeMsg(null)
    const value = assignee.trim()
    await api.bulkTriage({ fingerprints: [f.fingerprint], assignee: value })
    setSavedAssignee(value)
    setAssigneeMsg(value ? `Assigned to ${value}.` : 'Assignee cleared.')
  })

  const status = httpStatus(f)
  const cwe = cweUrl(f.cwe)
  const score = f.cvss_score ?? 0

  return (
    <div className={`finding ${f.severity}`}>
      <div className="finding-h" role="button" tabIndex={0} aria-expanded={open} aria-controls={bodyId}
        onClick={() => setOpen((o) => !o)}
        onKeyDown={(e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); setOpen((o) => !o) } }}>
        <SeverityBadge severity={f.severity} />
        <span className="t">{f.title}</span>
        <span className="grow" />
        {status != null && (
          <span className="chip" title="HTTP status of the response that produced this finding">HTTP {status}</span>
        )}
        {score > 0 && <span className="chip" title={f.cvss_vector || 'CVSS v3.1 base score'}>CVSS {score.toFixed(1)}</span>}
        {cwe
          ? <a href={cwe} target="_blank" rel="noreferrer" onClick={(e) => e.stopPropagation()}><code style={{ fontSize: 12 }}>{f.cwe}</code></a>
          : <code style={{ fontSize: 12 }}>{f.cwe}</code>}
        {f.param && <span className="chip">{f.param}</span>}
      </div>
      {open && (
        <div className="finding-b" id={bodyId} onClick={(e) => e.stopPropagation()}>
          <dl className="kv">
            <dt>Location</dt><dd className="mono">{f.method} {f.target_url}{f.param ? `  ·  ${f.param} (${f.location})` : ''}</dd>
            <dt>Confidence</dt><dd>{(f.confidence * 100).toFixed(0)}%{f.owasp ? `  ·  ${f.owasp}` : ''}</dd>
            {score > 0 && <><dt>CVSS v3.1</dt><dd className="mono">{score.toFixed(1)}  ·  {f.cvss_vector}</dd></>}
            {(f.stride?.length ?? 0) > 0 && <><dt>STRIDE</dt><dd>{f.stride!.join(', ')}</dd></>}
            <dt>Fingerprint</dt><dd className="mono" style={{ fontSize: 12 }} title="Stable identity of this finding across scans">{f.fingerprint}</dd>
            {f.note && <><dt>Triage note</dt><dd className="pre-wrap">{f.note}</dd></>}
            {f.due_at && <><dt>{f.status === 'accepted_risk' ? 'Acceptance expires' : 'Due'}</dt><dd>{new Date(f.due_at).toLocaleString()}</dd></>}
          </dl>

          <FindingTabs f={f} idBase={bodyId} />

          {f.remediation && <div className="rem"><b>Remediation.</b> {f.remediation}</div>}
          <StackFixes fixes={f.fixes} />
          <ScanThisSpec f={f} />
          <FindingLinks f={f} />

          <div style={{ display: 'flex', gap: 10, alignItems: 'center', marginTop: 14, flexWrap: 'wrap' }}>
            <label className="muted" style={{ fontSize: 12 }} htmlFor={`${bodyId}-status`}>Status</label>
            <select id={`${bodyId}-status`} value={pending ?? f.status} disabled={busy !== null || !canTriage}
              style={{ width: 'auto' }} onChange={(e) => triage(e.target.value)}>
              {TRIAGE_STATUSES.map((s) => <option key={s} value={s}>{s.replace('_', ' ')}</option>)}
            </select>
            {canTriage && (
              <>
                <label className="muted" style={{ fontSize: 12 }} htmlFor={`${bodyId}-assignee`}>Assignee</label>
                <input id={`${bodyId}-assignee`} type="text" value={assignee} placeholder="owner of the fix"
                  style={{ width: 170 }} disabled={busy !== null}
                  onChange={(e) => { setAssignee(e.target.value); setAssigneeMsg(null) }}
                  onKeyDown={(e) => { if (e.key === 'Enter' && assignee.trim() !== savedAssignee) saveAssignee() }} />
                <button className="ghost sm" disabled={busy !== null || assignee.trim() === savedAssignee} onClick={saveAssignee}>
                  {busy === 'assignee' ? <span className="spinner" /> : null} Save assignee
                </button>
                <button className="ghost sm" onClick={retest} disabled={busy !== null}>
                  {busy === 'retest' ? <span className="spinner" /> : <Icon.refresh />} Retest
                </button>
              </>
            )}
            <span className="muted" style={{ fontSize: 12 }} role="status">
              {assigneeMsg}{assigneeMsg && retestMsg ? ' ' : ''}{retestMsg}
              {regressed && <span className="pill regressed" style={{ marginLeft: 6 }}>regressed</span>}
            </span>
          </div>
          {canTriage && trackers.length > 0 && (
            <div style={{ marginTop: 10 }}>
              <TicketControl fingerprint={f.fingerprint} trackers={trackers} />
            </div>
          )}
          {pending && (
            <div style={{ marginTop: 10 }}>
              <label className="fld" htmlFor={`${bodyId}-note`}>
                Why is this {pending.replace('_', ' ')}? (required, kept in the audit trail)
              </label>
              <textarea id={`${bodyId}-note`} rows={2} value={note} autoFocus
                onChange={(e) => setNote(e.target.value)} style={{ width: '100%' }} />
              <div style={{ display: 'flex', gap: 8, marginTop: 6 }}>
                <button className="sm" disabled={!note.trim() || busy !== null} onClick={confirmNote}>Save</button>
                <button className="ghost sm" onClick={() => setPending(null)}>Cancel</button>
              </div>
            </div>
          )}
          <Notice error={err} />
        </div>
      )}
    </div>
  )
}

/** An exposed API document is a finding *and* a lead: it names every route the app
 *  has. Offering the scan here is the difference between "we told you it leaks your
 *  spec" and "we used it" — and it deliberately stays a click, so an enormous
 *  definition never silently multiplies the next scan's surface. */
function ScanThisSpec({ f }: { f: Finding }) {
  const nav = useNavigate()
  if (f.check_id !== 'api-docs-exposure') return null
  const specUrl = String(f.evidence?.url ?? f.target_url ?? '')
  if (!specUrl || /swagger-ui|redoc|\/docs\/?$/i.test(specUrl)) return null  // a UI page, not a document
  const base = (() => {
    try { const u = new URL(specUrl); return `${u.protocol}//${u.host}` } catch { return '' }
  })()
  return (
    <div style={{ marginTop: 12 }}>
      <button className="ghost sm" onClick={(e) => {
        e.stopPropagation()
        nav('/new', { state: { prefill: {
          url: base, site_type: 'api', api_definition_url: specUrl,
        } } })
      }}>
        <Icon.scan /> Scan the API this document describes
      </button>
      <span className="hint" style={{ marginLeft: 10 }}>
        Tests every endpoint it declares, instead of only noting that it is exposed.
      </span>
    </div>
  )
}

/** Evidence keys rendered elsewhere (chips, links) rather than in the summary list. */
const EVIDENCE_SHOWN_ELSEWHERE = new Set(['verification', 'reverified', 'cves'])

type FindingTab = 'summary' | 'request' | 'response'
const FINDING_TABS: { key: FindingTab; label: string }[] = [
  { key: 'summary', label: 'Summary' },
  { key: 'request', label: 'Request' },
  { key: 'response', label: 'Response' },
]

function evidenceValue(v: unknown): string {
  if (typeof v === 'string') return v
  if (v === null || v === undefined) return '—'
  return JSON.stringify(v, null, 2)
}

function HeadersTable({ headers, caption }: { headers: Record<string, string>; caption: string }) {
  const entries = Object.entries(headers || {})
  if (!entries.length) return <p className="muted" style={{ fontSize: 12.5, margin: '6px 0 0' }}>No headers recorded.</p>
  return (
    <table className="hdrs">
      <caption className="sr-only">{caption}</caption>
      <tbody>
        {entries.map(([k, v]) => <tr key={k}><td className="mono">{k}</td><td className="mono">{v}</td></tr>)}
      </tbody>
    </table>
  )
}

/** Inferred, or confirmable but not confirmed when replayed (needs_manual_check in
 *  detection/provenance.py). A finding stored without a provenance falls back to the
 *  verified flag. */
function needsManualCheck(f: Finding): boolean {
  if (!f.provenance) return !f.verified
  if (f.provenance === 'inferred') return true
  return f.provenance === 'confirmed' && !f.verified
}

/** "106 of 273" when the active pass recorded it; the found count for a result stored
 *  before it did. `injectable_inputs` is what the crawl found, not what was tested. */
function inputsTested(r: ScanResult | null | undefined): string {
  if (r?.inputs_total != null) {
    if (!r.inputs_total) return '—'
    const tested = r.inputs_tested ?? 0
    return tested === r.inputs_total ? String(tested) : `${tested} of ${r.inputs_total}`
  }
  return r?.injectable_inputs != null ? String(r.injectable_inputs) : '—'
}

function FindingTabs({ f, idBase }: { f: Finding; idBase: string }) {
  const [tab, setTab] = useState<FindingTab>('summary')
  const ev = f.evidence || {}
  const verificationText = typeof ev.verification === 'string' ? ev.verification : null
  const reverified = ev.reverified === true
  const toConfirm = needsManualCheck(f)
  const tx = f.transaction ?? null
  const summaryKeys = Object.keys(ev).filter((k) => !EVIDENCE_SHOWN_ELSEWHERE.has(k))

  const onKey = (e: KeyboardEvent<HTMLButtonElement>) => {
    const i = FINDING_TABS.findIndex((t) => t.key === tab)
    let next = -1
    if (e.key === 'ArrowRight') next = (i + 1) % FINDING_TABS.length
    else if (e.key === 'ArrowLeft') next = (i - 1 + FINDING_TABS.length) % FINDING_TABS.length
    else if (e.key === 'Home') next = 0
    else if (e.key === 'End') next = FINDING_TABS.length - 1
    if (next < 0) return
    e.preventDefault()
    setTab(FINDING_TABS[next].key)
    document.getElementById(`${idBase}-tab-${FINDING_TABS[next].key}`)?.focus()
  }
  const noTx = (
    <p className="muted" style={{ fontSize: 13, margin: '10px 0 0' }}>
      No proving exchange was recorded for this finding (blind or out-of-band detection).
    </p>
  )

  return (
    <div style={{ marginTop: 8 }}>
      <div style={{ display: 'flex', gap: 10, alignItems: 'center', flexWrap: 'wrap' }}>
        <div className="seg" role="tablist" aria-label="Finding evidence">
          {FINDING_TABS.map((t) => (
            <button key={t.key} type="button" role="tab" id={`${idBase}-tab-${t.key}`}
              aria-selected={tab === t.key} aria-controls={`${idBase}-panel-${t.key}`}
              tabIndex={tab === t.key ? 0 : -1} className={tab === t.key ? 'on' : ''}
              onClick={() => setTab(t.key)} onKeyDown={onKey}>
              {t.label}
            </button>
          ))}
        </div>
        <span className="grow" style={{ flex: 1 }} />
        {f.curl && <CopyButton text={f.curl} label="Copy as cURL" />}
      </div>

      <div role="tabpanel" id={`${idBase}-panel-${tab}`} aria-labelledby={`${idBase}-tab-${tab}`}>
        {tab === 'summary' && (
          <>
            <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', marginTop: 10 }}>
              {toConfirm
                ? <span className="chip warn" title="Inferred from indirect signals, or not confirmed when replayed; confirm before reporting">Inferred: confirm by hand</span>
                : f.provenance === 'observed'
                  ? <span className="chip ok" title="Read directly from what the target sent or publishes">Observed</span>
                  : <span className="chip ok" title="The target demonstrated it in response to what the scanner sent">Confirmed</span>}
              {reverified && <span className="chip ok" title="Replayed after the scan and the signal reproduced">Re-verified</span>}
            </div>
            {toConfirm && verificationText && (
              <p style={{ fontSize: 13, margin: '8px 0 0' }}><b>To confirm:</b> {verificationText}</p>
            )}
            {summaryKeys.length === 0 ? (
              <p className="muted" style={{ fontSize: 13, margin: '10px 0 0' }}>No additional evidence recorded.</p>
            ) : (
              <dl className="kv">
                {summaryKeys.map((k) => {
                  const text = evidenceValue(ev[k])
                  const multiline = typeof ev[k] !== 'string' && text.includes('\n')
                  return (
                    <Fragment key={k}>
                      <dt className="mono" style={{ fontSize: 12 }}>{k}</dt>
                      <dd>{multiline ? <pre className="code" style={{ marginTop: 0 }}>{text}</pre> : <span className="mono" style={{ fontSize: 12.5 }}>{text}</span>}</dd>
                    </Fragment>
                  )
                })}
              </dl>
            )}
          </>
        )}
        {tab === 'request' && (tx ? (
          <>
            <p className="mono" style={{ fontSize: 13, margin: '10px 0 0', wordBreak: 'break-all' }}>
              <b>{tx.request.method}</b> {tx.request.url}
            </p>
            <div className="section-label">Headers</div>
            <HeadersTable headers={tx.request.headers} caption="Request headers" />
            <div className="section-label">Body</div>
            {tx.request.body ? <pre className="code">{tx.request.body}</pre> : <p className="muted" style={{ fontSize: 12.5, margin: '6px 0 0' }}>Empty body.</p>}
          </>
        ) : noTx)}
        {tab === 'response' && (tx ? (
          <>
            <p style={{ fontSize: 13, margin: '10px 0 0' }}>
              <b>HTTP {tx.response.status}</b>
              {tx.response.elapsed_ms != null && <span className="muted"> · {Math.round(tx.response.elapsed_ms)} ms</span>}
            </p>
            <div className="section-label">Headers</div>
            <HeadersTable headers={tx.response.headers} caption="Response headers" />
            <div className="section-label">Body</div>
            {tx.response.body ? <pre className="code" style={{ maxHeight: 360 }}>{tx.response.body}</pre> : <p className="muted" style={{ fontSize: 12.5, margin: '6px 0 0' }}>Empty body.</p>}
          </>
        ) : noTx)}
      </div>
    </div>
  )
}

/** CVE ids from evidence.cves: strings, or objects carrying a `cve`/`id` key. */
function cveIds(ev: Record<string, unknown>): string[] {
  const raw = ev.cves
  if (!Array.isArray(raw)) return []
  const ids = raw.map((c) => {
    if (typeof c === 'string') return c
    if (c && typeof c === 'object') {
      const o = c as Record<string, unknown>
      const v = o.cve ?? o.id
      return typeof v === 'string' ? v : null
    }
    return null
  }).filter((x): x is string => Boolean(x && /^CVE-\d{4}-\d+$/i.test(x)))
  return [...new Set(ids.map((x) => x.toUpperCase()))]
}

function FindingLinks({ f }: { f: Finding }) {
  const refs = (f.references ?? []).filter((r) => /^https?:\/\//i.test(r))
  const cves = cveIds(f.evidence || {})
  if (!refs.length && !cves.length) return null
  return (
    <div className="grid g-2" style={{ marginTop: 12, gap: 12 }}>
      {cves.length > 0 && (
        <div>
          <div className="section-label" style={{ marginTop: 0 }}>CVEs</div>
          <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap', marginTop: 6 }}>
            {cves.map((id) => (
              <a key={id} className="chip mono" href={`https://nvd.nist.gov/vuln/detail/${id}`} target="_blank" rel="noreferrer">
                {id} <Icon.external />
              </a>
            ))}
          </div>
        </div>
      )}
      {refs.length > 0 && (
        <div>
          <div className="section-label" style={{ marginTop: 0 }}>References</div>
          <ul style={{ margin: '6px 0 0', paddingLeft: 18, fontSize: 12.5 }}>
            {refs.map((r) => (
              <li key={r} style={{ wordBreak: 'break-all' }}><a href={r} target="_blank" rel="noreferrer">{r}</a></li>
            ))}
          </ul>
        </div>
      )}
    </div>
  )
}


/** What a changed-pages-only scan found changed, and the earlier findings it carried. */
function IncrementalPanel({ inc }: { inc: NonNullable<NonNullable<Scan['result']>['incremental']> }) {
  const path = (u: string) => { try { return new URL(u).pathname } catch { return u } }
  const list = (label: string, pages: string[], count: number) => (
    <div>
      <div className="section-label" style={{ marginTop: 0 }}>{label} ({count})</div>
      {pages.length ? (
        <ul className="mono" style={{ margin: '4px 0 0', paddingLeft: 16, fontSize: 12 }}>
          {pages.slice(0, 10).map((p) => <li key={p}>{path(p)}</li>)}
          {count > 10 && <li className="muted">and {count - 10} more</li>}
        </ul>
      ) : <p className="muted" style={{ margin: '4px 0 0', fontSize: 12.5 }}>none</p>}
    </div>
  )
  return (
    <Card title={<>Changed since <Link to={`/scans/${inc.of}`}>the scan compared with</Link></>} right={
      <span className="count">{inc.unchanged_pages} of {inc.pages} pages unchanged</span>
    }>
      <div className="row row-wrap" style={{ gap: 28, alignItems: 'flex-start' }}>
        {list('Attacked: new pages', inc.new_pages, inc.counts.new)}
        {list('Attacked: changed pages', inc.changed_pages, inc.counts.changed)}
        {list('Gone', inc.gone_pages, inc.counts.gone)}
      </div>
      {inc.carried_findings.length > 0 && (
        <>
          <div className="section-label">Carried, not re-tested ({inc.carried_findings.length})</div>
          <p className="hint" style={{ marginTop: 2 }}>Open findings of the scan compared with, on pages that did not change.
            This scan did not attack them, so it never calls them fixed.</p>
          <ul style={{ margin: '4px 0 0', paddingLeft: 16, fontSize: 13 }}>
            {inc.carried_findings.slice(0, 20).map((f) => (
              <li key={f.fingerprint}>{f.title} <span className="mono muted" style={{ fontSize: 12 }}>{path(f.url)} · {f.param}</span></li>
            ))}
          </ul>
        </>
      )}
    </Card>
  )
}

