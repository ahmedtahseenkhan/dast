import { useCallback, useEffect, useMemo, useState } from 'react'
import { useNavigate, useParams } from 'react-router-dom'
import { api } from '../api'
import type { ComplianceReport, ComplianceStandard, Finding, Scan } from '../types'
import { TRIAGE_STATUSES } from '../types'
import {
  Card, Empty, Icon, Notice, SevBar, SeverityBadge, StatusPill, SEV_RANK, friendlyError,
} from '../ui'

const TERMINAL = new Set(['completed', 'failed', 'refused', 'stopped', 'cancelled'])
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

function phasePercent(r: { phase?: string; phase_done?: number; phase_total?: number } | null | undefined): number {
  const band = PHASE_BAND[r?.phase ?? '']
  if (!band) return 8 // queued, or a phase this build doesn't know about
  const [from, to] = band
  const total = r?.phase_total ?? 0
  const done = r?.phase_done ?? 0
  if (total <= 0) return from
  return from + (to - from) * Math.min(1, done / total)
}

export function ScanDetail() {
  const { id = '' } = useParams()
  const nav = useNavigate()
  const [scan, setScan] = useState<Scan | null>(null)
  const [findings, setFindings] = useState<Finding[]>([])
  const [err, setErr] = useState<string | null>(null)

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

  if (err) return <Notice error={err} />
  if (!scan) return <p className="muted"><span className="spinner" /> Loading…</p>

  const r = scan.result
  const running = !TERMINAL.has(scan.status)
  const sev = r?.findings_by_severity ?? {}

  return (
    <>
      <div className="page-head" style={{ display: 'flex', alignItems: 'flex-start', gap: 12 }}>
        <div style={{ flex: 1 }}>
          <h2 style={{ marginBottom: 6 }}>{scan.target ?? scan.seed_url}</h2>
          <p className="mono" style={{ fontSize: 13 }}>{scan.seed_url}</p>
        </div>
        <div style={{ display: 'flex', alignItems: 'center', gap: 10, flexWrap: 'wrap' }}>
          {running
            ? <span className="pill running"><span className="spinner" style={{ marginRight: 6, verticalAlign: -2 }} />{r?.phase ?? scan.status}</span>
            : <StatusPill status={scan.status} />}
          {!running && (
            <>
              <button className="ghost sm" title="Open New Scan pre-filled with this config (add a login, tweak, re-run)"
                onClick={() => nav('/new', { state: { prefill: {
                  url: scan.seed_url, depth: scan.max_depth, pages: scan.max_pages,
                  active: scan.active, dynamic: scan.dynamic,
                  authorized_by: scan.authorized_by, login: scan.login } } })}>
                <Icon.scan /> Edit &amp; re-run
              </button>
              <button className="ghost sm" title="Run this exact scan again"
                onClick={() => api.rerunScan(id).then((n) => nav(`/scans/${n.id}`)).catch((e) => alert(String(e?.message ?? e)))}>
                <Icon.rerun /> Re-run
              </button>
              <button className="ghost sm" title="Delete this scan"
                onClick={() => { if (confirm('Delete this scan and its findings?')) api.deleteScan(id).then(() => nav('/scans')).catch((e) => alert(String(e?.message ?? e))) }}>
                <Icon.trash /> Delete
              </button>
            </>
          )}
        </div>
      </div>

      {scan.error && <Notice error={friendlyError(scan.error)} />}
      {!running && r?.stop_reason && (
        <Notice error={`Scan ended early — ${r.stop_reason}. Results are partial.`} />
      )}
      {!running && r?.note && <Notice error={r.note} />}

      {running ? (
        <Card
          title="Progress"
          right={
            scan.status === 'cancelling' ? (
              <span className="muted" style={{ fontSize: 12 }}>
                <span className="spinner" style={{ marginRight: 6, verticalAlign: -2 }} />Cancelling…
              </span>
            ) : (
              <button
                className="ghost sm"
                onClick={() =>
                  api.cancelScan(id).then(setScan).catch((e) => alert(String(e?.message ?? e)))
                }
              >
                <Icon.stop /> Cancel scan
              </button>
            )
          }
        >
          <div className="progress-track">
            <div style={{ width: `${phasePercent(r)}%`, transition: 'width .4s ease' }} />
          </div>
          <p className="muted" style={{ marginTop: 10 }}>
            {r?.phase === 'authenticating' && 'Logging in…'}
            {r?.phase === 'crawling' && `Crawling the target for links, forms and inputs… ${r?.phase_done ?? 0} page${(r?.phase_done ?? 0) === 1 ? '' : 's'} so far`}
            {r?.phase === 'testing' && `Testing ${r?.injectable_inputs ?? ''} inputs across ${r?.pages_crawled ?? ''} pages… ${r?.phase_done ?? 0}/${r?.phase_total ?? '?'} checks done`}
            {!r?.phase && 'Queued…'}
          </p>
        </Card>
      ) : (
        <div className="grid g-4" style={{ marginBottom: 16 }}>
          <Card pad={false}><div className="kpi"><div className="l">Findings</div><div className="n">{r?.findings ?? findings.length}</div></div></Card>
          <Card pad={false}><div className="kpi"><div className="l">Pages crawled</div><div className="n">{r?.pages_crawled ?? '—'}</div></div></Card>
          <Card pad={false}><div className="kpi"><div className="l">Inputs tested</div><div className="n">{r?.injectable_inputs ?? '—'}</div></div></Card>
          <Card pad={false}><div className="kpi"><div className="l">Authenticated</div><div className="n">{r?.authenticated ? 'Yes' : 'No'}</div></div></Card>
        </div>
      )}

      {!running && (
        <>
          <Card title="Severity" right={
            <span style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
              {(['html', 'json', 'sarif'] as const).map((f) => (
                <button
                  key={f}
                  className="ghost sm"
                  title={`Download ${f.toUpperCase()} report`}
                  onClick={() => api.downloadReport(scan.id, f).catch((e) => alert(e.message))}
                >
                  <Icon.download /> {f.toUpperCase()}
                </button>
              ))}
              <button
                className="subtle sm"
                title="Open a print-ready report and save it as PDF"
                onClick={() => api.printPdf(scan.id).catch((e) => alert(e.message))}
              >
                <Icon.report /> PDF
              </button>
            </span>
          }>
            <SevBar counts={sev} />
            <div style={{ display: 'flex', gap: 16, marginTop: 12, flexWrap: 'wrap' }}>
              {(['critical', 'high', 'medium', 'low', 'info'] as const).map((s) => (
                <span key={s} style={{ display: 'inline-flex', alignItems: 'center', gap: 7 }}>
                  <span className={`dot sev-${s}`} /> <b>{sev[s] || 0}</b> <span className="muted">{s}</span>
                </span>
              ))}
            </div>
          </Card>

          <div style={{ height: 16 }} />
          <FindingsPanel findings={findings} onChange={loadFindings} />

          <div style={{ height: 16 }} />
          <CompliancePanel scanId={scan.id} />
        </>
      )}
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
          <button
            className="ghost sm"
            title="Open the full compliance report (control-mapped, with attestation)"
            onClick={() => api.openComplianceHtml(scanId).catch((e) => alert(e.message))}
          >
            <Icon.external /> Full report
          </button>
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
  return (
    <div className="card" style={{ padding: 14 }}>
      <div style={{ display: 'flex', alignItems: 'baseline', gap: 8 }}>
        <b style={{ fontSize: 13.5 }}>{s.name}</b>
        <span className="grow" style={{ flex: 1 }} />
        <span className={`pill ${gaps ? 'running' : ''}`} style={{ fontSize: 11 }}>
          {gaps ? `${gaps} gap${gaps > 1 ? 's' : ''}` : 'no issues'}
        </span>
      </div>
      <div className="muted" style={{ fontSize: 12, marginTop: 8 }}>
        {s.summary.no_issues}/{s.summary.controls} controls clean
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

function FindingsPanel({ findings, onChange }: { findings: Finding[]; onChange: () => void }) {
  const [q, setQ] = useState('')
  const [sevFilter, setSevFilter] = useState('all')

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

  return (
    <Card title={`Findings (${findings.length})`} pad={false}>
      <div style={{ padding: '12px 14px', borderBottom: '1px solid var(--line-2)', display: 'flex', gap: 10, flexWrap: 'wrap' }}>
        <input type="text" placeholder="Search findings…" value={q} onChange={(e) => setQ(e.target.value)}
          style={{ flex: 1, minWidth: 180 }} />
        <div className="seg">
          {['all', 'critical', 'high', 'medium', 'low'].map((s) => (
            <button key={s} className={sevFilter === s ? 'on' : ''} onClick={() => setSevFilter(s)}>{s}</button>
          ))}
        </div>
      </div>
      <div style={{ padding: 14 }}>
        {shown.length === 0
          ? <Empty>No findings match.</Empty>
          : shown.map((f) => <FindingRow key={f.fingerprint + f.target_url} f={f} onChange={onChange} />)}
      </div>
    </Card>
  )
}

function FindingRow({ f, onChange }: { f: Finding; onChange: () => void }) {
  const [open, setOpen] = useState(false)
  const [busy, setBusy] = useState<string | null>(null)

  const retest = async () => {
    setBusy('retest'); try { await api.retest(f.fingerprint); onChange() } finally { setBusy(null) }
  }
  const triage = async (status: string) => {
    setBusy('triage'); try { await api.setTriage(f.fingerprint, status); onChange() } finally { setBusy(null) }
  }

  return (
    <div className={`finding ${f.severity}`}>
      <div className="finding-h" onClick={() => setOpen((o) => !o)}>
        <SeverityBadge severity={f.severity} />
        <span className="t">{f.title}</span>
        <span className="grow" />
        <code style={{ fontSize: 12 }}>{f.cwe}</code>
        {f.param && <span className="chip">{f.param}</span>}
      </div>
      {open && (
        <div className="finding-b" onClick={(e) => e.stopPropagation()}>
          <dl className="kv">
            <dt>Location</dt><dd className="mono">{f.method} {f.target_url}{f.param ? `  ·  ${f.param} (${f.location})` : ''}</dd>
            <dt>Confidence</dt><dd>{(f.confidence * 100).toFixed(0)}%{f.owasp ? `  ·  ${f.owasp}` : ''}</dd>
          </dl>
          {Object.keys(f.evidence || {}).length > 0 && (
            <>
              <div className="muted" style={{ fontSize: 12, fontWeight: 600, marginTop: 8 }}>EVIDENCE</div>
              <pre className="code">{JSON.stringify(f.evidence, null, 2)}</pre>
            </>
          )}
          {f.remediation && <div className="rem"><b>Remediation.</b> {f.remediation}</div>}

          <div style={{ display: 'flex', gap: 10, alignItems: 'center', marginTop: 14 }}>
            <span className="muted" style={{ fontSize: 12 }}>Status</span>
            <select value={f.status} disabled={busy !== null}
              style={{ width: 'auto' }} onChange={(e) => triage(e.target.value)}>
              {TRIAGE_STATUSES.map((s) => <option key={s} value={s}>{s.replace('_', ' ')}</option>)}
            </select>
            <button className="ghost sm" onClick={retest} disabled={busy !== null}>
              {busy === 'retest' ? <span className="spinner" /> : <Icon.refresh />} Retest
            </button>
          </div>
        </div>
      )}
    </div>
  )
}
