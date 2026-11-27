import { type ChangeEvent, useEffect, useId, useRef, useState } from 'react'
import { Link } from 'react-router-dom'
import { api, hasRole } from '../api'
import type { Finding, MobileScanResult, Workspace } from '../types'
import { SEVERITIES } from '../types'
import { Card, Empty, Icon, Notice, SeverityBadge, SEV_RANK } from '../ui'

// Client-side hint only — the server enforces its own DAST_MOBILE_MAX_UPLOAD_MB
// (default 200 MB) and answers 413 if this is out of date.
const MAX_UPLOAD_MB = 200
const ACCEPT = '.apk,.ipa'

function fmtSize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`
  const kb = bytes / 1024
  if (kb < 1024) return `${kb.toFixed(0)} KB`
  return `${(kb / 1024).toFixed(1)} MB`
}

const VERIFICATION_RE = /has not been verified|REQUIRE_TARGET_VERIFICATION/i

export function MobileScan() {
  const isAdmin = hasRole('admin')
  const fileInput = useRef<HTMLInputElement>(null)

  const [file, setFile] = useState<File | null>(null)
  const [authBy, setAuthBy] = useState('')
  const [confirm, setConfirm] = useState(false)
  const [scanBackend, setScanBackend] = useState(false)
  const [workspaces, setWorkspaces] = useState<Workspace[]>([])
  const [workspaceId, setWorkspaceId] = useState('')

  // The verification refusal (a 422 from a backend host) — shown with the audited
  // admin override, mirroring the New Scan flow.
  const [verifyDetail, setVerifyDetail] = useState<string | null>(null)
  const [overrideVerification, setOverrideVerification] = useState(false)

  const [err, setErr] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const [result, setResult] = useState<MobileScanResult | null>(null)

  useEffect(() => {
    api.listWorkspaces().then(setWorkspaces).catch(() => setWorkspaces([]))
  }, [])

  const onPick = (e: ChangeEvent<HTMLInputElement>) => {
    setErr(null); setVerifyDetail(null); setOverrideVerification(false)
    const f = e.target.files?.[0] ?? null
    if (f && !/\.(apk|ipa)$/i.test(f.name)) {
      setFile(null)
      setErr('Choose an Android .apk or iOS .ipa package.')
      return
    }
    setFile(f)
  }

  const tooBig = file != null && file.size > MAX_UPLOAD_MB * 1024 * 1024

  async function start() {
    setErr(null)
    if (!file) { setErr('Choose an .apk or .ipa package to analyse.'); return }
    if (tooBig) { setErr(`File is larger than ${MAX_UPLOAD_MB} MB — the server will reject it.`); return }
    if (!authBy.trim()) { setErr('Enter who is authorizing this analysis.'); return }
    if (!confirm) { setErr('You must confirm you are authorized to test this app.'); return }
    setBusy(true)
    try {
      const res = await api.mobileScan(file, {
        authorizedBy: authBy.trim(),
        filename: file.name,
        scanBackend,
        overrideVerification: isAdmin && scanBackend && verifyDetail != null && overrideVerification,
        workspaceId: workspaceId || undefined,
      })
      setResult(res)
      setVerifyDetail(null)
    } catch (e) {
      const msg = String(e instanceof Error ? e.message : e)
      // A backend host that has not been verified refuses the auto-launched scan
      // (only reachable when "scan the backend" is on). Everything else — a bad
      // package (422), too-large upload (413) — is a plain error.
      if (scanBackend && VERIFICATION_RE.test(msg)) {
        setVerifyDetail(msg.replace(/\. To verify: /, '.\n\nTo verify: ').replace(/, then POST/, ',\nthen POST'))
      } else {
        setVerifyDetail(null)
        setErr(msg)
      }
    } finally {
      setBusy(false)
    }
  }

  function reset() {
    setResult(null)
    setFile(null)
    setConfirm(false)
    setVerifyDetail(null)
    setOverrideVerification(false)
    setErr(null)
    if (fileInput.current) fileInput.current.value = ''
  }

  if (result) return <MobileResult result={result} onAgain={reset} />

  return (
    <>
      <div className="page-head">
        <h2>Mobile app scan</h2>
        <p>Upload an Android <code>.apk</code> or iOS <code>.ipa</code> for a static
          MASVS analysis. The package is analysed on the server and never stored. Optionally
          launch a live scan of the first-party backend APIs the app talks to.</p>
      </div>

      <div className="scan-layout">
      <div className="scan-form"><div className="form-grid">
        <Card title="Package">
          <label className="fld" htmlFor="mobile-file">Application package (.apk / .ipa)</label>
          <input id="mobile-file" ref={fileInput} type="file" accept={ACCEPT} onChange={onPick} />
          {file && (
            <p className="hint">
              Selected <b>{file.name}</b> · {fmtSize(file.size)}
              {tooBig && <span style={{ color: 'var(--crit)' }}> — over the {MAX_UPLOAD_MB} MB limit</span>}
            </p>
          )}
          {!file && <p className="hint">Static analysis only — the app is not installed or run.</p>}
        </Card>

        <Card title="Backend API">
          <label className="check" style={{ margin: 0 }}>
            <input type="checkbox" checked={scanBackend} onChange={(e) => setScanBackend(e.target.checked)} />
            Also scan the app&apos;s backend API
          </label>
          <p className="hint" style={{ marginTop: 6 }}>
            When the app exposes first-party endpoints, launch a live DAST scan seeded from them.
            Each discovered host goes through the usual scope, authorization and ownership-verification
            gates before any traffic is sent.
          </p>
          {scanBackend && workspaces.length > 0 && (
            <>
              <label className="fld" htmlFor="mobile-workspace">Workspace</label>
              <select id="mobile-workspace" value={workspaceId} onChange={(e) => setWorkspaceId(e.target.value)}>
                <option value="">No workspace (personal)</option>
                {workspaces.map((w) => <option key={w.id} value={w.id}>{w.name}</option>)}
              </select>
            </>
          )}
        </Card>
      </div></div>

      {/* Authorization and the start button stay in view beside the form. */}
      <aside className="card scan-brief" aria-label="Authorization and start">
        <div className="card-h">Authorization</div>
        <div className="brief-sec" style={{ borderTop: 0, paddingTop: 2 }}>
          <label className="fld" htmlFor="mobile-authby">Authorized by</label>
          <input id="mobile-authby" type="text" value={authBy} placeholder="you@example.com"
            onChange={(e) => setAuthBy(e.target.value)} />
          <label className="check" style={{ marginTop: 12, alignItems: 'flex-start' }}>
            <input type="checkbox" checked={confirm} style={{ marginTop: 3 }} onChange={(e) => setConfirm(e.target.checked)} />
            I confirm I am authorized to security-test this app.
          </label>
        </div>
        <div className="brief-sec">
        {verifyDetail && (
          <div role="alert">
            <Notice error={verifyDetail} preWrap />
            <p className="hint">A backend host the app talks to is not verified. Verify it under{' '}
              <Link to="/org?tab=verification">Organization → Ownership verification</Link>, then run the scan again.</p>
            {isAdmin && (
              <label className="check" style={{ marginTop: 6 }}>
                <input type="checkbox" checked={overrideVerification} onChange={(e) => setOverrideVerification(e.target.checked)} />
                Override ownership verification for the backend scan (admin; recorded in the audit log)
              </label>
            )}
          </div>
        )}
        <Notice error={err} />
        <div className="brief-actions">
          <button className="lg block" onClick={start} disabled={busy || !file || tooBig}>
            {busy ? <><span className="spinner" /> Analysing…</> : <><Icon.scan /> Analyse package</>}
          </button>
        </div>
        </div>
      </aside>
      </div>
    </>
  )
}

function MobileResult({ result, onAgain }: { result: MobileScanResult; onAgain: () => void }) {
  const platform = result.platform === 'ios' ? 'iOS' : result.platform === 'android' ? 'Android' : (result.platform ?? 'mobile')
  const sev = result.masvs?.severity_totals ?? {}
  const findings = [...result.findings].sort(
    (a, b) => (SEV_RANK[a.severity] - SEV_RANK[b.severity]) || b.confidence - a.confidence,
  )
  return (
    <>
      <div className="page-head" style={{ display: 'flex', alignItems: 'flex-start', gap: 12 }}>
        <div style={{ flex: 1 }}>
          <h2 style={{ marginBottom: 6 }}>{platform} package analysed</h2>
          <p className="mono" style={{ fontSize: 13 }}>{result.package_ref}</p>
        </div>
        <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
          <Link to={`/scans/${result.id}`}><button className="ghost sm"><Icon.report /> Open full scan</button></Link>
          <button className="ghost sm" onClick={onAgain}><Icon.scan /> Analyse another</button>
        </div>
      </div>

      <div className="grid g-4" style={{ marginBottom: 16 }}>
        <Card pad={false}><div className="kpi"><div className="l">Platform</div><div className="n">{platform}</div></div></Card>
        <Card pad={false}><div className="kpi"><div className="l">Findings</div><div className="n">{result.masvs?.total_findings ?? findings.length}</div></div></Card>
        <Card pad={false}><div className="kpi"><div className="l">MASVS categories</div><div className="n">{result.masvs?.categories?.length ?? 0}</div></div></Card>
        <Card pad={false}><div className="kpi"><div className="l">Backend endpoints</div><div className="n">{result.backend_endpoint_count}</div>
          <div className="hint">{result.has_backend_endpoints ? 'first-party API discovered' : 'none discovered'}</div></div></Card>
      </div>

      {result.backend_scan_id ? (
        <div className="notice ok" role="status" style={{ marginBottom: 16 }}>
          A backend API scan was launched from this app&apos;s endpoints.{' '}
          <Link to={`/scans/${result.backend_scan_id}`}>Open the backend scan →</Link>
        </div>
      ) : result.has_backend_endpoints ? (
        <div className="notice" style={{ marginBottom: 16 }}>
          This app talks to {result.backend_endpoint_count} first-party endpoint{result.backend_endpoint_count === 1 ? '' : 's'}.
          Re-run with &ldquo;Also scan the app&apos;s backend API&rdquo; to test them live.
        </div>
      ) : null}

      <Card title="MASVS coverage">
        {(result.masvs?.categories?.length ?? 0) === 0 ? (
          <p className="muted" style={{ margin: 0 }}>No mobile findings to map.</p>
        ) : (
          <>
            <div style={{ display: 'flex', gap: 16, marginBottom: 14, flexWrap: 'wrap' }}>
              {SEVERITIES.filter((s) => sev[s]).map((s) => (
                <span key={s} style={{ display: 'inline-flex', alignItems: 'center', gap: 7 }}>
                  <span className={`dot sev-${s}`} /> <b>{sev[s]}</b> <span className="muted">{s}</span>
                </span>
              ))}
            </div>
            <div style={{ overflowX: 'auto' }}>
              <table className="tbl">
                <thead><tr><th>Category</th><th>Findings</th><th>Severity</th></tr></thead>
                <tbody>
                  {result.masvs.categories.map((c) => (
                    <tr key={c.id}>
                      <td><span style={{ fontWeight: 600 }}>{c.title}</span>
                        <div className="muted mono" style={{ fontSize: 12 }}>{c.id}</div></td>
                      <td>{c.finding_count}</td>
                      <td>
                        <span style={{ display: 'inline-flex', gap: 6, flexWrap: 'wrap' }}>
                          {SEVERITIES.filter((s) => c.severity_counts[s]).map((s) => (
                            <span key={s} className="chip" title={`${c.severity_counts[s]} ${s}`}>
                              <span className={`dot sev-${s}`} /> {c.severity_counts[s]}
                            </span>
                          ))}
                        </span>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </>
        )}
      </Card>

      <div style={{ height: 16 }} />
      <Card title={`Findings (${findings.length})`} pad={false}>
        <div style={{ padding: 14 }}>
          {findings.length === 0
            ? <Empty>No findings.</Empty>
            : findings.map((f, i) => <MobileFinding key={`${f.fingerprint}|${i}`} f={f} />)}
        </div>
      </Card>
      <p className="hint" style={{ marginTop: 12 }}>
        Open the full scan to triage, retest, file tickets and download reports.
      </p>
    </>
  )
}

/** A read-only finding row that reuses the scan-detail finding styling. The full
 *  triage-able view lives in the scan itself (this is a mobile scan of kind mobile). */
function MobileFinding({ f }: { f: Finding }) {
  const [open, setOpen] = useState(false)
  const bodyId = `mfinding${useId()}`
  return (
    <div className={`finding ${f.severity}`}>
      <div className="finding-h" role="button" tabIndex={0} aria-expanded={open} aria-controls={bodyId}
        onClick={() => setOpen((o) => !o)}
        onKeyDown={(e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); setOpen((o) => !o) } }}>
        <SeverityBadge severity={f.severity} />
        <span className="t">{f.title}</span>
        <span className="grow" />
        {f.param && <span className="chip">{f.param}</span>}
        <code style={{ fontSize: 12 }}>{f.check_id}</code>
      </div>
      {open && (
        <div className="finding-b" id={bodyId}>
          <dl className="kv">
            <dt>Where</dt><dd className="mono">{f.target_url || f.location || '—'}</dd>
            {f.cwe && <><dt>CWE</dt><dd>{f.cwe}{f.owasp ? `  ·  ${f.owasp}` : ''}</dd></>}
            <dt>Confidence</dt><dd>{(f.confidence * 100).toFixed(0)}%</dd>
          </dl>
          {f.remediation && <div className="rem"><b>Remediation.</b> {f.remediation}</div>}
        </div>
      )}
    </div>
  )
}
