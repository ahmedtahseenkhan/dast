import { type ChangeEvent, useCallback, useEffect, useRef, useState } from 'react'
import { Link, useNavigate } from 'react-router-dom'
import { api, hasRole } from '../api'
import type { ApiDefinitionSummary, Target } from '../types'
import {
  Card, ConfirmDialog, CopyButton, Empty, Icon, Notice, SevChips, StatusPill, errText, fmtDateTime, friendlyError, relTime,
} from '../ui'

const AUTH_LABEL: Record<string, string> = {
  login: 'login',
  auth_headers: 'token/header',
  oauth: 'OAuth2',
  secondary_login: '2nd identity',
  personas: 'other accounts',
}

export function definitionLabel(d: ApiDefinitionSummary): string {
  const fmt = d.format === 'openapi' ? 'OpenAPI' : d.format === 'postman' ? 'Postman' : d.format.toUpperCase()
  return `${fmt} · ${d.endpoints} endpoint${d.endpoints === 1 ? '' : 's'} · ${d.inputs} input${d.inputs === 1 ? '' : 's'}`
}

/** Applications and APIs registered once — with their login and API definition — and
 *  scanned on demand, on a schedule, or from a CI pipeline by name. */
export function Targets() {
  const nav = useNavigate()
  const canWrite = hasRole('operator')
  const [items, setItems] = useState<Target[]>([])
  const [loaded, setLoaded] = useState(false)
  const [err, setErr] = useState<string | null>(null)
  const [ok, setOk] = useState<string | null>(null)
  const [busy, setBusy] = useState<string | null>(null)
  const [deleting, setDeleting] = useState<Target | null>(null)
  const [deleteErr, setDeleteErr] = useState<string | null>(null)
  const fileRef = useRef<HTMLInputElement>(null)
  const uploadFor = useRef<Target | null>(null)

  const load = useCallback(async () => {
    try { setItems(await api.listTargets()); setErr(null) }
    catch (e) { setErr(errText(e)) }
    finally { setLoaded(true) }
  }, [])
  useEffect(() => { load() }, [load])

  const scanNow = async (t: Target) => {
    setBusy(t.id); setErr(null); setOk(null)
    try {
      const scan = await api.scanTarget(t.id)
      nav(`/scans/${scan.id}`)
    } catch (e) { setErr(errText(e)) } finally { setBusy(null) }
  }

  const pickDefinition = (t: Target) => {
    uploadFor.current = t
    fileRef.current?.click()
  }
  const onDefinitionFile = async (e: ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0]
    const t = uploadFor.current
    e.target.value = ''
    if (!file || !t) return
    setBusy(t.id); setErr(null); setOk(null)
    try {
      const updated = await api.putTargetApiDefinition(t.id, { content: await file.text(), filename: file.name })
      setOk(`${t.name}: ${definitionLabel(updated.api_definition!)} imported from ${file.name}.`)
      await load()
    } catch (err) { setErr(errText(err)) } finally { setBusy(null) }
  }
  const removeDefinition = async (t: Target) => {
    setBusy(t.id); setErr(null); setOk(null)
    try { await api.deleteTargetApiDefinition(t.id); setOk(`${t.name} will be crawled again.`); await load() }
    catch (e) { setErr(errText(e)) } finally { setBusy(null) }
  }
  const confirmDelete = async () => {
    if (!deleting) return
    setBusy(deleting.id); setDeleteErr(null)
    try { await api.deleteTarget(deleting.id); setDeleting(null); await load() }
    catch (e) { setDeleteErr(errText(e)) } finally { setBusy(null) }
  }

  const example = items[0]?.name ?? 'orders-api'
  const ciSnippet = [
    'curl -fsS -H "Authorization: Bearer $NOVASCAN_TOKEN" \\',
    '  "$NOVASCAN_SERVER/downloads/novascan-ci.py" -o novascan-ci.py',
    `python3 novascan-ci.py --saved-target "${example}" \\`,
    '  --fail-on-new high --junit novascan.xml --sarif novascan.sarif',
  ].join('\n')

  return (
    <>
      <div className="page-head">
        <h2>Targets</h2>
        <p>Applications and APIs registered once — with their login and API definition — then scanned
          on demand, on a schedule, or from a CI pipeline by name. Credentials are stored encrypted and never shown again.</p>
      </div>
      <input ref={fileRef} type="file" accept=".json,.yaml,.yml,.har" hidden onChange={onDefinitionFile} />

      <div className="grid">
        {canWrite && (
          <div>
            <button onClick={() => nav('/new', { state: { newTarget: true } })}><Icon.scan /> New target</button>
          </div>
        )}
        <Notice error={err} ok={ok} />
        <Card title={`Targets (${items.length})`} pad={false}>
          {loaded && items.length === 0 ? (
            <Empty>No saved targets yet. Save a web application or API with its login and definition so
              schedules and pipelines can scan it without re-entering anything.</Empty>
          ) : (
            <table className="tbl">
              <thead>
                <tr><th>Target</th><th>Surface</th><th>Credentials</th><th>Last scan</th><th>Schedules</th>
                  {canWrite && <th><span className="sr-only">Actions</span></th>}</tr>
              </thead>
              <tbody>
                {items.map((t) => (
                  <tr key={t.id}>
                    <td>
                      <div style={{ fontWeight: 600 }}>{t.name}</div>
                      <div className="muted mono" style={{ fontSize: 12 }}>{t.seed_url}</div>
                      <div className="hint" style={{ marginTop: 2 }}>
                        {t.policy_name ?? t.profile} · {t.kind === 'api' ? 'definition-driven' : `depth ${t.max_depth} · ${t.max_pages} pages`}
                        {t.active ? '' : ' · passive'}{t.dynamic ? ' · JS' : ''}
                      </div>
                    </td>
                    <td>
                      <span className="chip">{t.kind === 'api' ? 'API' : 'Web'}</span>
                      {t.api_definition && (
                        <div className="hint" style={{ marginTop: 4 }} title={t.api_definition.filename ?? ''}>
                          {definitionLabel(t.api_definition)}
                        </div>
                      )}
                    </td>
                    <td>
                      {t.sign_in_profile_name
                        ? <span className="chip" title="Signs in with a shared sign-in profile">profile: {t.sign_in_profile_name}</span>
                        : t.auth_kinds.length === 0
                          ? <span className="muted">none</span>
                          : t.auth_kinds.map((k) => <span key={k} className="chip" style={{ marginRight: 4 }}>{AUTH_LABEL[k] ?? k}</span>)}
                      {!t.sign_in_profile_name && t.login?.username && <div className="hint" style={{ marginTop: 4 }}>as {t.login.username}</div>}
                    </td>
                    <td>
                      {t.last_scan ? (
                        <>
                          <Link to={`/scans/${t.last_scan.id}`}><StatusPill status={t.last_scan.status} /></Link>
                          {(friendlyError(t.last_scan.error) || friendlyError(t.last_scan.stop_reason)) && (
                            <div className="hint" style={{ marginTop: 2 }}>{friendlyError(t.last_scan.error) || friendlyError(t.last_scan.stop_reason)}</div>
                          )}
                          <div style={{ marginTop: 4 }}><SevChips counts={t.last_scan.findings_by_severity} /></div>
                          <div className="hint" title={fmtDateTime(t.last_scan.created_at)}>{relTime(t.last_scan.created_at)}</div>
                        </>
                      ) : <span className="muted">never scanned</span>}
                    </td>
                    <td>
                      {t.schedule_ids.length
                        ? <Link to="/schedules">{t.schedule_ids.length} schedule{t.schedule_ids.length === 1 ? '' : 's'}</Link>
                        : canWrite
                          ? <button className="ghost sm" onClick={() => nav('/schedules', { state: { targetId: t.id } })}>Schedule…</button>
                          : <span className="muted">none</span>}
                    </td>
                    {canWrite && (
                      <td style={{ textAlign: 'right', whiteSpace: 'nowrap' }}>
                        <button className="sm" disabled={busy === t.id} onClick={() => scanNow(t)}>
                          {busy === t.id ? <span className="spinner" /> : <Icon.scan />} Scan now
                        </button>{' '}
                        <button className="ghost sm" onClick={() => nav('/new', { state: { prefill: { target: t } } })}>Edit</button>{' '}
                        <button className="ghost sm" disabled={busy === t.id} onClick={() => pickDefinition(t)}
                          title="Upload an OpenAPI / Swagger, Postman or HAR file">
                          {t.api_definition ? 'Replace definition' : 'Add API definition'}
                        </button>{' '}
                        {t.api_definition && (
                          <button className="ghost sm" disabled={busy === t.id} onClick={() => removeDefinition(t)}>Remove definition</button>
                        )}{' '}
                        <button className="icon sm" title="Delete target" aria-label={`Delete target ${t.name}`}
                          disabled={busy === t.id} onClick={() => { setDeleteErr(null); setDeleting(t) }}><Icon.trash /></button>
                      </td>
                    )}
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </Card>

        <Card title="Scan a target from a CI pipeline">
          <p className="muted" style={{ marginTop: 0 }}>
            Pipelines download a small client from this server (standard-library Python — nothing to install) and
            scan a target by name. Set <code>NOVASCAN_SERVER</code> and <code>NOVASCAN_TOKEN</code> (an operator API
            token) as secret CI variables. Add <code>--api-definition openapi.yaml</code> to test the spec from the
            commit being built. Templates for GitHub Actions, GitLab, Jenkins, Azure DevOps and Bitbucket are in
            the <code>ci/</code> folder.
          </p>
          <pre className="mono" style={{ fontSize: 12, whiteSpace: 'pre-wrap', margin: '0 0 8px' }}>{ciSnippet}</pre>
          <CopyButton text={ciSnippet} />
        </Card>
      </div>

      <ConfirmDialog open={deleting !== null} title={`Delete ${deleting?.name ?? 'target'}?`} confirmLabel="Delete target"
        busy={busy === deleting?.id} error={deleteErr} onConfirm={confirmDelete} onCancel={() => setDeleting(null)}>
        <p>Its stored credentials and API definition are deleted, and so are its {deleting?.schedule_ids.length ?? 0} schedule(s).
          Past scans are kept. CI jobs that scan it by name will fail until it is saved again.</p>
      </ConfirmDialog>
    </>
  )
}
