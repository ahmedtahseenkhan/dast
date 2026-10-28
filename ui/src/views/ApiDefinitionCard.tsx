import { type ChangeEvent, useEffect, useId, useMemo, useState } from 'react'
import { api } from '../api'
import { Card, Notice } from '../ui'
import { definitionLabel } from './Targets'
import type {
  ApiDefinitionBody, ApiDefinitionFormat, ApiDefinitionPreview, ApiDefinitionSummary,
  ApiEndpoint, ApiInferResult, EndpointSelector,
} from '../types'

/** A file the operator picked, held in memory until the scan starts. */
export interface PickedFile { name: string; content: string }

const METHODS = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'] as const
const PAGE = 25

/** How a scheme's credential is supplied, in the words of our own auth tabs, so the
 *  operator can act on a detected scheme instead of decoding OpenAPI vocabulary. */
const SCHEME_HELP: Record<string, string> = {
  bearer: 'Use the “API token (Bearer / JWT)” tab below.',
  apikey: 'Use the “API token” tab below and set the header name.',
  basic: 'Use the “Username & password” tab below — it sends HTTP Basic.',
  digest: 'Use the “HTTP Digest” tab below.',
  oauth2: 'Use the “OAuth 2.0” tab below (client ID and secret).',
  openidconnect: 'Obtain a token from your identity provider and paste it in the “API token” tab.',
  unknown: 'This scheme is not one the scanner can supply automatically.',
}

/** Upload an API definition, then show what it declares: the endpoints (pick which
 *  to test) and the authentication it expects.
 *
 *  Write methods start unselected on purpose. A POST or DELETE from a spec is a real
 *  change to a real API — creating rows, deleting records — so testing them is an
 *  explicit choice, not a default the operator discovers afterwards. */
export function ApiDefinitionCard({
  baseUrl, definition, setDefinition, format, setFormat, postmanEnv, setPostmanEnv,
  selected, setSelected, preview, setPreview, storedSummary, onFileError,
  sourceUrl, setSourceUrl,
}: {
  baseUrl: string
  definition: PickedFile | null
  setDefinition: (f: PickedFile | null) => void
  format: ApiDefinitionFormat
  setFormat: (f: ApiDefinitionFormat) => void
  postmanEnv: PickedFile | null
  setPostmanEnv: (f: PickedFile | null) => void
  selected: Set<string>
  setSelected: (s: Set<string>) => void
  preview: ApiDefinitionPreview | null
  setPreview: (p: ApiDefinitionPreview | null) => void
  storedSummary?: ApiDefinitionSummary | null
  onFileError: (message: string) => void
  sourceUrl: string
  setSourceUrl: (url: string) => void
}) {
  const [tab, setTab] = useState<'file' | 'endpoints' | 'auth'>('file')
  const [previewErr, setPreviewErr] = useState<string | null>(null)
  const [loading, setLoading] = useState(false)
  const [search, setSearch] = useState('')
  const [methodFilter, setMethodFilter] = useState<string | null>(null)
  const [page, setPage] = useState(0)
  const fileId = useId()
  const formatId = useId()
  const envId = useId()
  // A HAR converted to an inferred OpenAPI document, waiting for the operator to
  // download it or adopt it as this scan's definition.
  const [inferred, setInferred] = useState<ApiInferResult | null>(null)
  const [inferring, setInferring] = useState(false)
  const [inferErr, setInferErr] = useState<string | null>(null)
  useEffect(() => { setInferred(null); setInferErr(null) }, [definition])

  async function inferOpenApi() {
    if (!definition) return
    setInferring(true); setInferErr(null)
    try { setInferred(await api.inferApiDefinition(definition.content, baseUrl.trim())) }
    catch (e) { setInferErr(String(e instanceof Error ? e.message : e)) }
    finally { setInferring(false) }
  }
  const inferredName = () => `${(definition?.name ?? 'capture').replace(/\.har$/i, '')}.openapi.json`
  function downloadInferred() {
    if (!inferred) return
    const blob = new Blob([JSON.stringify(inferred.openapi, null, 2)], { type: 'application/json' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url; a.download = inferredName()
    document.body.appendChild(a); a.click(); a.remove()
    setTimeout(() => URL.revokeObjectURL(url), 1000)
  }
  function adoptInferred() {
    if (!inferred) return
    // Swapping the definition re-runs the preview above, so the endpoint list now
    // shows templated routes (/users/{userId}) instead of every recorded URL.
    setFormat('openapi')
    setDefinition({ name: inferredName(), content: JSON.stringify(inferred.openapi, null, 2) })
  }

  // Parse on the server as soon as there is something to parse: the operator sees
  // the endpoints without a second click, and a document we cannot read says so
  // here rather than at scan time.
  useEffect(() => {
    if (!definition) { setPreview(null); setPreviewErr(null); return }
    let cancelled = false
    const body: ApiDefinitionBody = {
      format, content: definition.content, filename: definition.name,
      ...(postmanEnv ? { environment: postmanEnv.content } : {}),
    }
    setLoading(true)
    api.previewApiDefinition(body, baseUrl.trim())
      .then((p) => {
        if (cancelled) return
        setPreview(p)
        setPreviewErr(null)
        // Read endpoints on by default; writes off until asked for.
        setSelected(new Set(p.endpoints.filter((e) => !e.writes).map((e) => e.key)))
        setTab(p.endpoints.length ? 'endpoints' : 'file')
      })
      .catch((e: unknown) => {
        if (cancelled) return
        setPreview(null)
        setPreviewErr(String(e instanceof Error ? e.message : e))
      })
      .finally(() => { if (!cancelled) setLoading(false) })
    return () => { cancelled = true }
    // baseUrl is deliberately excluded: re-parsing on every keystroke of the URL
    // would throw away the operator's endpoint selection mid-edit.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [definition, postmanEnv, format])

  async function readFile(e: ChangeEvent<HTMLInputElement>, set: (v: PickedFile | null) => void) {
    const file = e.target.files?.[0]
    if (!file) { set(null); return }
    if (file.size > 10 * 1024 * 1024) {
      onFileError('The API definition is larger than 10 MB.')
      e.target.value = ''
      return
    }
    set({ name: file.name, content: await file.text() })
  }

  const endpoints = preview?.endpoints ?? []
  const shown = useMemo(() => {
    const q = search.trim().toLowerCase()
    return endpoints.filter((e) =>
      (!methodFilter || e.method === methodFilter) &&
      (!q || e.path.toLowerCase().includes(q) || e.summary.toLowerCase().includes(q)))
  }, [endpoints, search, methodFilter])
  const pages = Math.max(1, Math.ceil(shown.length / PAGE))
  const pageItems = shown.slice(page * PAGE, page * PAGE + PAGE)
  const counts = useMemo(() => {
    const c: Record<string, number> = {}
    for (const e of endpoints) c[e.method] = (c[e.method] ?? 0) + 1
    return c
  }, [endpoints])

  function toggle(key: string) {
    const next = new Set(selected)
    if (next.has(key)) next.delete(key)
    else next.add(key)
    setSelected(next)
  }
  function setMany(items: ApiEndpoint[], on: boolean) {
    const next = new Set(selected)
    for (const e of items) { if (on) next.add(e.key); else next.delete(e.key) }
    setSelected(next)
  }

  const allShownOn = pageItems.length > 0 && pageItems.every((e) => selected.has(e.key))
  const writesSelected = endpoints.filter((e) => e.writes && selected.has(e.key)).length

  return (
    <Card title="API definition">
      <p className="muted" style={{ marginTop: 0 }}>
        Upload the API&apos;s OpenAPI / Swagger document, Postman collection or HAR capture.
        The scan then tests every endpoint and parameter it declares instead of crawling —
        set the target URL above to the API&apos;s base URL.
      </p>

      <div className="seg" style={{ marginBottom: 14 }}>
        <button type="button" className={tab === 'file' ? 'on' : ''} onClick={() => setTab('file')}>
          File
        </button>
        <button type="button" className={tab === 'endpoints' ? 'on' : ''}
          onClick={() => setTab('endpoints')} disabled={!preview}>
          Endpoints {preview ? `(${endpoints.length})` : ''}
        </button>
        <button type="button" className={tab === 'auth' ? 'on' : ''}
          onClick={() => setTab('auth')} disabled={!preview}>
          Authentication {preview?.auth_schemes.length ? `(${preview.auth_schemes.length})` : ''}
        </button>
      </div>

      {tab === 'file' && (
        <>
          <div className="seg" style={{ marginBottom: 12 }}>
            <button type="button" className={!sourceUrl ? 'on' : ''}
              onClick={() => setSourceUrl('')}>Upload a file</button>
            <button type="button" className={sourceUrl ? 'on' : ''}
              onClick={() => setSourceUrl(sourceUrl || 'https://')}>From a URL</button>
          </div>

          {sourceUrl ? (
            <>
              <label className="fld" htmlFor="def-url">Definition URL</label>
              <input id="def-url" type="text" value={sourceUrl}
                placeholder="https://api.example.com/openapi.json"
                onChange={(e) => setSourceUrl(e.target.value)} />
              <p className="hint">
                Fetched at the start of every scan, so a schedule or a pipeline always
                tests the API as it is described now. An uploaded file is a snapshot:
                routes added since would go untested while the report still read clean.
                The URL&apos;s host must be authorized, like any other request.
              </p>
            </>
          ) : (
          <>
          {storedSummary && !definition && (
            <p className="hint">Stored: {definitionLabel(storedSummary)}
              {storedSummary.filename ? ` (${storedSummary.filename})` : ''}. Choose a file to replace it.</p>
          )}
          <div className="row">
            <div>
              <label className="fld" htmlFor={fileId}>Definition file</label>
              <input id={fileId} type="file" accept=".json,.yaml,.yml,.har,.graphql,.gql,.txt,.wsdl,.xml,.raml,.wadl"
                onChange={(e) => readFile(e, setDefinition)} />
            </div>
            <div style={{ flex: '0 0 180px' }}>
              <label className="fld" htmlFor={formatId}>Format</label>
              <select id={formatId} value={format}
                onChange={(e) => setFormat(e.target.value as ApiDefinitionFormat)}>
                <option value="auto">Detect automatically</option>
                <option value="openapi">OpenAPI / Swagger</option>
                <option value="postman">Postman collection</option>
                <option value="har">HAR capture</option>
                <option value="graphql">GraphQL schema (SDL or introspection)</option>
                <option value="wsdl">SOAP WSDL</option>
                <option value="raml">RAML</option>
                <option value="wadl">WADL</option>
              </select>
            </div>
          </div>
          {definition && (format === 'postman' || /postman/i.test(definition.name)) && (
            <>
              <label className="fld" htmlFor={envId}>Postman environment (optional)</label>
              <input id={envId} type="file" accept=".json"
                onChange={(e) => readFile(e, setPostmanEnv)} />
            </>
          )}
          {loading && <p className="hint">Reading the definition…</p>}
          {definition && !loading && !previewErr && (
            <p className="hint">
              {definition.name} · {(definition.content.length / 1024).toFixed(0)} KB
              {preview ? ` — ${endpoints.length} endpoints, ${preview.inputs} inputs` : ''}
            </p>
          )}
          {definition && preview?.format === 'har' && !loading && (
            <div className="notice" style={{ marginTop: 10 }}>
              {!inferred ? (
                <>
                  <strong>This is a recording, not a specification.</strong> Each visited URL is its own
                  endpoint, so <code>/users/41</code> and <code>/users/42</code> are tested twice and nothing is
                  typed. Converting infers the routes (<code>/users/{'{userId}'}</code>), parameter types and
                  required fields from the traffic. Nothing is stored, and no token, cookie or password from the
                  capture is copied into the result.
                  <div style={{ marginTop: 8 }}>
                    <button type="button" className="sm" disabled={inferring} onClick={inferOpenApi}>
                      {inferring ? <span className="spinner" /> : null} Convert to OpenAPI
                    </button>
                  </div>
                </>
              ) : (
                <>
                  <strong>Inferred {inferred.operations} operation{inferred.operations === 1 ? '' : 's'}</strong>{' '}
                  from {inferred.samples} request{inferred.samples === 1 ? '' : 's'}
                  {Object.keys(inferred.skipped).length > 0 && (
                    <> (skipped {Object.entries(inferred.skipped).map(([why, n]) => `${n} ${why.replace('_', ' ')}`).join(', ')})</>
                  )}. Review it before treating it as the API&apos;s contract.
                  {inferred.warnings.length > 0 && (
                    <ul className="hint" style={{ margin: '6px 0 0' }}>
                      {inferred.warnings.map((w) => <li key={w}>{w}</li>)}
                    </ul>
                  )}
                  <div style={{ display: 'flex', gap: 8, marginTop: 8, flexWrap: 'wrap' }}>
                    <button type="button" className="sm" onClick={adoptInferred}>Use it for this scan</button>
                    <button type="button" className="ghost sm" onClick={downloadInferred}>Download {inferredName()}</button>
                  </div>
                </>
              )}
              {inferErr && <div role="alert" style={{ marginTop: 8 }}><Notice error={inferErr} /></div>}
            </div>
          )}
          </>
          )}
        </>
      )}

      {previewErr && <div role="alert"><Notice error={previewErr} /></div>}

      {tab === 'endpoints' && preview && (
        <>
          <div className="row" style={{ alignItems: 'flex-end', gap: 10 }}>
            <div className="seg">
              <button type="button" className={methodFilter === null ? 'on' : ''}
                onClick={() => { setMethodFilter(null); setPage(0) }}>All {endpoints.length}</button>
              {METHODS.filter((m) => counts[m]).map((m) => (
                <button key={m} type="button" className={methodFilter === m ? 'on' : ''}
                  onClick={() => { setMethodFilter(m); setPage(0) }}>{m} {counts[m]}</button>
              ))}
            </div>
            <div style={{ flex: 1 }}>
              <input type="text" value={search} placeholder="Search paths"
                onChange={(e) => { setSearch(e.target.value); setPage(0) }} />
            </div>
          </div>

          <div className="notice" style={{ margin: '12px 0' }}>
            <strong>{selected.size} / {endpoints.length} endpoints selected.</strong>{' '}
            {writesSelected > 0
              ? `${writesSelected} of them write (POST/PUT/PATCH/DELETE) — they will create, change or delete real data.`
              : 'Write methods are unselected: testing them changes real data, so tick them only against an environment you can afford to modify.'}
          </div>

          <table className="tbl">
            <thead>
              <tr>
                <th style={{ width: 34 }}>
                  <input type="checkbox" checked={allShownOn} aria-label="Select all shown"
                    onChange={(e) => setMany(pageItems, e.target.checked)} />
                </th>
                <th style={{ width: 90 }}>Method</th>
                <th>Path</th>
                <th style={{ width: 120 }}>Auth</th>
                <th style={{ width: 70 }}>Inputs</th>
              </tr>
            </thead>
            <tbody>
              {pageItems.map((e) => (
                <tr key={e.key}>
                  <td>
                    <input type="checkbox" checked={selected.has(e.key)}
                      aria-label={`Test ${e.key}`} onChange={() => toggle(e.key)} />
                  </td>
                  <td>
                    <span className={`badge sev-${e.writes ? 'medium' : 'info'}`}>{e.method}</span>
                  </td>
                  <td>
                    <code>{e.path}</code>
                    {e.deprecated && <span className="chip warn" style={{ marginLeft: 6 }}>deprecated</span>}
                    {e.summary && <div className="muted" style={{ fontSize: 12 }}>{e.summary}</div>}
                  </td>
                  <td className="muted" style={{ fontSize: 12 }}>{e.auth.join(', ') || '—'}</td>
                  <td className="muted">{e.inputs}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {shown.length === 0 && <p className="hint">No endpoint matches that filter.</p>}
          {pages > 1 && (
            <div className="row" style={{ justifyContent: 'flex-end', gap: 8, marginTop: 10 }}>
              <button type="button" className="sm" disabled={page === 0}
                onClick={() => setPage((p) => p - 1)}>Previous</button>
              <span className="muted" style={{ alignSelf: 'center' }}>{page + 1} of {pages}</span>
              <button type="button" className="sm" disabled={page + 1 >= pages}
                onClick={() => setPage((p) => p + 1)}>Next</button>
            </div>
          )}
          {preview.warnings.length > 0 && (
            <ul className="hint" style={{ marginTop: 12 }}>
              {preview.warnings.map((w) => <li key={w}>{w}</li>)}
            </ul>
          )}
        </>
      )}

      {tab === 'auth' && preview && (
        <>
          {preview.auth_schemes.length === 0 ? (
            <p className="muted" style={{ marginTop: 0 }}>
              This definition declares no authentication. If the API does need credentials,
              configure them in “Authenticated scan” below — otherwise every request comes
              back 401 and the scan will look clean when it tested nothing.
            </p>
          ) : (
            <>
              <p className="muted" style={{ marginTop: 0 }}>
                The definition says its endpoints expect the following. It carries no
                credentials — supply them in “Authenticated scan” below.
              </p>
              {preview.auth_schemes.map((s) => (
                <div className="notice" key={s.name} style={{ marginBottom: 10 }}>
                  <strong>{s.name}</strong> <span className="chip">{s.type}</span>
                  <div className="muted" style={{ fontSize: 12.5, marginTop: 4 }}>
                    {s.type === 'apikey' && s.parameter
                      ? <>Sent as <code>{s.parameter}</code> in the {s.location ?? 'header'}. </>
                      : null}
                    {s.token_url ? <>Token endpoint: <code>{s.token_url}</code>. </> : null}
                    {SCHEME_HELP[s.type] ?? ''}
                  </div>
                </div>
              ))}
            </>
          )}
        </>
      )}
    </Card>
  )
}

/** The selection to send with a scan: the explicit list, or [] meaning "everything"
 *  when nothing was deselected — so a definition that grows later is still fully
 *  tested rather than pinned to the endpoints that existed at upload time. */
export function endpointFilterFor(
  preview: ApiDefinitionPreview | null, selected: Set<string>,
): EndpointSelector[] {
  if (!preview || preview.endpoints.length === 0) return []
  if (selected.size === preview.endpoints.length) return []
  return preview.endpoints
    .filter((e) => selected.has(e.key))
    .map((e) => ({ method: e.method, path: e.path }))
}
