import { type ChangeEvent, type FormEvent, useEffect, useState } from 'react'
import { api, hasRole } from '../api'
import type { Branding, BrandingBody, BrandingField, LibraryCdnSetting, RelatedHostsSetting } from '../types'
import { Card, errText, Notice } from '../ui'

const MAX_LOGO_BYTES = 200 * 1024
const LOGO_TYPES: Record<string, string> = { png: 'image/png', jpg: 'image/jpeg', jpeg: 'image/jpeg', svg: 'image/svg+xml' }
const SAFE_LOGO = /^(https:\/\/\S+|data:image\/(png|jpeg|svg\+xml);base64,[A-Za-z0-9+/=]+)$/i

const FIELDS: { key: Exclude<BrandingField, 'logo_url'>; label: string; placeholder: string; env: string }[] = [
  { key: 'org_name', label: 'Organization name', placeholder: 'Acme Security', env: 'DAST_REPORT_ORG_NAME' },
  { key: 'report_title', label: 'Report title', placeholder: 'Web Application Security Assessment', env: 'DAST_REPORT_TITLE' },
  { key: 'prepared_for', label: 'Prepared for', placeholder: 'Acme Corp. engineering', env: 'DAST_REPORT_PREPARED_FOR' },
]

function readAsDataUrl(file: File): Promise<string> {
  return new Promise((resolve, reject) => {
    const r = new FileReader()
    r.onload = () => resolve(String(r.result))
    r.onerror = () => reject(new Error('The file could not be read.'))
    r.readAsDataURL(file)
  })
}

function SourceChip({ source }: { source: Branding['source'][BrandingField] | undefined }) {
  if (source === 'env') return <span className="chip warn" title="Set by the deployment's environment">from environment</span>
  if (source === 'settings') return <span className="chip ok">saved here</span>
  return <span className="chip">not set</span>
}

/** Report branding (admin). Stored values win; an empty field falls back to the
 *  DAST_REPORT_* environment variable. */
export function AdminBranding() {
  if (!hasRole('admin')) return null
  return <BrandingEditor />
}

function BrandingEditor() {
  const [current, setCurrent] = useState<Branding | null>(null)
  const [loadErr, setLoadErr] = useState<string | null>(null)
  const [values, setValues] = useState<BrandingBody>({ org_name: '', logo_url: '', report_title: '', prepared_for: '' })
  const [logoErr, setLogoErr] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState<string | null>(null)
  const [ok, setOk] = useState<string | null>(null)

  const apply = (b: Branding) => {
    setCurrent(b)
    // Only values saved here populate the form; environment values stay where they
    // are instead of being copied into settings on the next save.
    const pick = (k: BrandingField) => (b.source[k] === 'settings' ? b[k] : '')
    setValues({ org_name: pick('org_name'), logo_url: pick('logo_url'), report_title: pick('report_title'), prepared_for: pick('prepared_for') })
  }
  useEffect(() => { api.getBranding().then(apply).catch((e) => setLoadErr(errText(e))) }, [])

  const set = (k: BrandingField, v: string) => { setValues((cur) => ({ ...cur, [k]: v })); setOk(null) }

  const onFile = async (e: ChangeEvent<HTMLInputElement>) => {
    setLogoErr(null)
    const file = e.target.files?.[0]
    e.target.value = ''
    if (!file) return
    const ext = file.name.split('.').pop()?.toLowerCase() ?? ''
    const type = Object.values(LOGO_TYPES).includes(file.type) ? file.type : LOGO_TYPES[ext]
    if (!type) { setLogoErr('Use a PNG, JPEG or SVG image.'); return }
    if (file.size > MAX_LOGO_BYTES) { setLogoErr(`That file is ${Math.ceil(file.size / 1024)} KB; the limit is 200 KB.`); return }
    try {
      const raw = await readAsDataUrl(file)
      const b64 = raw.slice(raw.indexOf(',') + 1)
      const uri = `data:${type};base64,${b64}`
      if (uri.length > MAX_LOGO_BYTES) { setLogoErr('Encoded, that image is over 200 KB. Use a smaller file.'); return }
      set('logo_url', uri)
    } catch (e2) { setLogoErr(errText(e2)) }
  }

  const logoInput = values.logo_url.startsWith('data:') ? '' : values.logo_url
  const logoInvalid = !!values.logo_url && !SAFE_LOGO.test(values.logo_url.trim())

  const save = async (e: FormEvent) => {
    e.preventDefault()
    if (logoInvalid) { setErr('The logo must be an https:// URL or an uploaded image.'); return }
    setBusy(true); setErr(null); setOk(null)
    try {
      apply(await api.putBranding({ ...values, logo_url: values.logo_url.trim() }))
      setOk('Branding saved. New reports use it.')
    } catch (e2) { setErr(errText(e2)) } finally { setBusy(false) }
  }

  // Preview what reports will show: a value typed here, else the environment's.
  const eff = (k: BrandingField) => values[k].trim() || (current?.source[k] === 'env' ? current[k] : '')
  const previewLogo = eff('logo_url')
  const logoOk = SAFE_LOGO.test(previewLogo)

  if (loadErr) return <Notice error={loadErr} />
  if (!current) return <p className="muted" role="status"><span className="spinner" /> Loading…</p>

  return (
    <div className="grid g-2" style={{ alignItems: 'start' }}>
      <Card title="Report branding">
        <form onSubmit={save}>
          <p className="hint" style={{ marginTop: 0 }}>
            Shown on report covers and in report emails. Leave a field empty to use the deployment’s environment value, if any.
          </p>
          {FIELDS.map((f) => (
            <div key={f.key}>
              <label className="fld" htmlFor={`brand-${f.key}`}>
                {f.label} <SourceChip source={current.source[f.key]} />
              </label>
              <input id={`brand-${f.key}`} type="text" maxLength={200} placeholder={current.source[f.key] === 'env' ? current[f.key] : f.placeholder}
                value={values[f.key]} aria-describedby={current.source[f.key] === 'env' ? `brand-${f.key}-env` : undefined}
                onChange={(e) => set(f.key, e.target.value)} />
              {current.source[f.key] === 'env' && (
                <div className="hint" id={`brand-${f.key}-env`}>Currently “{current[f.key]}” from <span className="mono">{f.env}</span>. Type a value to override it.</div>
              )}
            </div>
          ))}

          <label className="fld" htmlFor="brand-logo-url">Logo <SourceChip source={current.source.logo_url} /></label>
          <input id="brand-logo-url" type="url" placeholder={values.logo_url.startsWith('data:') ? 'Uploaded image in use' : 'https://example.com/logo.svg'}
            value={logoInput} aria-invalid={(logoInvalid && !values.logo_url.startsWith('data:')) || undefined} aria-describedby="brand-logo-hint"
            onChange={(e) => set('logo_url', e.target.value)} />
          <div className="row" style={{ marginTop: 8, alignItems: 'center' }}>
            <label className="ghost sm" htmlFor="brand-logo-file" style={{ flex: 'none', cursor: 'pointer', border: '1px solid var(--line)', borderRadius: 'var(--r)', padding: '5px 10px', fontSize: 12.5, fontWeight: 600 }}>
              Upload PNG, JPEG or SVG
            </label>
            <input id="brand-logo-file" type="file" accept="image/png,image/jpeg,image/svg+xml,.svg" className="sr-only" onChange={onFile} />
            {values.logo_url && (
              <button type="button" className="ghost sm" style={{ flex: 'none' }} onClick={() => set('logo_url', '')}>Remove logo</button>
            )}
          </div>
          <div className="hint" id="brand-logo-hint">
            {values.logo_url.startsWith('data:')
              ? `Uploaded image, ${Math.ceil(values.logo_url.length / 1024)} KB encoded (max 200 KB).`
              : 'An https:// URL, or upload an image up to 200 KB.'}
            {current.source.logo_url === 'env' && ' Empty uses the environment’s DAST_REPORT_LOGO_URL.'}
          </div>
          <div aria-live="polite"><Notice error={logoErr} /></div>

          <button type="submit" disabled={busy} style={{ marginTop: 16 }}>
            {busy ? <><span className="spinner" /> Saving…</> : 'Save branding'}
          </button>
          <div aria-live="polite"><Notice error={err} ok={ok} /></div>
        </form>
      </Card>

      <Card title="Report cover preview">
        <div className="brand-preview" aria-label="Report cover preview">
          <div className="brand-preview-head">
            {previewLogo && logoOk
              ? <img src={previewLogo} alt={eff('org_name') ? `${eff('org_name')} logo` : 'Logo'} referrerPolicy="no-referrer" />
              : <span className="brand-preview-nologo" aria-hidden="true">{(eff('org_name') || 'N').slice(0, 1).toUpperCase()}</span>}
            <span className="brand-preview-org">{eff('org_name') || 'NovaScan'}</span>
          </div>
          <div className="brand-preview-title">{eff('report_title') || 'Security Assessment Report'}</div>
          {eff('prepared_for') && <div className="brand-preview-for">Prepared for {eff('prepared_for')}</div>}
          <div className="brand-preview-meta">Target: app.example.com · {new Date().toLocaleDateString()}</div>
        </div>
        <p className="hint">Approximate. Reports lay the cover out at page size.</p>
      </Card>
    </div>
  )
}

/** Whether a scan of a domain name looks up the domain's other hosts in public
 *  certificate logs, so the report can name the hosts it did not test. On by default;
 *  some clients forbid sending their domain to third parties. */
export function RelatedHostsSettingCard() {
  const [setting, setSetting] = useState<RelatedHostsSetting | null>(null)
  const [err, setErr] = useState<string | null>(null)
  const [saving, setSaving] = useState(false)
  const admin = hasRole('admin')
  useEffect(() => { api.getRelatedHostsSetting().then(setSetting).catch((e) => setErr(errText(e))) }, [])
  const toggle = async () => {
    if (!setting) return
    setSaving(true); setErr(null)
    try { setSetting(await api.putRelatedHostsSetting(!setting.lookup_enabled)) }
    catch (e) { setErr(errText(e)) }
    finally { setSaving(false) }
  }
  return (
    <Card title="Other hosts of the target" right={setting &&
      <span className="muted" style={{ fontSize: 12 }}>{setting.source === 'default' ? 'default' : `set by ${setting.source === 'env' ? 'the deployment' : 'an admin'}`}</span>}>
      <p className="muted" style={{ margin: '0 0 12px', fontSize: 13 }}>
        After each scan of a domain name, NovaScan lists the domain's other live hosts in the report as
        <b> not tested</b>, so nobody reads a clean report as covering them. Hosts the pages link to are always
        listed. To find hosts nothing links to, it looks the domain up in public certificate logs
        (crt.sh, Cert Spotter): <b>this sends the client's domain name to those services.</b> IP addresses and
        localhost are never looked up.
      </p>
      <Notice error={err} />
      {setting && (
        <label style={{ display: 'flex', gap: 10, alignItems: 'center' }}>
          <input type="checkbox" checked={setting.lookup_enabled} disabled={!admin || saving} onChange={toggle} />
          <span>Look up other hosts in public certificate logs</span>
          {!admin && <span className="hint">Only an admin can change this.</span>}
        </label>
      )}
    </Card>
  )
}

/** Whether the scan's browser may load a page's own scripts, stylesheets and fonts
 *  from public library CDNs. On by default: without it, pages that load jQuery and
 *  the like from a CDN do not run in the crawl, and their forms go untested. */
export function LibraryCdnSettingCard() {
  const [setting, setSetting] = useState<LibraryCdnSetting | null>(null)
  const [err, setErr] = useState<string | null>(null)
  const [saving, setSaving] = useState(false)
  const admin = hasRole('admin')
  useEffect(() => { api.getLibraryCdnSetting().then(setSetting).catch((e) => setErr(errText(e))) }, [])
  const toggle = async () => {
    if (!setting) return
    setSaving(true); setErr(null)
    try { setSetting(await api.putLibraryCdnSetting(!setting.enabled)) }
    catch (e) { setErr(errText(e)) }
    finally { setSaving(false) }
  }
  return (
    <Card title="Page libraries from public CDNs" right={setting &&
      <span className="muted" style={{ fontSize: 12 }}>{setting.source === 'default' ? 'default' : `set by ${setting.source === 'env' ? 'the deployment' : 'an admin'}`}</span>}>
      <p className="muted" style={{ margin: '0 0 12px', fontSize: 13 }}>
        Many sites load jQuery, Bootstrap or fonts from a public CDN. If the scan&apos;s browser cannot fetch them,
        the page&apos;s scripts never run and the forms they send are never found or tested. When this is on, the
        browser may download <b>scripts, stylesheets and fonts only</b> from the CDNs below, without the
        target&apos;s cookies or login headers. Nothing is ever tested on them, and each report lists the ones used.
      </p>
      {setting && <p className="mono" style={{ margin: '0 0 12px', fontSize: 12 }}>{setting.hosts.join(' · ')}</p>}
      <Notice error={err} />
      {setting && (
        <label style={{ display: 'flex', gap: 10, alignItems: 'center' }}>
          <input type="checkbox" checked={setting.enabled} disabled={!admin || saving} onChange={toggle} />
          <span>Let the scan browser load page libraries from these CDNs</span>
          {!admin && <span className="hint">Only an admin can change this.</span>}
        </label>
      )}
    </Card>
  )
}
