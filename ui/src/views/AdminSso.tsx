import { type FormEvent, type ReactNode, useCallback, useEffect, useId, useRef, useState } from 'react'
import { api } from '../api'
import type { ApiToken, OidcConfig, Role, SamlConfig, ScimToken, Workspace } from '../types'
import { Card, ConfirmDialog, CopyButton, Empty, errText, fmtDateTime, Icon, Notice, relTime } from '../ui'

const ROLES: Role[] = ['viewer', 'operator', 'admin']

/* ------------------------------------------------------------ helpers */

type KvRow = { id: number; k: string; v: string }
let rowSeq = 0
const toRows = (m: Record<string, string> | null | undefined): KvRow[] =>
  Object.entries(m ?? {}).map(([k, v]) => ({ id: ++rowSeq, k, v }))

/** Rows → object, or an error naming the problem (blank or repeated keys). */
function rowsToMap(rows: KvRow[], what: string): { map: Record<string, string> } | { error: string } {
  const map: Record<string, string> = {}
  for (const r of rows) {
    const k = r.k.trim()
    if (!k && !r.v) continue
    if (!k) return { error: `${what}: every row needs a value on the left.` }
    if (!r.v) return { error: `${what}: choose a value for "${k}".` }
    if (k in map) return { error: `${what}: "${k}" appears more than once.` }
    map[k] = r.v
  }
  return { map }
}

const splitList = (s: string): string[] => s.split(/[\s,]+/).map((x) => x.trim()).filter(Boolean)
const orNull = (s: string): string | null => (s.trim() ? s.trim() : null)

/** Editable key → value rows; the value is chosen from `options`. */
function KeyValueRows({ label, keyLabel, valueLabel, rows, setRows, options, keyPlaceholder, hint }: {
  label: string; keyLabel: string; valueLabel: string; rows: KvRow[]; setRows: (r: KvRow[]) => void
  options: { value: string; label: string }[]; keyPlaceholder?: string; hint?: ReactNode
}) {
  const base = useId()
  const update = (id: number, patch: Partial<KvRow>) => setRows(rows.map((r) => (r.id === id ? { ...r, ...patch } : r)))
  return (
    <fieldset style={{ border: 0, padding: 0, margin: '12px 0 0' }}>
      <legend className="fld" style={{ margin: '0 0 2px', padding: 0, fontSize: 12.5, fontWeight: 550, color: 'var(--ink-2)' }}>{label}</legend>
      {hint && <p className="hint" style={{ marginTop: 0 }}>{hint}</p>}
      {rows.length === 0 && <p className="hint" style={{ marginTop: 0 }}>No mappings.</p>}
      {rows.map((r, i) => {
        const known = options.some((o) => o.value === r.v)
        return (
          <div className="kvrow" key={r.id}>
            <div>
              <label className="sr-only" htmlFor={`${base}-k-${r.id}`}>{keyLabel} {i + 1}</label>
              <input id={`${base}-k-${r.id}`} type="text" value={r.k} placeholder={keyPlaceholder}
                onChange={(e) => update(r.id, { k: e.target.value })} />
            </div>
            <div>
              <label className="sr-only" htmlFor={`${base}-v-${r.id}`}>{valueLabel} {i + 1}</label>
              <select id={`${base}-v-${r.id}`} value={r.v} onChange={(e) => update(r.id, { v: e.target.value })}
                aria-invalid={(!!r.v && !known) || undefined}>
                <option value="">Choose…</option>
                {options.map((o) => <option key={o.value} value={o.value}>{o.label}</option>)}
                {r.v && !known && <option value={r.v}>Unknown: {r.v}</option>}
              </select>
            </div>
            <button type="button" className="icon sm" aria-label={`Remove ${keyLabel.toLowerCase()} ${r.k || i + 1}`}
              title="Remove" onClick={() => setRows(rows.filter((x) => x.id !== r.id))}>
              <Icon.trash />
            </button>
          </div>
        )
      })}
      <button type="button" className="ghost sm" style={{ marginTop: 8 }}
        onClick={() => setRows([...rows, { id: ++rowSeq, k: '', v: '' }])}>
        Add mapping
      </button>
    </fieldset>
  )
}

/** A server-computed URL the admin gives to the identity provider. */
function ReadOnlyUrl({ label, value }: { label: string; value: string | null }) {
  const id = useId()
  return (
    <div style={{ marginTop: 12 }}>
      <div className="fld" id={id} style={{ margin: '0 0 5px', fontSize: 12.5, fontWeight: 550, color: 'var(--ink-2)' }}>{label}</div>
      {value ? (
        <div className="readonly-url">
          <code aria-labelledby={id}>{value}</code>
          <CopyButton text={value} />
        </div>
      ) : (
        <p className="hint" style={{ marginTop: 0 }}>Not available: set <span className="mono">DAST_PUBLIC_URL</span> on the API server.</p>
      )}
    </div>
  )
}

function Field({ id, label, children, hint }: { id: string; label: ReactNode; children: ReactNode; hint?: ReactNode }) {
  return (
    <div>
      <label className="fld" htmlFor={id}>{label}</label>
      {children}
      {hint && <p className="hint">{hint}</p>}
    </div>
  )
}

const DISPLAY_NAME_MAX = 60

/** The login button label, previewed as users will read it. */
function DisplayNameField({ id, value, setValue, fallback }: {
  id: string; value: string; setValue: (v: string) => void; fallback: string
}) {
  const tooLong = value.trim().length > DISPLAY_NAME_MAX
  return (
    <Field id={id} label={<>Button name <span className="muted">(optional)</span></>}
      hint={tooLong
        ? <span style={{ color: 'var(--crit)' }}>Use at most {DISPLAY_NAME_MAX} characters.</span>
        : <>The login page shows &ldquo;Sign in with {value.trim() || fallback}&rdquo;.</>}>
      <input id={id} type="text" maxLength={DISPLAY_NAME_MAX + 20} placeholder={fallback} value={value}
        aria-invalid={tooLong || undefined} onChange={(e) => setValue(e.target.value)} />
    </Field>
  )
}

/* -------------------------------------------------------------- page */

export function AdminSso() {
  const [workspaces, setWorkspaces] = useState<Workspace[]>([])
  const [wsErr, setWsErr] = useState<string | null>(null)
  useEffect(() => {
    api.listWorkspaces().then(setWorkspaces).catch((e) => setWsErr(`Workspaces could not be loaded: ${errText(e)}`))
  }, [])
  const wsOptions = workspaces.map((w) => ({ value: w.id, label: w.name }))
  return (
    <div className="grid">
      <Notice error={wsErr} />
      <div className="grid g-2" style={{ alignItems: 'start' }}>
        <OidcForm wsOptions={wsOptions} />
        <SamlForm wsOptions={wsOptions} />
      </div>
      <ScimSection />
    </div>
  )
}

const roleOptions = ROLES.map((r) => ({ value: r, label: r }))

function OidcForm({ wsOptions }: { wsOptions: { value: string; label: string }[] }) {
  const [cfg, setCfg] = useState<OidcConfig | null>(null)
  const [loadErr, setLoadErr] = useState<string | null>(null)
  const [enabled, setEnabled] = useState(false)
  const [displayName, setDisplayName] = useState('')
  const [issuer, setIssuer] = useState('')
  const [clientId, setClientId] = useState('')
  const [secret, setSecret] = useState('')
  const [scopes, setScopes] = useState('')
  const [roleClaim, setRoleClaim] = useState('')
  const [roleRows, setRoleRows] = useState<KvRow[]>([])
  const [defaultRole, setDefaultRole] = useState<Role>('viewer')
  const [domains, setDomains] = useState('')
  const [autoProvision, setAutoProvision] = useState(false)
  const [groupClaim, setGroupClaim] = useState('')
  const [groupRows, setGroupRows] = useState<KvRow[]>([])
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState<string | null>(null)
  const [ok, setOk] = useState<string | null>(null)

  const apply = useCallback((c: OidcConfig) => {
    setCfg(c)
    setEnabled(c.enabled); setDisplayName(c.display_name ?? ''); setIssuer(c.issuer); setClientId(c.client_id); setSecret('')
    setScopes(c.scopes.join(' ')); setRoleClaim(c.role_claim ?? ''); setRoleRows(toRows(c.role_mapping))
    setDefaultRole((ROLES as string[]).includes(c.default_role) ? (c.default_role as Role) : 'viewer')
    setDomains(c.allowed_domains.join(', ')); setAutoProvision(c.auto_provision)
    setGroupClaim(c.group_claim ?? ''); setGroupRows(toRows(c.group_workspace_mapping))
  }, [])
  useEffect(() => {
    api.getOidcConfig().then(apply).catch((e) => setLoadErr(errText(e)))
  }, [apply])

  const save = async (e: FormEvent) => {
    e.preventDefault()
    setErr(null); setOk(null)
    if (displayName.trim().length > DISPLAY_NAME_MAX) { setErr(`Button name: use at most ${DISPLAY_NAME_MAX} characters.`); return }
    const roles = rowsToMap(roleRows, 'Role mapping')
    if ('error' in roles) { setErr(roles.error); return }
    const groups = rowsToMap(groupRows, 'Group to workspace mapping')
    if ('error' in groups) { setErr(groups.error); return }
    setBusy(true)
    try {
      const saved = await api.putOidcConfig({
        enabled, display_name: orNull(displayName), issuer: issuer.trim(), client_id: clientId.trim(),
        client_secret: secret ? secret : null,
        scopes: splitList(scopes), role_claim: orNull(roleClaim),
        role_mapping: roles.map as Record<string, Role>, default_role: defaultRole,
        allowed_domains: splitList(domains), auto_provision: autoProvision,
        group_claim: orNull(groupClaim), group_workspace_mapping: groups.map,
      })
      apply(saved)
      setOk(`OpenID Connect settings saved${saved.enabled ? ' and enabled' : ''}.`)
    } catch (e2) { setErr(errText(e2)) } finally { setBusy(false) }
  }

  const p = 'oidc'
  return (
    <Card title="OpenID Connect" right={cfg && <span className={`chip ${cfg.enabled ? 'ok' : ''}`}>{cfg.enabled ? 'enabled' : 'off'}</span>}>
      <Notice error={loadErr} />
      {!cfg ? (!loadErr && <div role="status" className="muted"><span className="spinner" /> Loading…</div>) : (
        <form onSubmit={save}>
          <ReadOnlyUrl label="Redirect URI (register this with your identity provider)" value={cfg.redirect_uri} />
          <label className="check" style={{ marginTop: 14 }}>
            <input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} />
            Enable OpenID Connect sign-in
          </label>
          <DisplayNameField id={`${p}-display`} value={displayName} setValue={setDisplayName} fallback="OpenID Connect" />
          <Field id={`${p}-issuer`} label="Issuer URL" hint="The https URL whose /.well-known/openid-configuration describes your provider.">
            <input id={`${p}-issuer`} type="url" placeholder="https://login.example.com/" value={issuer}
              aria-invalid={(enabled && !!issuer && !/^https:\/\//i.test(issuer)) || undefined}
              onChange={(e) => setIssuer(e.target.value)} />
          </Field>
          <Field id={`${p}-client`} label="Client ID">
            <input id={`${p}-client`} type="text" autoComplete="off" value={clientId} onChange={(e) => setClientId(e.target.value)} />
          </Field>
          <Field id={`${p}-secret`}
            label={<>Client secret {cfg.client_secret_set ? <span className="chip ok" style={{ marginLeft: 6 }}>set</span> : <span className="chip warn" style={{ marginLeft: 6 }}>not set</span>}</>}
            hint={cfg.client_secret_set ? 'Stored and never shown. Leave empty to keep it; type a new one to replace it.' : 'Required to enable sign-in.'}>
            <input id={`${p}-secret`} type="password" autoComplete="new-password" value={secret}
              placeholder={cfg.client_secret_set ? '•••••••• (unchanged)' : ''} onChange={(e) => setSecret(e.target.value)} />
          </Field>
          <Field id={`${p}-scopes`} label="Scopes" hint="Space or comma separated.">
            <input id={`${p}-scopes`} type="text" value={scopes} onChange={(e) => setScopes(e.target.value)} />
          </Field>
          <Field id={`${p}-domains`} label="Allowed email domains" hint="Comma separated. Empty allows any verified email.">
            <input id={`${p}-domains`} type="text" placeholder="example.com, example.org" value={domains} onChange={(e) => setDomains(e.target.value)} />
          </Field>
          <label className="check" style={{ marginTop: 12 }}>
            <input type="checkbox" checked={autoProvision} onChange={(e) => setAutoProvision(e.target.checked)} />
            Create an account on first sign-in (auto-provision)
          </label>
          <div className="section-label">Roles</div>
          <Field id={`${p}-role-claim`} label="Role claim" hint="The ID token claim holding role or group values. Empty: everyone gets the default role.">
            <input id={`${p}-role-claim`} type="text" placeholder="roles" value={roleClaim} onChange={(e) => setRoleClaim(e.target.value)} />
          </Field>
          <KeyValueRows label="Role mapping" keyLabel="Claim value" valueLabel="Role" rows={roleRows} setRows={setRoleRows}
            options={roleOptions} keyPlaceholder="claim value, e.g. novascan-admins" />
          <Field id={`${p}-default-role`} label="Default role">
            <select id={`${p}-default-role`} value={defaultRole} onChange={(e) => setDefaultRole(e.target.value as Role)}>
              {ROLES.map((r) => <option key={r} value={r}>{r}</option>)}
            </select>
          </Field>
          <div className="section-label">Workspaces</div>
          <Field id={`${p}-group-claim`} label="Group claim">
            <input id={`${p}-group-claim`} type="text" placeholder="groups" value={groupClaim} onChange={(e) => setGroupClaim(e.target.value)} />
          </Field>
          <KeyValueRows label="Group to workspace mapping" keyLabel="Group" valueLabel="Workspace" rows={groupRows} setRows={setGroupRows}
            options={wsOptions} keyPlaceholder="group name" />
          <button type="submit" disabled={busy} style={{ marginTop: 16 }}>
            {busy ? <><span className="spinner" /> Saving…</> : 'Save OpenID Connect'}
          </button>
          <div aria-live="polite"><Notice error={err} ok={ok} /></div>
        </form>
      )}
    </Card>
  )
}

function SamlForm({ wsOptions }: { wsOptions: { value: string; label: string }[] }) {
  const [cfg, setCfg] = useState<SamlConfig | null>(null)
  const [loadErr, setLoadErr] = useState<string | null>(null)
  const [enabled, setEnabled] = useState(false)
  const [displayName, setDisplayName] = useState('')
  const [idpEntity, setIdpEntity] = useState('')
  const [idpUrl, setIdpUrl] = useState('')
  const [cert, setCert] = useState('')
  const [spEntity, setSpEntity] = useState('')
  const [attrEmail, setAttrEmail] = useState('')
  const [attrRole, setAttrRole] = useState('')
  const [attrGroups, setAttrGroups] = useState('')
  const [roleRows, setRoleRows] = useState<KvRow[]>([])
  const [defaultRole, setDefaultRole] = useState<Role>('viewer')
  const [autoProvision, setAutoProvision] = useState(false)
  const [groupRows, setGroupRows] = useState<KvRow[]>([])
  const [signed, setSigned] = useState(true)
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState<string | null>(null)
  const [ok, setOk] = useState<string | null>(null)

  const apply = useCallback((c: SamlConfig) => {
    setCfg(c)
    setEnabled(c.enabled); setDisplayName(c.display_name ?? ''); setIdpEntity(c.idp_entity_id); setIdpUrl(c.idp_sso_url); setCert(c.idp_x509_cert)
    setSpEntity(c.sp_entity_id); setAttrEmail(c.attribute_email ?? ''); setAttrRole(c.attribute_role ?? '')
    setAttrGroups(c.attribute_groups ?? ''); setRoleRows(toRows(c.role_mapping))
    setDefaultRole((ROLES as string[]).includes(c.default_role) ? (c.default_role as Role) : 'viewer')
    setAutoProvision(c.auto_provision); setGroupRows(toRows(c.group_workspace_mapping)); setSigned(c.want_assertions_signed)
  }, [])
  useEffect(() => {
    api.getSamlConfig().then(apply).catch((e) => setLoadErr(errText(e)))
  }, [apply])

  const save = async (e: FormEvent) => {
    e.preventDefault()
    setErr(null); setOk(null)
    if (displayName.trim().length > DISPLAY_NAME_MAX) { setErr(`Button name: use at most ${DISPLAY_NAME_MAX} characters.`); return }
    const roles = rowsToMap(roleRows, 'Role mapping')
    if ('error' in roles) { setErr(roles.error); return }
    const groups = rowsToMap(groupRows, 'Group to workspace mapping')
    if ('error' in groups) { setErr(groups.error); return }
    setBusy(true)
    try {
      // The API reports the effective SP entity id (the metadata URL by default);
      // echoing that default back would pin it, so send null to keep following it.
      const sp = spEntity.trim()
      const saved = await api.putSamlConfig({
        enabled, display_name: orNull(displayName), idp_entity_id: idpEntity.trim(), idp_sso_url: idpUrl.trim(), idp_x509_cert: cert.trim(),
        sp_entity_id: !sp || sp === cfg?.metadata_url ? null : sp,
        attribute_email: orNull(attrEmail), attribute_role: orNull(attrRole), attribute_groups: orNull(attrGroups),
        role_mapping: roles.map as Record<string, Role>, default_role: defaultRole,
        auto_provision: autoProvision, group_workspace_mapping: groups.map, want_assertions_signed: signed,
      })
      apply(saved)
      setOk(`SAML settings saved${saved.enabled ? ' and enabled' : ''}.`)
    } catch (e2) { setErr(errText(e2)) } finally { setBusy(false) }
  }

  const p = 'saml'
  return (
    <Card title="SAML 2.0" right={cfg && <span className={`chip ${cfg.enabled ? 'ok' : ''}`}>{cfg.enabled ? 'enabled' : 'off'}</span>}>
      <Notice error={loadErr} />
      {!cfg ? (!loadErr && <div role="status" className="muted"><span className="spinner" /> Loading…</div>) : (
        <form onSubmit={save}>
          <ReadOnlyUrl label="Assertion consumer service (ACS) URL" value={cfg.acs_url} />
          <ReadOnlyUrl label="Service provider metadata URL" value={cfg.metadata_url} />
          <label className="check" style={{ marginTop: 14 }}>
            <input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} />
            Enable SAML sign-in
          </label>
          <DisplayNameField id={`${p}-display`} value={displayName} setValue={setDisplayName} fallback="SAML" />
          <Field id={`${p}-idp-entity`} label="Identity provider entity ID">
            <input id={`${p}-idp-entity`} type="text" value={idpEntity} onChange={(e) => setIdpEntity(e.target.value)} />
          </Field>
          <Field id={`${p}-idp-url`} label="Identity provider sign-in URL" hint="HTTP-Redirect binding endpoint; must be https.">
            <input id={`${p}-idp-url`} type="url" value={idpUrl}
              aria-invalid={(enabled && !!idpUrl && !/^https:\/\//i.test(idpUrl)) || undefined}
              onChange={(e) => setIdpUrl(e.target.value)} />
          </Field>
          <Field id={`${p}-cert`} label="Identity provider signing certificate (PEM)">
            <textarea id={`${p}-cert`} rows={5} className="mono" style={{ fontSize: 12 }} spellCheck={false}
              placeholder={'-----BEGIN CERTIFICATE-----\n…\n-----END CERTIFICATE-----'} value={cert} onChange={(e) => setCert(e.target.value)} />
          </Field>
          <Field id={`${p}-sp-entity`} label="Service provider entity ID" hint="Defaults to the metadata URL.">
            <input id={`${p}-sp-entity`} type="text" value={spEntity} onChange={(e) => setSpEntity(e.target.value)} />
          </Field>
          <label className="check" style={{ marginTop: 12 }}>
            <input type="checkbox" checked={signed} onChange={(e) => setSigned(e.target.checked)} />
            Require signed assertions
          </label>
          <label className="check" style={{ marginTop: 8 }}>
            <input type="checkbox" checked={autoProvision} onChange={(e) => setAutoProvision(e.target.checked)} />
            Create an account on first sign-in (auto-provision)
          </label>
          <div className="section-label">Attributes</div>
          <div className="row">
            <Field id={`${p}-attr-email`} label="Email" hint="Empty: the NameID.">
              <input id={`${p}-attr-email`} type="text" value={attrEmail} onChange={(e) => setAttrEmail(e.target.value)} />
            </Field>
            <Field id={`${p}-attr-role`} label="Role">
              <input id={`${p}-attr-role`} type="text" value={attrRole} onChange={(e) => setAttrRole(e.target.value)} />
            </Field>
            <Field id={`${p}-attr-groups`} label="Groups">
              <input id={`${p}-attr-groups`} type="text" value={attrGroups} onChange={(e) => setAttrGroups(e.target.value)} />
            </Field>
          </div>
          <div className="section-label">Roles</div>
          <KeyValueRows label="Role mapping" keyLabel="Attribute value" valueLabel="Role" rows={roleRows} setRows={setRoleRows}
            options={roleOptions} keyPlaceholder="attribute value" />
          <Field id={`${p}-default-role`} label="Default role">
            <select id={`${p}-default-role`} value={defaultRole} onChange={(e) => setDefaultRole(e.target.value as Role)}>
              {ROLES.map((r) => <option key={r} value={r}>{r}</option>)}
            </select>
          </Field>
          <div className="section-label">Workspaces</div>
          <KeyValueRows label="Group to workspace mapping" keyLabel="Group" valueLabel="Workspace" rows={groupRows} setRows={setGroupRows}
            options={wsOptions} keyPlaceholder="group name" />
          <button type="submit" disabled={busy} style={{ marginTop: 16 }}>
            {busy ? <><span className="spinner" /> Saving…</> : 'Save SAML'}
          </button>
          <div aria-live="polite"><Notice error={err} ok={ok} /></div>
        </form>
      )}
    </Card>
  )
}

function ScimSection() {
  const [tokens, setTokens] = useState<ApiToken[]>([])
  const [err, setErr] = useState<string | null>(null)
  const [name, setName] = useState('scim')
  const [busy, setBusy] = useState(false)
  const [created, setCreated] = useState<ScimToken | null>(null)
  const [pending, setPending] = useState<ApiToken | null>(null)
  const [pendingBusy, setPendingBusy] = useState(false)
  const [pendingErr, setPendingErr] = useState<string | null>(null)
  const baseUrl = useRef(api.scimBaseUrl()).current

  const load = useCallback(async () => {
    try { setTokens((await api.listTokens()).filter((t) => t.kind === 'scim')); setErr(null) } catch (e) { setErr(errText(e)) }
  }, [])
  useEffect(() => { load() }, [load])

  const create = async (e: FormEvent) => {
    e.preventDefault()
    setBusy(true); setErr(null)
    try {
      setCreated(await api.createScimToken(name.trim() || 'scim'))
      await load()
    } catch (e2) { setErr(errText(e2)) } finally { setBusy(false) }
  }
  const revoke = async () => {
    if (!pending) return
    setPendingBusy(true); setPendingErr(null)
    try { await api.revokeToken(pending.id); setPending(null); await load() } catch (e) { setPendingErr(errText(e)) } finally { setPendingBusy(false) }
  }

  return (
    <Card title="SCIM provisioning">
      <p style={{ marginTop: 0 }}>
        Let your identity provider create, update and deactivate NovaScan accounts, and manage workspace membership
        through groups. Configure it with this base URL and a SCIM token as the bearer credential.
        Break-glass accounts are never visible to SCIM.
      </p>
      <ReadOnlyUrl label="SCIM base URL" value={baseUrl} />
      <div className="grid g-2" style={{ marginTop: 14, alignItems: 'start' }}>
        <div>
          <form onSubmit={create}>
            <label className="fld" htmlFor="scim-name" style={{ marginTop: 0 }}>Token name</label>
            <input id="scim-name" type="text" value={name} onChange={(e) => setName(e.target.value)} />
            <button type="submit" disabled={busy} style={{ marginTop: 10 }}>
              {busy ? <><span className="spinner" /> Creating…</> : 'Create SCIM token'}
            </button>
          </form>
          {created && (
            <div className="notice ok" role="status" style={{ marginTop: 12 }}>
              <b>Copy this token now.</b> It is shown once and works only on the SCIM endpoints.
              <pre className="code" style={{ marginTop: 8 }}>{created.token}</pre>
              <div style={{ marginTop: 6 }}><CopyButton text={created.token} /></div>
            </div>
          )}
          <div aria-live="polite"><Notice error={err} /></div>
        </div>
        <div>
          {tokens.length === 0 ? <Empty>No SCIM tokens.</Empty> : (
            <table className="tbl">
              <thead><tr><th>Name</th><th>Prefix</th><th>Created</th><th>Last used</th><th><span className="sr-only">Actions</span></th></tr></thead>
              <tbody>
                {tokens.map((t) => (
                  <tr key={t.id}>
                    <td style={{ fontWeight: 600 }}>{t.name}</td>
                    <td className="mono">{t.prefix}…</td>
                    <td className="muted" title={fmtDateTime(t.created_at)}>{relTime(t.created_at ?? null)}</td>
                    <td className="muted" title={fmtDateTime(t.last_used_at)}>{t.last_used_at ? relTime(t.last_used_at) : 'never'}</td>
                    <td style={{ textAlign: 'right' }}>
                      <button className="icon sm" title={`Revoke ${t.name}`} aria-label={`Revoke SCIM token ${t.name}`}
                        onClick={() => { setPendingErr(null); setPending(t) }}>
                        <Icon.trash />
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </div>
      <ConfirmDialog open={pending !== null} title={`Revoke SCIM token "${pending?.name ?? ''}"?`} confirmLabel="Revoke"
        busy={pendingBusy} error={pendingErr} onCancel={() => setPending(null)} onConfirm={revoke}>
        Provisioning from your identity provider stops until it is given a new token.
      </ConfirmDialog>
    </Card>
  )
}
