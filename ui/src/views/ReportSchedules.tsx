import { type FormEvent, useCallback, useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { ApiError, api, hasRole } from '../api'
import type { Asset, Integration, ReportFormat, ReportSchedule, ReportScheduleBody, Workspace } from '../types'
import { Card, ConfirmDialog, Empty, errText, fmtDateTime, Icon, Notice, relTime, relWhen } from '../ui'

const EMAIL_RE = /^[^\s@<>,;]+@[^\s@<>,;]+\.[^\s@<>,;]+$/

function cadence(s: Pick<ReportSchedule, 'cron' | 'interval_seconds'>): string {
  if (s.cron) return `cron ${s.cron}`
  const secs = s.interval_seconds ?? 0
  if (!secs) return '—'
  if (secs % 86400 === 0) return `every ${secs / 86400} day${secs === 86400 ? '' : 's'}`
  if (secs % 3600 === 0) return `every ${secs / 3600} hour${secs === 3600 ? '' : 's'}`
  if (secs % 60 === 0) return `every ${secs / 60} minute${secs === 60 ? '' : 's'}`
  return `every ${secs}s`
}

function StatusChip({ s }: { s: ReportSchedule }) {
  if (!s.last_status) return <span className="muted">never run</span>
  const cls = s.last_status === 'sent' ? 'ok' : s.last_status === 'failed' ? 'warn' : ''
  return (
    <span className={`chip ${cls}`} title={s.last_detail ?? undefined}>
      {s.last_status}
      {s.last_detail && <span className="sr-only">: {s.last_detail}</span>}
    </span>
  )
}

/** Scheduled emails of the latest report for a target or asset. */
export function ReportSchedules() {
  const canWrite = hasRole('operator')
  const [items, setItems] = useState<ReportSchedule[]>([])
  const [loaded, setLoaded] = useState(false)
  const [err, setErr] = useState<string | null>(null)
  const [actionErr, setActionErr] = useState<string | null>(null)
  const [actionOk, setActionOk] = useState<string | null>(null)
  const [busy, setBusy] = useState<string | null>(null)
  const [editing, setEditing] = useState<ReportSchedule | 'new' | null>(null)
  const [assets, setAssets] = useState<Asset[]>([])
  const [workspaces, setWorkspaces] = useState<Workspace[]>([])
  const [emailIntegrations, setEmailIntegrations] = useState<Integration[] | null>(null)
  const [integrationsErr, setIntegrationsErr] = useState<string | null>(null)
  const [pending, setPending] = useState<ReportSchedule | null>(null)
  const [pendingBusy, setPendingBusy] = useState(false)
  const [pendingErr, setPendingErr] = useState<string | null>(null)

  const load = useCallback(async () => {
    try { setItems(await api.listReportSchedules()); setErr(null) }
    catch (e) { setErr(errText(e)) } finally { setLoaded(true) }
  }, [])
  useEffect(() => { load() }, [load])
  useEffect(() => {
    api.listAssets().then(setAssets).catch(() => setAssets([]))
    api.listWorkspaces().then(setWorkspaces).catch(() => setWorkspaces([]))
    api.listIntegrations()
      .then((all) => setEmailIntegrations(all.filter((i) => i.kind === 'email')))
      .catch((e) => {
        setEmailIntegrations([])
        setIntegrationsErr(e instanceof ApiError && e.status === 403
          ? 'Only administrators can list email integrations. Ask one for the integration ID.'
          : errText(e))
      })
  }, [])

  const assetHost = (id: string | null) => (id ? assets.find((a) => a.id === id)?.host ?? id.slice(0, 8) : null)

  const toggle = async (s: ReportSchedule) => {
    setBusy(s.id); setActionErr(null); setActionOk(null)
    try { await api.updateReportSchedule(s.id, { enabled: !s.enabled }); await load() }
    catch (e) { setActionErr(errText(e)) } finally { setBusy(null) }
  }
  const sendNow = async (s: ReportSchedule) => {
    setBusy(s.id); setActionErr(null); setActionOk(null)
    try {
      await api.sendReportNow(s.id)
      const fresh = await api.getReportSchedule(s.id)
      setItems((cur) => cur.map((x) => (x.id === fresh.id ? fresh : x)))
      const msg = `“${fresh.name || cadence(fresh)}”: ${fresh.last_status ?? 'no result'}${fresh.last_detail ? ` (${fresh.last_detail})` : ''}`
      if (fresh.last_status === 'failed') setActionErr(`Send failed. ${msg}`)
      else setActionOk(fresh.last_status === 'sent' ? `Sent. ${msg}` : `Not sent. ${msg}`)
    } catch (e) { setActionErr(errText(e)) } finally { setBusy(null) }
  }
  const remove = async () => {
    if (!pending) return
    setPendingBusy(true); setPendingErr(null)
    try { await api.deleteReportSchedule(pending.id); setPending(null); await load() }
    catch (e) { setPendingErr(errText(e)) } finally { setPendingBusy(false) }
  }

  return (
    <div className="grid">
      {canWrite && (editing ? (
        <ReportScheduleForm key={editing === 'new' ? 'new' : editing.id} initial={editing === 'new' ? null : editing}
          assets={assets} workspaces={workspaces} emailIntegrations={emailIntegrations} integrationsErr={integrationsErr}
          onCancel={() => setEditing(null)} onSaved={async (msg) => { setEditing(null); setActionOk(msg); await load() }} />
      ) : (
        <div><button type="button" onClick={() => { setEditing('new'); setActionOk(null) }}>New report email</button></div>
      ))}
      <Notice error={err} />
      <div aria-live="polite"><Notice error={actionErr} ok={actionOk} /></div>
      <Card title={`Report emails (${items.length})`} pad={false}>
        {loaded && items.length === 0 ? <Empty>No report emails scheduled.</Empty> : (
          <div style={{ overflowX: 'auto' }}>
            <table className="tbl">
              <thead>
                <tr><th>Name</th><th>Target</th><th>Cadence</th><th>Format</th><th>Recipients</th><th>Next run</th><th>Last run</th><th>Enabled</th>
                  {canWrite && <th><span className="sr-only">Actions</span></th>}</tr>
              </thead>
              <tbody>
                {items.map((s) => (
                  <tr key={s.id}>
                    <td style={{ fontWeight: 600 }}>{s.name || <span className="muted">unnamed</span>}</td>
                    <td>
                      {s.asset_id ? <><span className="chip">asset</span> {assetHost(s.asset_id)}</> : s.target}
                      {s.workspace_id && <div className="muted" style={{ fontSize: 12 }}>workspace: {workspaces.find((w) => w.id === s.workspace_id)?.name ?? s.workspace_id.slice(0, 8)}</div>}
                    </td>
                    <td className="mono" style={{ fontSize: 12.5 }}>{cadence(s)}</td>
                    <td>
                      {s.format.toUpperCase()}
                      <div className="hint" style={{ marginTop: 2 }}>
                        {[s.include_compliance && 'compliance', s.include_share_link && 'share link', s.only_if_changed && 'only if changed'].filter(Boolean).join(' · ')}
                      </div>
                    </td>
                    <td title={s.recipients.join('\n')}>{s.recipients.length}</td>
                    <td title={fmtDateTime(s.next_run_at)}>{s.enabled ? relWhen(s.next_run_at) : <span className="muted">paused</span>}</td>
                    <td>
                      <StatusChip s={s} />
                      <div className="muted" style={{ fontSize: 12 }} title={fmtDateTime(s.last_run_at)}>{s.last_run_at ? relTime(s.last_run_at) : ''}</div>
                    </td>
                    <td>
                      {canWrite ? (
                        <label className="check">
                          <input type="checkbox" checked={s.enabled} disabled={busy === s.id} onChange={() => toggle(s)}
                            aria-label={`Enabled: ${s.name || 'report email'}`} />
                          {s.enabled ? 'on' : 'off'}
                        </label>
                      ) : <span className={`pill ${s.enabled ? 'enabled' : 'disabled'}`}>{s.enabled ? 'on' : 'off'}</span>}
                    </td>
                    {canWrite && (
                      <td style={{ textAlign: 'right', whiteSpace: 'nowrap' }}>
                        <button type="button" className="ghost sm" disabled={busy === s.id} onClick={() => sendNow(s)}>
                          {busy === s.id ? <span className="spinner" /> : null} Send now
                        </button>
                        <button type="button" className="ghost sm" style={{ marginLeft: 6 }} onClick={() => { setEditing(s); setActionOk(null) }}
                          aria-label={`Edit ${s.name || 'report email'}`}>Edit</button>
                        <button type="button" className="icon sm" style={{ marginLeft: 6 }} title="Delete" aria-label={`Delete ${s.name || 'report email'}`}
                          disabled={busy === s.id} onClick={() => { setPendingErr(null); setPending(s) }}><Icon.trash /></button>
                      </td>
                    )}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Card>
      <ConfirmDialog open={pending !== null} title={`Delete “${pending?.name || 'report email'}”?`} confirmLabel="Delete"
        busy={pendingBusy} error={pendingErr} onCancel={() => setPending(null)} onConfirm={remove}>
        No more reports are emailed on this schedule. Reports already sent are unaffected.
      </ConfirmDialog>
    </div>
  )
}

function ReportScheduleForm({ initial, assets, workspaces, emailIntegrations, integrationsErr, onCancel, onSaved }: {
  initial: ReportSchedule | null
  assets: Asset[]
  workspaces: Workspace[]
  emailIntegrations: Integration[] | null
  integrationsErr: string | null
  onCancel: () => void
  onSaved: (msg: string) => Promise<void>
}) {
  const [name, setName] = useState(initial?.name ?? '')
  const [targetKind, setTargetKind] = useState<'target' | 'asset'>(initial?.asset_id ? 'asset' : 'target')
  const [target, setTarget] = useState(initial?.target ?? '')
  const [assetId, setAssetId] = useState(initial?.asset_id ?? '')
  const [mode, setMode] = useState<'cron' | 'interval'>(initial && !initial.cron ? 'interval' : 'cron')
  const [cron, setCron] = useState(initial?.cron ?? '0 7 * * 1')
  const [minutes, setMinutes] = useState(initial?.interval_seconds ? String(initial.interval_seconds / 60) : '10080')
  const [format, setFormat] = useState<ReportFormat>(initial?.format ?? 'pdf')
  const [compliance, setCompliance] = useState(initial?.include_compliance ?? false)
  const [recipients, setRecipients] = useState((initial?.recipients ?? []).join('\n'))
  const [integrationId, setIntegrationId] = useState(initial?.integration_id ?? '')
  const [shareLink, setShareLink] = useState(initial?.include_share_link ?? false)
  const [shareHours, setShareHours] = useState(String(initial?.share_expires_in_hours ?? 168))
  const [onlyChanged, setOnlyChanged] = useState(initial?.only_if_changed ?? false)
  const [enabled, setEnabled] = useState(initial?.enabled ?? true)
  const [workspaceId, setWorkspaceId] = useState(initial?.workspace_id ?? '')
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState<string | null>(null)
  const [invalid, setInvalid] = useState<Set<string>>(new Set())

  // Pick the only email integration automatically.
  useEffect(() => {
    if (!integrationId && emailIntegrations?.length === 1) setIntegrationId(emailIntegrations[0].id)
  }, [emailIntegrations, integrationId])

  const recipientList = recipients.split('\n').map((l) => l.trim()).filter(Boolean)
  const badRecipients = recipientList.filter((r) => {
    const m = /<([^>]+)>\s*$/.exec(r)
    return !EMAIL_RE.test(m ? m[1] : r)
  })
  const mins = Number(minutes)
  const shortInterval = mode === 'interval' && Number.isFinite(mins) && mins >= 1 && mins < 60

  const submit = async (e: FormEvent) => {
    e.preventDefault()
    const bad = new Set<string>()
    const problems: string[] = []
    if (targetKind === 'target' && !target.trim()) { bad.add('target'); problems.push('Enter a target host.') }
    if (targetKind === 'asset' && !assetId) { bad.add('asset'); problems.push('Choose an asset.') }
    if (mode === 'cron' && cron.trim().split(/\s+/).length !== 5) { bad.add('cron'); problems.push('A cron expression has five fields.') }
    if (mode === 'interval' && (!Number.isInteger(mins) || mins < 1)) { bad.add('minutes'); problems.push('The interval must be a whole number of minutes, at least 1.') }
    if (!recipientList.length) { bad.add('recipients'); problems.push('Add at least one recipient.') }
    else if (recipientList.length > 50) { bad.add('recipients'); problems.push('At most 50 recipients.') }
    else if (badRecipients.length) { bad.add('recipients'); problems.push(`Not a valid email address: ${badRecipients.join(', ')}.`) }
    if (!integrationId.trim()) { bad.add('integration'); problems.push('Choose the email integration to send through.') }
    const sh = Number(shareHours)
    if (shareLink && (!Number.isInteger(sh) || sh < 1 || sh > 720)) { bad.add('shareHours'); problems.push('Share link expiry must be 1 to 720 hours.') }
    setInvalid(bad)
    if (problems.length) { setErr(problems.join(' ')); return }
    setErr(null)

    const body: ReportScheduleBody = {
      name: name.trim(),
      target: targetKind === 'target' ? target.trim() : null,
      asset_id: targetKind === 'asset' ? assetId : null,
      cron: mode === 'cron' ? cron.trim() : null,
      interval_seconds: mode === 'interval' ? mins * 60 : null,
      format, include_compliance: compliance, recipients: recipientList,
      integration_id: integrationId.trim(), include_share_link: shareLink,
      share_expires_in_hours: shareLink ? sh : (initial?.share_expires_in_hours ?? 168),
      only_if_changed: onlyChanged, enabled, workspace_id: workspaceId || null,
    }
    setBusy(true)
    try {
      const saved = initial
        ? await api.updateReportSchedule(initial.id, body)
        : await api.createReportSchedule(body)
      await onSaved(`${initial ? 'Saved' : 'Created'} “${saved.name || 'report email'}”${saved.enabled ? `; next run ${relWhen(saved.next_run_at)}` : ' (paused)'}.`)
    } catch (e2) { setErr(errText(e2)) } finally { setBusy(false) }
  }

  const inv = (k: string) => invalid.has(k) || undefined
  const integrationKnown = !integrationId || (emailIntegrations ?? []).some((i) => i.id === integrationId)

  return (
    <Card title={initial ? `Edit ${initial.name || 'report email'}` : 'New report email'}>
      <form onSubmit={submit} noValidate>
        <div className="row">
          <div>
            <label className="fld" htmlFor="rs-name" style={{ marginTop: 0 }}>Name</label>
            <input id="rs-name" type="text" maxLength={255} placeholder="e.g. Weekly production report" value={name} onChange={(e) => setName(e.target.value)} />
          </div>
          {workspaces.length > 0 && (
            <div>
              <label className="fld" htmlFor="rs-ws" style={{ marginTop: 0 }}>Workspace</label>
              <select id="rs-ws" value={workspaceId} onChange={(e) => setWorkspaceId(e.target.value)}>
                <option value="">None</option>
                {workspaces.map((w) => <option key={w.id} value={w.id}>{w.name}</option>)}
              </select>
            </div>
          )}
        </div>

        <div className="section-label">What to report on</div>
        <div className="row" style={{ alignItems: 'flex-start' }}>
          <div style={{ flex: 'none' }}>
            <span className="fld" id="rs-target-kind" style={{ display: 'block', margin: '12px 0 5px', fontSize: 12.5, fontWeight: 550, color: 'var(--ink-2)' }}>Source</span>
            <div className="seg" role="radiogroup" aria-labelledby="rs-target-kind">
              <button type="button" role="radio" aria-checked={targetKind === 'target'} className={targetKind === 'target' ? 'on' : ''} onClick={() => setTargetKind('target')}>Target host</button>
              <button type="button" role="radio" aria-checked={targetKind === 'asset'} className={targetKind === 'asset' ? 'on' : ''} onClick={() => setTargetKind('asset')}>Asset</button>
            </div>
          </div>
          {targetKind === 'target' ? (
            <div>
              <label className="fld" htmlFor="rs-target">Target host</label>
              <input id="rs-target" type="text" placeholder="app.example.com" value={target} aria-invalid={inv('target')}
                aria-describedby="rs-target-hint" onChange={(e) => setTarget(e.target.value)} />
              <div className="hint" id="rs-target-hint">Each email carries the newest completed scan of this host.</div>
            </div>
          ) : (
            <div>
              <label className="fld" htmlFor="rs-asset">Asset</label>
              <select id="rs-asset" value={assetId} aria-invalid={inv('asset')} onChange={(e) => setAssetId(e.target.value)}>
                <option value="">Choose…</option>
                {assets.map((a) => <option key={a.id} value={a.id}>{a.host} ({a.environment})</option>)}
                {assetId && !assets.some((a) => a.id === assetId) && <option value={assetId}>{assetId}</option>}
              </select>
              {assets.length === 0 && <div className="hint">No assets yet. Add them under Organization.</div>}
            </div>
          )}
        </div>

        <div className="section-label">When</div>
        <div className="row" style={{ alignItems: 'flex-start' }}>
          <div style={{ flex: 'none' }}>
            <span className="fld" id="rs-cadence" style={{ display: 'block', margin: '12px 0 5px', fontSize: 12.5, fontWeight: 550, color: 'var(--ink-2)' }}>Cadence</span>
            <div className="seg" role="radiogroup" aria-labelledby="rs-cadence">
              <button type="button" role="radio" aria-checked={mode === 'cron'} className={mode === 'cron' ? 'on' : ''} onClick={() => setMode('cron')}>Cron</button>
              <button type="button" role="radio" aria-checked={mode === 'interval'} className={mode === 'interval' ? 'on' : ''} onClick={() => setMode('interval')}>Interval</button>
            </div>
          </div>
          {mode === 'cron' ? (
            <div>
              <label className="fld" htmlFor="rs-cron">Cron expression (UTC)</label>
              <input id="rs-cron" type="text" className="mono" value={cron} aria-invalid={inv('cron')} aria-describedby="rs-cron-hint" onChange={(e) => setCron(e.target.value)} />
              <div className="hint" id="rs-cron-hint"><code>0 7 * * 1</code> = Mondays 07:00 UTC.</div>
            </div>
          ) : (
            <div>
              <label className="fld" htmlFor="rs-minutes">Every N minutes</label>
              <input id="rs-minutes" type="number" min={1} step={1} value={minutes} aria-invalid={inv('minutes')} aria-describedby="rs-minutes-hint" onChange={(e) => setMinutes(e.target.value)} />
              <div className="hint" id="rs-minutes-hint" style={shortInterval ? { color: 'var(--med)' } : undefined}>
                {shortInterval ? 'That is more than one email an hour. At least 60 minutes is recommended.' : '1440 = daily, 10080 = weekly. At least 60 is recommended.'}
              </div>
            </div>
          )}
        </div>

        <div className="section-label">What to send</div>
        <div className="row" style={{ alignItems: 'flex-end' }}>
          <div style={{ flex: 'none', minWidth: 140 }}>
            <label className="fld" htmlFor="rs-format">Format</label>
            <select id="rs-format" value={format} onChange={(e) => setFormat(e.target.value === 'html' ? 'html' : 'pdf')}>
              <option value="pdf">PDF</option>
              <option value="html">HTML</option>
            </select>
          </div>
          <label className="check" style={{ flex: 'none', minHeight: 38 }}>
            <input type="checkbox" checked={compliance} onChange={(e) => setCompliance(e.target.checked)} /> Include the compliance report
          </label>
          <label className="check" style={{ flex: 'none', minHeight: 38 }}>
            <input type="checkbox" checked={onlyChanged} onChange={(e) => setOnlyChanged(e.target.checked)} /> Only if findings changed since the last email
          </label>
        </div>
        <div className="row" style={{ alignItems: 'flex-end' }}>
          <label className="check" style={{ flex: 'none', minHeight: 38 }}>
            <input type="checkbox" checked={shareLink} onChange={(e) => setShareLink(e.target.checked)} /> Include a share link to the report
          </label>
          {shareLink && (
            <div style={{ flex: 'none', minWidth: 180 }}>
              <label className="fld" htmlFor="rs-share-hours">Link expires after (hours)</label>
              <input id="rs-share-hours" type="number" min={1} max={720} step={1} value={shareHours} aria-invalid={inv('shareHours')} onChange={(e) => setShareHours(e.target.value)} />
            </div>
          )}
        </div>

        <div className="section-label">Who and how</div>
        <div className="row" style={{ alignItems: 'flex-start' }}>
          <div>
            <label className="fld" htmlFor="rs-recipients">Recipients (one email per line)</label>
            <textarea id="rs-recipients" rows={4} value={recipients} spellCheck={false} placeholder={'secops@example.com\nciso@example.com'}
              aria-invalid={inv('recipients') || (badRecipients.length > 0 || undefined)} aria-describedby="rs-recipients-hint"
              style={{ fontFamily: 'ui-monospace, monospace', fontSize: 12.5 }} onChange={(e) => setRecipients(e.target.value)} />
            <div className="hint" id="rs-recipients-hint" style={badRecipients.length ? { color: 'var(--crit)' } : undefined}>
              {badRecipients.length ? `Check: ${badRecipients.join(', ')}` : `${recipientList.length} recipient${recipientList.length === 1 ? '' : 's'} (max 50).`}
            </div>
          </div>
          <div>
            <label className="fld" htmlFor="rs-integration">Send through</label>
            {emailIntegrations === null ? (
              <p className="muted" role="status"><span className="spinner" /> Loading…</p>
            ) : integrationsErr ? (
              <>
                <input id="rs-integration" type="text" className="mono" placeholder="email integration ID" value={integrationId}
                  aria-invalid={inv('integration')} aria-describedby="rs-integration-hint" onChange={(e) => setIntegrationId(e.target.value)} />
                <div className="hint" id="rs-integration-hint">{integrationsErr}</div>
              </>
            ) : emailIntegrations.length === 0 && !integrationId ? (
              <p className="hint" id="rs-integration">
                No email integration yet. {hasRole('admin')
                  ? <Link to="/admin?tab=integrations">Add one in Administration → Integrations</Link>
                  : 'Ask an administrator to add one in Administration → Integrations.'}
              </p>
            ) : (
              <select id="rs-integration" value={integrationId} aria-invalid={inv('integration')} onChange={(e) => setIntegrationId(e.target.value)}>
                <option value="">Choose…</option>
                {emailIntegrations.map((i) => (
                  <option key={i.id} value={i.id}>{i.name || 'Email (SMTP)'}{i.enabled ? '' : ' (disabled)'}</option>
                ))}
                {!integrationKnown && <option value={integrationId}>{integrationId}</option>}
              </select>
            )}
          </div>
        </div>

        <label className="check" style={{ marginTop: 14 }}>
          <input type="checkbox" checked={enabled} onChange={(e) => setEnabled(e.target.checked)} /> Enabled
        </label>

        <div style={{ display: 'flex', gap: 8, marginTop: 16 }}>
          <button type="submit" disabled={busy}>{busy && <span className="spinner" />} {initial ? 'Save changes' : 'Create report email'}</button>
          <button type="button" className="ghost" onClick={onCancel}>Cancel</button>
        </div>
        <div aria-live="polite"><Notice error={err} /></div>
      </form>
    </Card>
  )
}
