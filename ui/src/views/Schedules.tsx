import { type FormEvent, useCallback, useEffect, useState } from 'react'
import { useLocation } from 'react-router-dom'
import { api, hasRole } from '../api'
import type { ScanSpeed, ScanWindow, Schedule, ScheduleBody, Target, Workspace } from '../types'
import { Card, Empty, Icon, Notice, Site, errText, fmtDateTime, relTime, relWhen } from '../ui'
import { PolicyPicker } from './PolicyPicker'
import { SpeedFields, speedBody, speedProblem, useScanLimits } from './SpeedFields'
import { WindowFields, windowSummary } from './WindowFields'
import { ReportSchedules } from './ReportSchedules'

function cadence(s: Schedule): string {
  if (s.cron) return `cron ${s.cron}`
  const secs = s.interval_seconds ?? 0
  if (!secs) return '—'
  if (secs % 86400 === 0) return `every ${secs / 86400} day${secs === 86400 ? '' : 's'}`
  if (secs % 3600 === 0) return `every ${secs / 3600} hour${secs === 3600 ? '' : 's'}`
  if (secs % 60 === 0) return `every ${secs / 60} minute${secs === 60 ? '' : 's'}`
  return `every ${secs}s`
}

/** Recurring work: scans, and (operators) report emails. */
export function Schedules() {
  const canReports = hasRole('operator')
  const [tab, setTab] = useState<'scans' | 'reports'>('scans')
  return (
    <>
      <div className="page-head">
        <h2>Schedules</h2>
        <p>Recurring scans and report emails that run unattended. Times are computed by the server in UTC.</p>
      </div>
      {canReports && (
        <div className="seg" role="tablist" style={{ marginBottom: 16 }}>
          <button role="tab" aria-selected={tab === 'scans'} className={tab === 'scans' ? 'on' : ''} onClick={() => setTab('scans')}>Scans</button>
          <button role="tab" aria-selected={tab === 'reports'} className={tab === 'reports' ? 'on' : ''} onClick={() => setTab('reports')}>Report emails</button>
        </div>
      )}
      {tab === 'reports' && canReports ? <ReportSchedules /> : <ScanSchedules />}
    </>
  )
}

/** Recurring scans: what runs, how often, and when it next fires. */
function ScanSchedules() {
  const canWrite = hasRole('operator')
  const [items, setItems] = useState<Schedule[]>([])
  const [workspaces, setWorkspaces] = useState<Workspace[]>([])
  const [targets, setTargets] = useState<Target[]>([])
  const [loaded, setLoaded] = useState(false)
  const [err, setErr] = useState<string | null>(null)
  const [actionErr, setActionErr] = useState<string | null>(null)
  const [busy, setBusy] = useState<string | null>(null)

  const load = useCallback(async () => {
    try { setItems(await api.listSchedules()); setErr(null) }
    catch (e) { setErr(errText(e)) }
    finally { setLoaded(true) }
  }, [])
  useEffect(() => { load() }, [load])
  useEffect(() => { api.listWorkspaces().then(setWorkspaces).catch(() => setWorkspaces([])) }, [])
  useEffect(() => { api.listTargets().then(setTargets).catch(() => setTargets([])) }, [])
  const targetName = (id?: string | null) => (id ? targets.find((t) => t.id === id)?.name ?? null : null)

  const wsName = (id: string | null) => (id ? workspaces.find((w) => w.id === id)?.name ?? id.slice(0, 8) : null)

  const toggle = async (s: Schedule) => {
    setBusy(s.id); setActionErr(null)
    try { await api.updateSchedule(s.id, { enabled: !s.enabled }); await load() }
    catch (e) { setActionErr(errText(e)) } finally { setBusy(null) }
  }
  const remove = async (s: Schedule) => {
    if (!confirm(`Delete the schedule for ${s.target ?? s.seed_url}? Past scans are kept.`)) return
    setBusy(s.id); setActionErr(null)
    try { await api.deleteSchedule(s.id); await load() }
    catch (e) { setActionErr(errText(e)) } finally { setBusy(null) }
  }

  return (
    <>
      <div className="grid">
        {canWrite && <ScheduleForm workspaces={workspaces} targets={targets} onCreated={load} />}
        <Notice error={err} />
        <Notice error={actionErr} />
        <Card title={`Schedules (${items.length})`} pad={false}>
          {loaded && items.length === 0 ? <Empty>No scheduled scans yet.</Empty> : (
            <table className="tbl">
              <thead>
                <tr><th>Target</th><th>Cadence</th><th>Next run</th><th>Last run</th><th>Profile</th><th>Enabled</th>
                  {canWrite && <th><span className="sr-only">Actions</span></th>}</tr>
              </thead>
              <tbody>
                {items.map((s) => (
                  <tr key={s.id}>
                    <td>
                      <div style={{ fontWeight: 600 }}>{targetName(s.target_id) ?? <Site url={s.seed_url} name={s.target} />}</div>
                      <div className="muted mono" style={{ fontSize: 12 }}>{s.seed_url}</div>
                      {s.target_id && <div className="hint">saved target — its login and API definition are used</div>}
                      {wsName(s.workspace_id) && <div className="muted" style={{ fontSize: 12 }}>workspace: {wsName(s.workspace_id)}</div>}
                    </td>
                    <td className="mono" style={{ fontSize: 12.5 }}>{cadence(s)}</td>
                    <td title={fmtDateTime(s.next_run_at)}>{s.enabled ? relWhen(s.next_run_at) : <span className="muted">paused</span>}</td>
                    <td className="muted" title={fmtDateTime(s.last_run_at)}>{s.last_run_at ? relTime(s.last_run_at) : 'never'}</td>
                    <td>
                      {s.target_id ? <span className="muted">from target</span> : <>
                      <span className="chip">{s.policy_name ?? s.profile}</span>
                      <div className="hint" style={{ marginTop: 2 }}>
                        depth {s.max_depth} · {s.max_pages} pages{s.active ? '' : ' · passive'}{s.dynamic ? ' · JS' : ''}
                        {s.rate_limit_rps != null ? ` · ${s.rate_limit_rps} req/s` : ''}
                        {s.speed?.concurrency != null ? ` · ${s.speed.concurrency} at once` : ''}
                        {s.speed?.time_limit_minutes != null ? ` · ${s.speed.time_limit_minutes} min limit` : ''}
                        {s.window ? ` · ${windowSummary(s.window)}` : ''}
                      </div>
                      {s.allow_destructive && <span className="pill overdue" style={{ display: 'inline-block', marginTop: 4 }} title="Runs destructive checks on every fired scan">destructive</span>}
                      {(s.exclude_paths?.length ?? 0) > 0 && (
                        <div className="hint mono" style={{ marginTop: 2 }} title={s.exclude_paths!.join('\n')}>
                          excludes {s.exclude_paths!.length === 1 ? s.exclude_paths![0] : `${s.exclude_paths!.length} paths`}
                        </div>
                      )}
                      </>}
                    </td>
                    <td>
                      {canWrite ? (
                        <label className="check">
                          <input type="checkbox" checked={s.enabled} disabled={busy === s.id} onChange={() => toggle(s)}
                            aria-label={`Enabled: schedule for ${s.target ?? s.seed_url}`} />
                          {s.enabled ? 'on' : 'off'}
                        </label>
                      ) : <span className={`pill ${s.enabled ? 'enabled' : 'disabled'}`}>{s.enabled ? 'on' : 'off'}</span>}
                    </td>
                    {canWrite && (
                      <td style={{ textAlign: 'right' }}>
                        <button className="icon sm" title="Delete schedule" aria-label={`Delete schedule for ${s.target ?? s.seed_url}`}
                          disabled={busy === s.id} onClick={() => remove(s)}><Icon.trash /></button>
                      </td>
                    )}
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </Card>
      </div>
    </>
  )
}

function ScheduleForm({ workspaces, targets, onCreated }: {
  workspaces: Workspace[]; targets: Target[]; onCreated: () => Promise<void>
}) {
  const presetTarget = (useLocation().state as { targetId?: string } | null)?.targetId ?? ''
  const [what, setWhat] = useState<'target' | 'url'>(presetTarget ? 'target' : 'url')
  const [targetId, setTargetId] = useState(presetTarget)
  const [url, setUrl] = useState('')
  const [authBy, setAuthBy] = useState('')
  const [confirmed, setConfirmed] = useState(false)
  const [mode, setMode] = useState<'cron' | 'interval'>('cron')
  const [cron, setCron] = useState('0 3 * * *')
  const [minutes, setMinutes] = useState('1440')
  const [depth, setDepth] = useState(2)
  const [pages, setPages] = useState(80)
  const [profile, setProfile] = useState('deep')
  const [dynamic, setDynamic] = useState(false)
  const [active, setActive] = useState(true)
  const [destructive, setDestructive] = useState(false)
  const [workspaceId, setWorkspaceId] = useState('')
  const [rateLimit, setRateLimit] = useState('')
  const [speed, setSpeed] = useState<ScanSpeed>({})
  const [scanWindow, setScanWindow] = useState<ScanWindow | null>(null)
  const limits = useScanLimits()
  const [excludeText, setExcludeText] = useState('')
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState<string | null>(null)
  const [ok, setOk] = useState<string | null>(null)

  const submit = async (e: FormEvent) => {
    e.preventDefault()
    setErr(null); setOk(null)
    const byTarget = what === 'target'
    if (byTarget && !targetId) { setErr('Choose a saved target.'); return }
    if (!byTarget) {
      if (!/^https?:\/\//i.test(url.trim())) { setErr('Enter a full URL, e.g. https://example.com'); return }
      if (!authBy.trim()) { setErr('Enter who is authorizing these scans.'); return }
      if (!confirmed) { setErr('You must confirm you are authorized to test this target on a recurring basis.'); return }
    }
    let cadenceFields: Pick<ScheduleBody, 'cron' | 'interval_seconds'>
    if (mode === 'cron') {
      if (cron.trim().split(/\s+/).length !== 5) { setErr('A cron expression has five fields: minute hour day-of-month month day-of-week.'); return }
      cadenceFields = { cron: cron.trim() }
    } else {
      const m = Number(minutes)
      if (!Number.isInteger(m) || m < 1) { setErr('The interval must be a whole number of minutes, at least 1.'); return }
      cadenceFields = { interval_seconds: m * 60 }
    }
    let rps: number | undefined
    if (rateLimit.trim()) {
      rps = Number(rateLimit)
      if (!Number.isFinite(rps) || rps <= 0 || rps > 100) { setErr('Rate limit must be above 0 and at most 100 requests/second.'); return }
    }
    const badSpeed = speedProblem(speed, limits)
    if (badSpeed) { setErr(badSpeed); return }
    const exclude = excludeText.split('\n').map((l) => l.trim()).filter(Boolean)
    const body: ScheduleBody = byTarget ? {
      target_id: targetId, ...cadenceFields, ...(workspaceId ? { workspace_id: workspaceId } : {}),
    } : {
      target_url: url.trim(), authorized_by: authBy.trim(), confirm: confirmed,
      ...cadenceFields,
      max_depth: depth, max_pages: pages, active, dynamic, profile,
      ...(destructive ? { allow_destructive: true } : {}),
      ...(workspaceId ? { workspace_id: workspaceId } : {}),
      ...(rps !== undefined ? { rate_limit_rps: rps } : {}),
      ...(speedBody(speed) ? { speed: speedBody(speed) } : {}),
      ...(scanWindow ? { window: scanWindow } : {}),
      ...(exclude.length ? { exclude_paths: exclude } : {}),
    }
    setBusy(true)
    try {
      const s = await api.createSchedule(body)
      const name = targets.find((t) => t.id === s.target_id)?.name
      setOk(`Scheduled ${name ?? s.target ?? s.seed_url}; next run ${relWhen(s.next_run_at)}.`)
      setUrl(''); setConfirmed(false); setExcludeText(''); setDestructive(false)
      await onCreated()
    } catch (e) { setErr(errText(e)) } finally { setBusy(false) }
  }

  return (
    <Card title="New schedule">
      <form onSubmit={submit}>
        <div className="seg" role="radiogroup" aria-label="What to scan" style={{ marginBottom: 6 }}>
          <button type="button" role="radio" aria-checked={what === 'target'} className={what === 'target' ? 'on' : ''}
            onClick={() => setWhat('target')}>Saved target</button>
          <button type="button" role="radio" aria-checked={what === 'url'} className={what === 'url' ? 'on' : ''}
            onClick={() => setWhat('url')}>URL</button>
        </div>
        {what === 'target' ? (
          <>
            <label className="fld" htmlFor="sch-target">Saved target</label>
            <select id="sch-target" value={targetId} onChange={(e) => setTargetId(e.target.value)}>
              <option value="">Choose…</option>
              {targets.map((t) => <option key={t.id} value={t.id}>{t.name} — {t.seed_url}</option>)}
            </select>
            <p className="hint">Each run uses the target&apos;s saved settings, login and API definition — edit the target to change them.
              {targets.length === 0 && ' No targets yet: save one from New scan or the Targets page.'}</p>
          </>
        ) : (<>
        <label className="fld" htmlFor="sch-url" style={{ marginTop: 0 }}>Target URL</label>
        <input id="sch-url" type="text" placeholder="https://staging.example.com/" value={url} onChange={(e) => setUrl(e.target.value)} />

        <div className="row" style={{ marginTop: 4 }}>
          <div>
            <label className="fld" htmlFor="sch-authby">Authorized by</label>
            <input id="sch-authby" type="text" placeholder="you@example.com" value={authBy} onChange={(e) => setAuthBy(e.target.value)} />
          </div>
          <div style={{ display: 'flex', alignItems: 'flex-end' }}>
            <label className="check" style={{ minHeight: 38 }}>
              <input type="checkbox" checked={confirmed} onChange={(e) => setConfirmed(e.target.checked)} />
              I confirm I am authorized to security-test this target on this schedule.
            </label>
          </div>
        </div>
        </>)}

        <div className="row" style={{ marginTop: 4, alignItems: 'flex-start' }}>
          <div>
            <span className="fld" id="sch-cadence-label" style={{ display: 'block', margin: '12px 0 5px', fontSize: 12.5, fontWeight: 550, color: 'var(--ink-2)' }}>Cadence</span>
            <div className="seg" role="radiogroup" aria-labelledby="sch-cadence-label">
              <button type="button" role="radio" aria-checked={mode === 'cron'} className={mode === 'cron' ? 'on' : ''} onClick={() => setMode('cron')}>Cron</button>
              <button type="button" role="radio" aria-checked={mode === 'interval'} className={mode === 'interval' ? 'on' : ''} onClick={() => setMode('interval')}>Interval</button>
            </div>
          </div>
          {mode === 'cron' ? (
            <div style={{ flex: '2 1 260px' }}>
              <label className="fld" htmlFor="sch-cron">Cron expression (UTC)</label>
              <input id="sch-cron" type="text" className="mono" value={cron} onChange={(e) => setCron(e.target.value)}
                aria-describedby="sch-cron-hint" />
              <div className="hint" id="sch-cron-hint">minute hour day-of-month month day-of-week, e.g. <code>0 3 * * 1</code> = Mondays 03:00 UTC.</div>
            </div>
          ) : (
            <div style={{ flex: '2 1 260px' }}>
              <label className="fld" htmlFor="sch-minutes">Every N minutes</label>
              <input id="sch-minutes" type="number" min={1} step={1} value={minutes} onChange={(e) => setMinutes(e.target.value)}
                aria-describedby="sch-minutes-hint" />
              <div className="hint" id="sch-minutes-hint">1440 = daily, 10080 = weekly.</div>
            </div>
          )}
        </div>

        {what === 'url' && (<>
        <div className="row" style={{ marginTop: 4 }}>
          <div>
            <label className="fld" htmlFor="sch-depth">Crawl depth</label>
            <input id="sch-depth" type="number" min={0} max={10} value={depth} onChange={(e) => setDepth(Number(e.target.value))} />
          </div>
          <div>
            <label className="fld" htmlFor="sch-pages">Max pages</label>
            <input id="sch-pages" type="number" min={1} max={2000} value={pages} onChange={(e) => setPages(Number(e.target.value))} />
          </div>
          <PolicyPicker id="sch-profile" value={profile} onChange={setProfile} compact />
          <SpeedFields idPrefix="sch-speed" value={speed} onChange={setSpeed} limits={limits} compact />
          <div className="full" style={{ gridColumn: '1 / -1' }}>
            <WindowFields idPrefix="sch-window" value={scanWindow} onChange={setScanWindow} />
          </div>
          {workspaces.length > 0 && (
            <div>
              <label className="fld" htmlFor="sch-ws">Workspace</label>
              <select id="sch-ws" value={workspaceId} onChange={(e) => setWorkspaceId(e.target.value)}>
                <option value="">None</option>
                {workspaces.map((w) => <option key={w.id} value={w.id}>{w.name}</option>)}
              </select>
            </div>
          )}
        </div>

        <div style={{ display: 'flex', gap: 18, flexWrap: 'wrap', marginTop: 14 }}>
          <label className="check"><input type="checkbox" checked={active} onChange={(e) => setActive(e.target.checked)} /> Active checks (send payloads)</label>
          <label className="check"><input type="checkbox" checked={dynamic} onChange={(e) => setDynamic(e.target.checked)} /> JS / SPA rendering</label>
          <label className="check"><input type="checkbox" checked={destructive} onChange={(e) => setDestructive(e.target.checked)}
            aria-describedby="sch-destructive-warn" /> Destructive checks</label>
        </div>
        {destructive && (
          <p className="notice err" id="sch-destructive-warn" style={{ marginTop: 8 }}>
            Warning: every scan this schedule fires will attempt default-credential logins and lockout bursts. These can lock real accounts. Use only against test environments. Recorded in the audit log.
          </p>
        )}

        <details className="adv" style={{ marginTop: 12 }}>
          <summary>Rate limit and excluded paths</summary>
          <label className="fld" htmlFor="sch-rps">Rate limit (requests/second)</label>
          <input id="sch-rps" type="number" min={0.1} max={100} step="any" value={rateLimit} placeholder="blank = server default"
            onChange={(e) => setRateLimit(e.target.value)} style={{ maxWidth: 240 }} />
          <label className="fld" htmlFor="sch-exclude">Exclude paths (one regex per line)</label>
          <textarea id="sch-exclude" rows={3} value={excludeText} placeholder={'^/logout\n^/admin/delete'}
            style={{ fontFamily: 'var(--font-mono)', fontSize: 12 }} onChange={(e) => setExcludeText(e.target.value)} />
          <p className="hint">Excluded paths apply to this host's scope, so other scans of the host skip them too.</p>
        </details>
        </>)}

        <button type="submit" disabled={busy} style={{ marginTop: 14 }}>
          {busy && <span className="spinner" />} Create schedule
        </button>
      </form>
      <div role="status"><Notice error={err} ok={ok} /></div>
    </Card>
  )
}
