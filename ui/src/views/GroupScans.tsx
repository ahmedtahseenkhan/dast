import { Fragment, useEffect, useMemo, useState } from 'react'
import { Link, useLocation } from 'react-router-dom'
import { api, hasRole } from '../api'
import type { Campaign, ScanSpeed, SignInProfile, Target } from '../types'
import {
  Card, Empty, Icon, Notice, SevChips, Site, StatusPill, errText, fmtDateTime, relTime, usePolling,
} from '../ui'
import { PolicyPicker } from './PolicyPicker'
import { SpeedFields, speedBody, speedProblem, useScanLimits } from './SpeedFields'
import { hostOf, profileFits } from './SignInProfiles'

/* Group scans: one engagement over many targets, one scan each, one rolled-up
 * report. Every target is checked (URL, egress policy, ownership verification)
 * before any scan starts, so a refused address stops the whole group rather than
 * leaving half of it running.
 *
 * Logins differ per application, so a group scan runs without one unless a sign-in
 * profile covers every address (one SSO account across the estate). A target with
 * its own login is scanned from Targets, where its credentials are kept. */

const MAX_TARGETS = 200

function parseTargets(text: string): string[] {
  return [...new Set(text.split(/[\s,]+/).map((t) => t.trim()).filter(Boolean)
    .map((t) => (/^https?:\/\//i.test(t) ? t : `https://${t}`)))]
}

export function GroupScans() {
  const canOperate = hasRole('operator')
  const [campaigns, setCampaigns] = useState<Campaign[] | null>(null)
  const [targets, setTargets] = useState<Target[]>([])
  const [err, setErr] = useState<string | null>(null)
  const [open, setOpen] = useState<string | null>(null)
  // Addresses handed over from another page (Discovery's "Group scan selected").
  const handed = (useLocation().state as { addresses?: string[] } | null)?.addresses
  const [creating, setCreating] = useState(Boolean(handed?.length))

  usePolling(async () => {
    try { setCampaigns(await api.listCampaigns()); setErr(null) } catch (e) { setErr(errText(e)) }
  }, 4000)
  usePolling(async () => { const t = await api.listTargets().catch(() => null); if (t) setTargets(t) }, 30000)

  const remove = async (c: Campaign) => {
    if (!confirm(`Delete the group "${c.name}"? Its ${c.scan_ids.length} scans and their findings are kept.`)) return
    try { await api.deleteCampaign(c.id); setCampaigns((cur) => (cur ?? []).filter((x) => x.id !== c.id)) }
    catch (e) { setErr(errText(e)) }
  }

  return (
    <>
      <div className="page-head" style={{ display: 'flex', alignItems: 'flex-end', gap: 12 }}>
        <div style={{ flex: 1 }}>
          <h2>Group scans</h2>
          <p>Scan several targets as one engagement and get one report across all of them.</p>
        </div>
        <Link to="/scans" className="muted" style={{ fontSize: 13 }}>All scans</Link>
        {canOperate && !creating && <button className="sm" onClick={() => setCreating(true)}><Icon.scan /> New group scan</button>}
      </div>
      <Notice error={err} />

      {creating && (
        <GroupForm targets={targets} initial={handed} onCancel={() => setCreating(false)}
          onCreated={(c) => { setCreating(false); setCampaigns((cur) => [c, ...(cur ?? [])]); setOpen(c.id) }} />
      )}

      <Card pad={false}>
        {campaigns === null ? <p className="list-empty"><span className="spinner" /> Loading…</p>
          : campaigns.length === 0 ? <Empty>No group scans yet.{canOperate && !creating && <> <button className="ghost sm" onClick={() => setCreating(true)}>Start one</button></>}</Empty> : (
            <div className="scroll-x"><table className="tbl">
              <thead><tr><th>Group</th><th>Progress</th><th>Findings</th><th>Started</th><th><span className="sr-only">Actions</span></th></tr></thead>
              <tbody>
                {[...campaigns].sort((a, b) => b.created_at.localeCompare(a.created_at)).map((c) => {
                  const r = c.rollup
                  const expanded = open === c.id
                  const failed = (r.scans_by_status.failed ?? 0) + (r.scans_by_status.refused ?? 0)
                  return (
                    <Fragment key={c.id}>
                      <tr className="clickable" aria-expanded={expanded} tabIndex={0}
                        onClick={() => setOpen(expanded ? null : c.id)}
                        onKeyDown={(e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); setOpen(expanded ? null : c.id) } }}>
                        <td>
                          <span className="tech-caret" aria-hidden="true">{expanded ? '▾' : '▸'}</span>
                          <b>{c.name}</b>{c.client && <span className="muted"> · {c.client}</span>}
                          <div className="muted" style={{ fontSize: 12, marginLeft: 14 }}>{r.targets} target{r.targets === 1 ? '' : 's'} · authorized by {c.authorized_by}</div>
                        </td>
                        <td style={{ minWidth: 180 }}>
                          <div className="progress-track" role="progressbar" aria-valuemin={0} aria-valuemax={r.targets} aria-valuenow={r.finished}
                            aria-label={`${r.finished} of ${r.targets} scans finished`}>
                            <div style={{ width: `${r.targets ? (100 * r.finished) / r.targets : 0}%` }} />
                          </div>
                          <div className="muted" style={{ fontSize: 12, marginTop: 4 }}>
                            {r.finished} of {r.targets} finished{r.running ? `, ${r.running} running` : ''}{failed ? `, ${failed} failed` : ''}
                          </div>
                        </td>
                        <td>{r.findings ? <SevChips counts={r.findings_by_severity} /> : <span className="muted">{r.running ? '…' : 'none'}</span>}</td>
                        <td className="muted" title={fmtDateTime(c.created_at)}>{relTime(c.created_at)}</td>
                        <td style={{ textAlign: 'right', whiteSpace: 'nowrap' }} onClick={(e) => e.stopPropagation()} onKeyDown={(e) => e.stopPropagation()}>
                          <button className="ghost sm" title="One report across every target" onClick={() => api.openCampaignReport(c.id).catch((e) => setErr(errText(e)))}>
                            <Icon.report /> Report
                          </button>
                          {canOperate && (
                            <button className="icon sm" style={{ marginLeft: 6 }} title="Delete group (scans are kept)" aria-label={`Delete group ${c.name}`}
                              onClick={() => remove(c)}><Icon.trash /></button>
                          )}
                        </td>
                      </tr>
                      {expanded && (
                        <tr className="tech-detail">
                          <td colSpan={5}>
                            {c.scans.length === 0 ? <span className="muted">Its scans were deleted.</span> : (
                              <table className="tbl inner">
                                <thead><tr><th>Target</th><th>Status</th><th>Findings</th><th /></tr></thead>
                                <tbody>
                                  {c.scans.map((s) => (
                                    <tr key={s.id}>
                                      <td><Site url={s.seed_url} name={s.target} /></td>
                                      <td><StatusPill status={s.status} /></td>
                                      <td>{s.result?.findings_by_severity ? <SevChips counts={s.result.findings_by_severity} /> : <span className="muted">—</span>}</td>
                                      <td><Link to={`/scans/${s.id}`}>Open scan</Link></td>
                                    </tr>
                                  ))}
                                </tbody>
                              </table>
                            )}
                          </td>
                        </tr>
                      )}
                    </Fragment>
                  )
                })}
              </tbody>
            </table></div>
          )}
      </Card>
    </>
  )
}

function GroupForm({ targets, initial, onCancel, onCreated }: {
  targets: Target[]; initial?: string[]; onCancel: () => void; onCreated: (c: Campaign) => void
}) {
  const [name, setName] = useState('')
  const [client, setClient] = useState('')
  const [text, setText] = useState((initial ?? []).join('\n'))
  const [picked, setPicked] = useState<Set<string>>(new Set())
  const [active, setActive] = useState(true)
  const [dynamic, setDynamic] = useState(true)
  const [depth, setDepth] = useState(3)
  const [pages, setPages] = useState(200)
  const [policy, setPolicy] = useState('deep')
  const [speed, setSpeed] = useState<ScanSpeed>({})
  const limits = useScanLimits()
  const [authorizedBy, setAuthorizedBy] = useState('')
  const [confirmed, setConfirmed] = useState(false)
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState<string | null>(null)
  const [profiles, setProfiles] = useState<SignInProfile[]>([])
  const [profileId, setProfileId] = useState('')
  useEffect(() => { api.listSignInProfiles().then(setProfiles).catch(() => setProfiles([])) }, [])
  const profile = profiles.find((p) => p.id === profileId)

  // Saved targets that use their own login or an API definition are not offered: a
  // group scan runs without either, so it would scan a different surface than the
  // target's own scans. One on a sign-in profile is offered when the group uses it.
  const plain = targets.filter((t) => !t.login && !t.api_definition
    && (!t.sign_in_profile_id || t.sign_in_profile_id === profileId))
  const list = useMemo(() => [...new Set([
    ...targets.filter((t) => picked.has(t.id)).map((t) => t.seed_url), ...parseTargets(text),
  ])], [targets, picked, text])
  const unfit = profile ? list.filter((u) => !profileFits(profile, u)) : []

  const submit = async () => {
    setErr(null)
    if (!name.trim()) { setErr('Give the group a name.'); return }
    if (list.length === 0) { setErr('Add at least one target.'); return }
    if (list.length > MAX_TARGETS) { setErr(`A group scan takes at most ${MAX_TARGETS} targets.`); return }
    if (!authorizedBy.trim() || !confirmed) { setErr('Confirm you are authorized to test every target.'); return }
    const badSpeed = speedProblem(speed, limits)
    if (badSpeed) { setErr(badSpeed); return }
    if (unfit.length) { setErr(`The sign-in profile is not for ${unfit.map(hostOf).join(', ')}.`); return }
    setBusy(true)
    try {
      onCreated(await api.createCampaign({
        name: name.trim(), client: client.trim(), targets: list, authorized_by: authorizedBy.trim(), confirm: true,
        active, dynamic, max_depth: depth, max_pages: pages, profile: policy,
        ...(speedBody(speed) ? { speed: speedBody(speed) } : {}),
        ...(profileId ? { sign_in_profile: profileId } : {}),
      }))
    } catch (e) { setErr(errText(e)) } finally { setBusy(false) }
  }

  return (
    <Card title="New group scan" className="group-form">
      <div className="form-grid">
        <label className="field">Name<input type="text" value={name} onChange={(e) => setName(e.target.value)} placeholder="Q4 external estate" /></label>
        <label className="field">Client or team (optional)
          <input type="text" value={client} onChange={(e) => setClient(e.target.value)} /></label>
        <label className="field full">Addresses, one per line
          <textarea rows={5} value={text} onChange={(e) => setText(e.target.value)} placeholder={'https://app.example.com/\nhttps://www.example.com/'} />
        </label>
        {plain.length > 0 && (
          <fieldset className="field full group-pick">
            <legend>Saved targets</legend>
            {plain.map((t) => (
              <label key={t.id} className="check">
                <input type="checkbox" checked={picked.has(t.id)} onChange={() => setPicked((cur) => {
                  const n = new Set(cur); if (n.has(t.id)) n.delete(t.id); else n.add(t.id); return n
                })} /> {t.name} <span className="muted mono" style={{ fontSize: 12 }}>{t.seed_url}</span>
              </label>
            ))}
            {targets.length > plain.length && (
              <p className="hint">{targets.length - plain.length} saved target{targets.length - plain.length === 1 ? '' : 's'} with a login or API
                definition {targets.length - plain.length === 1 ? 'is' : 'are'} not listed: scan {targets.length - plain.length === 1 ? 'it' : 'them'} from Targets so the login is used.</p>
            )}
          </fieldset>
        )}
        <div className="full"><PolicyPicker id="group-policy" value={policy} onChange={setPolicy} /></div>
        {profiles.length > 0 && (
          <label className="field full">Sign in with
            <select value={profileId} onChange={(e) => setProfileId(e.target.value)}>
              <option value="">No sign-in</option>
              {profiles.map((p) => <option key={p.id} value={p.id}>{p.name} ({p.hosts.join(', ')})</option>)}
            </select>
            {profile && (
              <span className="hint" style={{ fontWeight: 400 }}>
                {unfit.length
                  ? <b>Not for {unfit.map(hostOf).join(', ')}: remove {unfit.length === 1 ? 'it' : 'them'} or pick another profile.</b>
                  : `Every scan signs in${profile.summary.username ? ` as ${profile.summary.username}` : ''}. The login page's host must be authorized too.`}
              </span>
            )}
          </label>
        )}
        <div className="full row row-wrap"><SpeedFields idPrefix="group-speed" value={speed} onChange={setSpeed} limits={limits} compact /></div>
        <div className="full group-opts">
          <label className="field">Crawl depth<input type="number" min={0} max={10} value={depth} onChange={(e) => setDepth(Number(e.target.value))} /></label>
          <label className="field">Pages per target<input type="number" min={1} max={2000} value={pages} onChange={(e) => setPages(Number(e.target.value))} /></label>
          <label className="check"><input type="checkbox" checked={active} onChange={(e) => setActive(e.target.checked)} /> Active checks (send test payloads)</label>
          <label className="check"><input type="checkbox" checked={dynamic} onChange={(e) => setDynamic(e.target.checked)} /> Render JavaScript</label>
        </div>
        <label className="field full">Authorized by (name or email of who approved testing)
          <input type="text" value={authorizedBy} onChange={(e) => setAuthorizedBy(e.target.value)} />
        </label>
        <label className="check full"><input type="checkbox" checked={confirmed} onChange={(e) => setConfirmed(e.target.checked)} />
          I am authorized to test every one of these {list.length || ''} target{list.length === 1 ? '' : 's'}.</label>
      </div>
      <Notice error={err} preWrap />
      <div style={{ display: 'flex', gap: 8, alignItems: 'center', marginTop: 14 }}>
        <button disabled={busy} onClick={submit}>{busy ? <span className="spinner" /> : <Icon.scan />} Start {list.length || ''} scan{list.length === 1 ? '' : 's'}</button>
        <button className="ghost" disabled={busy} onClick={onCancel}>Cancel</button>
        <span className="hint" style={{ margin: 0 }}>Every address is checked first. If one is refused, nothing starts.</span>
      </div>
    </Card>
  )
}
