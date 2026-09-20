import { type FormEvent, useCallback, useEffect, useState } from 'react'
import { ApiError, api } from '../api'
import type { Share, ShareCreated, ShareFormat } from '../types'
import { Card, ConfirmDialog, CopyButton, errText, fmtDateTime, relTime, relWhen } from '../ui'

const FORMATS: { value: ShareFormat; label: string }[] = [
  { value: 'html', label: 'HTML report' },
  { value: 'pdf', label: 'PDF report' },
  { value: 'json', label: 'JSON' },
]

function shareState(s: Share): { label: string; cls: string } {
  if (s.active) return { label: 'active', cls: 'ok' }
  if (s.revoked_at) return { label: 'revoked', cls: '' }
  return { label: 'expired', cls: 'warn' }
}

/** Read-only links to this scan's report for people without a NovaScan account. */
export function SharePanel({ scanId, onClose }: { scanId: string; onClose: () => void }) {
  const [format, setFormat] = useState<ShareFormat>('html')
  const [hours, setHours] = useState('168')
  const [note, setNote] = useState('')
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState<string | null>(null)
  const [disabled, setDisabled] = useState<string | null>(null)
  const [created, setCreated] = useState<ShareCreated | null>(null)
  const [shares, setShares] = useState<Share[] | null>(null)
  const [listErr, setListErr] = useState<string | null>(null)
  const [pending, setPending] = useState<Share | null>(null)
  const [pendingBusy, setPendingBusy] = useState(false)
  const [pendingErr, setPendingErr] = useState<string | null>(null)

  const load = useCallback(async () => {
    try { setShares(await api.listShares(scanId)); setListErr(null) } catch (e) { setListErr(errText(e)) }
  }, [scanId])
  useEffect(() => { load() }, [load])

  const h = Number(hours)
  const hoursInvalid = !Number.isFinite(h) || h < 1 || h > 720

  const create = async (e: FormEvent) => {
    e.preventDefault()
    if (hoursInvalid) return
    setBusy(true); setErr(null); setCreated(null)
    try {
      setCreated(await api.createShare(scanId, { format, expires_in_hours: h, note: note.trim() }))
      setNote('')
      await load()
    } catch (e2) {
      if (e2 instanceof ApiError && e2.status === 403) setDisabled(e2.message)
      else setErr(errText(e2))
    } finally { setBusy(false) }
  }

  const revoke = async () => {
    if (!pending) return
    setPendingBusy(true); setPendingErr(null)
    try { await api.revokeShare(pending.id); setPending(null); await load() }
    catch (e) { setPendingErr(errText(e)) } finally { setPendingBusy(false) }
  }

  const url = created ? api.absoluteShareUrl(created.url) : ''

  return (
    <Card title="Share this report" right={<button type="button" className="ghost sm" onClick={onClose}>Close</button>}>
      <p className="muted" style={{ marginTop: 0 }}>
        Anyone with the link can open this scan’s report, read only, until it expires or you revoke it.
      </p>
      {disabled ? (
        <div className="notice err" role="alert">Share links are turned off on this server ({disabled}).</div>
      ) : (
        <form onSubmit={create}>
          <div className="row" style={{ alignItems: 'flex-end' }}>
            <div>
              <label className="fld" htmlFor="share-format" style={{ marginTop: 0 }}>Format</label>
              <select id="share-format" value={format} onChange={(e) => setFormat(e.target.value as ShareFormat)}>
                {FORMATS.map((f) => <option key={f.value} value={f.value}>{f.label}</option>)}
              </select>
            </div>
            <div>
              <label className="fld" htmlFor="share-hours" style={{ marginTop: 0 }}>Expires after (hours)</label>
              <input id="share-hours" type="number" min={1} max={720} step={1} value={hours}
                aria-invalid={hoursInvalid || undefined} aria-describedby="share-hours-hint"
                onChange={(e) => setHours(e.target.value)} />
            </div>
            <div style={{ flex: 2 }}>
              <label className="fld" htmlFor="share-note" style={{ marginTop: 0 }}>Note <span className="muted">(optional)</span></label>
              <input id="share-note" type="text" maxLength={500} placeholder="e.g. for the vendor’s remediation team" value={note}
                onChange={(e) => setNote(e.target.value)} />
            </div>
          </div>
          <p className="hint" id="share-hours-hint" style={hoursInvalid ? { color: 'var(--crit)' } : undefined}>
            {hoursInvalid ? 'Use 1 to 720 hours (30 days).' : `Default 168 hours (7 days); at most 720.${h ? ` Expires about ${new Date(Date.now() + h * 3600_000).toLocaleString()}.` : ''}`}
          </p>
          <button type="submit" disabled={busy || hoursInvalid} style={{ marginTop: 6 }}>
            {busy ? <><span className="spinner" /> Creating…</> : 'Create link'}
          </button>
        </form>
      )}
      <div aria-live="polite">
        {err && <div className="notice err">{err}</div>}
        {created && (
          <div className="notice ok" role="status">
            <b>Copy this link now. It can’t be shown again.</b> It opens the {created.format.toUpperCase()} report
            until {fmtDateTime(created.expires_at)}.
            <pre className="code" style={{ marginTop: 8 }}>{url}</pre>
            <div style={{ marginTop: 6 }}><CopyButton text={url} label="Copy link" /></div>
          </div>
        )}
      </div>

      <div className="section-label">Links for this scan</div>
      {listErr && <div className="notice err">{listErr}</div>}
      {shares === null ? (!listErr && <p className="muted" role="status"><span className="spinner" /> Loading…</p>)
        : shares.length === 0 ? <p className="muted" style={{ margin: '8px 0 0' }}>No links yet.</p> : (
          <div style={{ overflowX: 'auto' }}>
            <table className="tbl">
              <thead><tr><th>Format</th><th>Created by</th><th>Expires</th><th>Opened</th><th>Last opened</th><th>State</th><th><span className="sr-only">Actions</span></th></tr></thead>
              <tbody>
                {shares.map((s) => {
                  const st = shareState(s)
                  return (
                    <tr key={s.id}>
                      <td>
                        <span className="chip">{s.format.toUpperCase()}</span>
                        {s.note && <div className="muted" style={{ fontSize: 12, marginTop: 2 }}>{s.note}</div>}
                      </td>
                      <td>
                        {s.created_by ?? <span className="muted">—</span>}
                        <div className="muted" style={{ fontSize: 12 }} title={fmtDateTime(s.created_at)}>{relTime(s.created_at)}</div>
                      </td>
                      <td title={fmtDateTime(s.expires_at)}>{s.active ? relWhen(s.expires_at) : fmtDateTime(s.expires_at)}</td>
                      <td>{s.access_count} time{s.access_count === 1 ? '' : 's'}</td>
                      <td className="muted" title={fmtDateTime(s.last_accessed_at)}>{s.last_accessed_at ? relTime(s.last_accessed_at) : 'never'}</td>
                      <td><span className={`chip ${st.cls}`}>{st.label}</span></td>
                      <td style={{ textAlign: 'right' }}>
                        {s.active && (
                          <button type="button" className="ghost sm" aria-label={`Revoke ${s.format} link created ${relTime(s.created_at)}`}
                            onClick={() => { setPendingErr(null); setPending(s) }}>Revoke</button>
                        )}
                      </td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
        )}
      <ConfirmDialog open={pending !== null} title="Revoke this share link?" confirmLabel="Revoke link"
        busy={pendingBusy} error={pendingErr} onCancel={() => setPending(null)} onConfirm={revoke}>
        The link stops working immediately for everyone who has it.
      </ConfirmDialog>
    </Card>
  )
}
