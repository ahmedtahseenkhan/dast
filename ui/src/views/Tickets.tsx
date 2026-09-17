import { useEffect, useState } from 'react'
import { AUTH_EVENT, ApiError, api, hasRole } from '../api'
import type { Integration, TicketSyncResult } from '../types'
import { TRACKER_KINDS } from '../types'
import { Icon, Notice, errText } from '../ui'

const TRACKERS = new Set<string>(TRACKER_KINDS)

// One request per page load, shared by every row. GET /integrations is admin-only,
// so a 403 (or any failure) just means "no ticket control for this caller".
let trackersPromise: Promise<Integration[]> | null = null
function loadTrackers(): Promise<Integration[]> {
  if (!trackersPromise) {
    trackersPromise = api.listIntegrations()
      .then((all) => all.filter((i) => i.enabled && TRACKERS.has(i.kind)))
      .catch(() => [])
  }
  return trackersPromise
}
/** Forget the cached tracker list (after integrations are edited). */
export function invalidateTrackers(): void {
  trackersPromise = null
}
// A different sign-in may see a different list (or none).
window.addEventListener(AUTH_EVENT, invalidateTrackers)

export function useTrackers(): Integration[] {
  const [list, setList] = useState<Integration[]>([])
  useEffect(() => {
    if (!hasRole('operator')) return
    let alive = true
    loadTrackers().then((l) => { if (alive) setList(l) })
    return () => { alive = false }
  }, [])
  return list
}

export function TicketLink({ url, ticketKey }: { url: string; ticketKey?: string | null }) {
  return (
    <a href={url} target="_blank" rel="noreferrer" className="chip" title="Open the linked ticket">
      <Icon.external /> {ticketKey || 'ticket'}
    </a>
  )
}

/** "Create ticket" for one issue: pick an enabled tracker, open the ticket, confirm
 *  before opening a duplicate (409), and surface tracker refusals (502) inline. */
export function TicketControl({ fingerprint, trackers, onCreated, compact = false }: {
  fingerprint: string
  trackers: Integration[]
  onCreated?: (ticket: { url: string; key: string }) => void
  compact?: boolean
}) {
  const [integrationId, setIntegrationId] = useState('')
  const [busy, setBusy] = useState(false)
  const [err, setErr] = useState<string | null>(null)
  const [duplicate, setDuplicate] = useState<string | null>(null)
  const [created, setCreated] = useState<{ url: string; key: string } | null>(null)

  useEffect(() => {
    if (!integrationId && trackers.length) setIntegrationId(trackers[0].id)
  }, [trackers, integrationId])

  if (!hasRole('operator') || trackers.length === 0) return null

  const create = async (force: boolean) => {
    if (!integrationId) return
    setBusy(true); setErr(null)
    try {
      const t = await api.createTicket(fingerprint, integrationId, force)
      setDuplicate(null)
      setCreated(t)
      onCreated?.(t)
    } catch (e) {
      if (e instanceof ApiError && e.status === 409) setDuplicate(e.message)
      else setErr(errText(e))
    } finally { setBusy(false) }
  }

  const selectId = `ticket-tracker-${fingerprint}`
  return (
    <span style={{ display: 'inline-flex', flexDirection: 'column', gap: 4, alignItems: compact ? 'flex-end' : 'flex-start' }}>
      <span style={{ display: 'inline-flex', gap: 6, alignItems: 'center', flexWrap: 'wrap' }}>
        {trackers.length > 1 && (
          <>
            <label className="sr-only" htmlFor={selectId}>Tracker</label>
            <select id={selectId} value={integrationId} onChange={(e) => setIntegrationId(e.target.value)}
              style={{ width: 'auto', padding: '4px 8px', fontSize: 12.5 }}>
              {trackers.map((t) => <option key={t.id} value={t.id}>{t.name || t.kind} ({t.kind})</option>)}
            </select>
          </>
        )}
        <button type="button" className="ghost sm" disabled={busy || !integrationId} onClick={() => create(false)}
          title={trackers.length === 1 ? `Open a ticket in ${trackers[0].name || trackers[0].kind}` : undefined}>
          {busy ? <span className="spinner" /> : <Icon.report />} Create ticket
        </button>
      </span>
      <span role="status" style={{ fontSize: 12 }}>
        {created && <>Opened <TicketLink url={created.url} ticketKey={created.key} /></>}
      </span>
      {duplicate && (
        <span role="alert" style={{ fontSize: 12, maxWidth: 320, textAlign: 'left' }}>
          <span className="muted">{duplicate}</span>
          <span style={{ display: 'flex', gap: 6, marginTop: 4 }}>
            <button type="button" className="sm" disabled={busy} onClick={() => create(true)}>Open another</button>
            <button type="button" className="ghost sm" onClick={() => setDuplicate(null)}>Cancel</button>
          </span>
        </span>
      )}
      {err && <span style={{ maxWidth: 320, textAlign: 'left' }}><Notice error={err} /></span>}
    </span>
  )
}

/** Pull tracker status for every ticketed issue now. */
export function SyncTicketsButton({ onSynced }: { onSynced?: () => void }) {
  const [busy, setBusy] = useState(false)
  const [result, setResult] = useState<TicketSyncResult | null>(null)
  const [err, setErr] = useState<string | null>(null)
  if (!hasRole('operator')) return null

  const sync = async () => {
    setBusy(true); setErr(null); setResult(null)
    try { const r = await api.syncTickets(); setResult(r); onSynced?.() }
    catch (e) { setErr(errText(e)) } finally { setBusy(false) }
  }
  return (
    <span style={{ display: 'inline-flex', gap: 8, alignItems: 'center', flexWrap: 'wrap' }}>
      <button type="button" className="ghost sm" disabled={busy} onClick={sync}>
        {busy ? <span className="spinner" /> : <Icon.refresh />} Sync tickets
      </button>
      <span role="status" className="muted" style={{ fontSize: 12 }}>
        {result && `Checked ${result.checked}, closed ${result.closed.length}${result.errors.length ? `, ${result.errors.length} error${result.errors.length === 1 ? '' : 's'}` : ''}.`}
      </span>
      {result && result.errors.length > 0 && (
        <span style={{ flexBasis: '100%' }}><Notice error={result.errors.join('\n')} preWrap /></span>
      )}
      {err && <span style={{ flexBasis: '100%' }}><Notice error={err} /></span>}
    </span>
  )
}
