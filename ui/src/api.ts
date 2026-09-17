import type {
  ApiToken, Asset, AssetBody, AuditEvent, BulkTriageBody, ComplianceReport, Finding, HistoryEntry, Issue,
  IssueFilters, QuickScanBody, RetestResult, Role, Scan, ScanDiff, Schedule, ScheduleBody, SchedulePatch,
  Integration, IntegrationBody, IntegrationPatch, IntegrationTestResult, TicketResult, TicketSyncResult,
  TriageResult, TriageStatus, User, Verification, VerificationCheck, VerificationMethod, Workspace,
  WorkspaceMember,
} from './types'

export type LicenseStatus = {
  ok: boolean
  reason: string
  client: string
  expires_at: number | null
  days_remaining: number | null
  enforced: boolean
  expiring_soon: boolean
}

const BASE = (import.meta.env.VITE_API_BASE ?? '/api').replace(/\/$/, '')
const TOKEN_KEY = 'dast_token'
const USER_KEY = 'dast_user'
const ROLE_KEY = 'dast_role'
export const AUTH_EVENT = 'dast-auth-change'

export function getToken(): string {
  return localStorage.getItem(TOKEN_KEY) ?? ''
}
export function setToken(token: string): void {
  localStorage.setItem(TOKEN_KEY, token.trim())
}
export function getUsername(): string {
  return localStorage.getItem(USER_KEY) ?? ''
}
export function getRole(): string {
  return localStorage.getItem(ROLE_KEY) ?? ''
}

const ROLE_RANK: Record<string, number> = { viewer: 0, operator: 1, admin: 2 }

/** Whether the signed-in role may perform an action needing `required`. An empty
 *  role means auth is off on this deployment (no login happened), where the API
 *  lets every request through — so the dashboard does too. The server still
 *  enforces RBAC; this only hides buttons a viewer would get a 403 for. */
export function hasRole(required: 'viewer' | 'operator' | 'admin'): boolean {
  const role = getRole()
  if (!role) return true
  return (ROLE_RANK[role] ?? 0) >= ROLE_RANK[required]
}
export function isAuthed(): boolean {
  return getToken().length > 0
}
export function logout(): void {
  localStorage.removeItem(TOKEN_KEY)
  localStorage.removeItem(USER_KEY)
  localStorage.removeItem(ROLE_KEY)
  window.dispatchEvent(new Event(AUTH_EVENT))
}
function authHeaders(base: Record<string, string> = {}): Record<string, string> {
  const t = getToken()
  return t ? { ...base, Authorization: `Bearer ${t}` } : base
}

/** A non-2xx API response. `message` is the server's `detail`; `status` lets callers
 *  branch on 403 / 409 / 422 / 502 / 503 without parsing text. */
export class ApiError extends Error {
  status: number
  constructor(status: number, message: string) {
    super(message)
    this.name = 'ApiError'
    this.status = status
  }
}

async function errorFrom(res: Response): Promise<ApiError> {
  let detail = `${res.status} ${res.statusText}`
  try {
    const body = await res.json()
    if (body?.detail)
      detail = typeof body.detail === 'string' ? body.detail : JSON.stringify(body.detail)
  } catch {
    /* ignore */
  }
  return new ApiError(res.status, detail)
}

/** Fetch a report with the API token and save it to disk. */
async function saveDownload(path: string, filename: string): Promise<void> {
  const res = await fetch(BASE + path, { headers: authHeaders() })
  if (!res.ok) {
    if (res.status === 401) throw new ApiError(401, 'Set a valid API token first.')
    throw await errorFrom(res)
  }
  const url = URL.createObjectURL(await res.blob())
  const a = document.createElement('a')
  a.href = url
  a.download = filename
  document.body.appendChild(a)
  a.click()
  a.remove()
  setTimeout(() => URL.revokeObjectURL(url), 10_000)
}

/** Fetch an HTML report with the API token and open it in a new tab. */
async function openHtml(path: string, title: string): Promise<void> {
  const res = await fetch(BASE + path, { headers: authHeaders() })
  if (!res.ok) {
    if (res.status === 401) throw new ApiError(401, 'Set a valid API token first.')
    throw await errorFrom(res)
  }
  const w = window.open('', '_blank')
  if (!w) throw new Error('Allow pop-ups for this site to open the report.')
  w.document.write(await res.text())
  w.document.title = title
  w.document.close()
}

async function req<T>(path: string, opts?: RequestInit): Promise<T> {
  const res = await fetch(BASE + path, {
    headers: authHeaders({ 'content-type': 'application/json' }),
    ...opts,
  })
  if (!res.ok) {
    if (res.status === 401) {
      logout() // token missing/expired → drop to the login screen
      throw new Error('Session expired — please log in again.')
    }
    throw await errorFrom(res)
  }
  const text = await res.text()
  return (text ? JSON.parse(text) : null) as T
}

export const api = {
  base: BASE,
  health: () => req<{ status: string; browser_available?: boolean }>('/healthz'),
  // License status is public (no token) so the banner renders even when locked out.
  license: () => req<LicenseStatus>('/license'),
  login: async (username: string, password: string): Promise<{ role: string; username: string }> => {
    const res = await fetch(`${BASE}/login`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ username, password }),
    })
    if (!res.ok) {
      let detail = 'Login failed'
      try { const b = await res.json(); if (b?.detail) detail = b.detail } catch { /* ignore */ }
      throw new Error(detail)
    }
    const data = await res.json()
    setToken(data.token)
    localStorage.setItem(USER_KEY, data.username)
    localStorage.setItem(ROLE_KEY, data.role)
    window.dispatchEvent(new Event(AUTH_EVENT))
    return { role: data.role, username: data.username }
  },
  quickscan: (body: QuickScanBody) =>
    req<Scan>('/quickscan', { method: 'POST', body: JSON.stringify(body) }),
  listScans: () => req<Scan[]>('/scans'),
  getScan: (id: string) => req<Scan>(`/scans/${id}`),
  cancelScan: (id: string) => req<Scan>(`/scans/${id}/cancel`, { method: 'POST' }),
  rerunScan: (id: string) => req<Scan>(`/scans/${id}/rerun`, { method: 'POST' }),
  deleteScan: (id: string) => req<null>(`/scans/${id}`, { method: 'DELETE' }),
  clearFailedScans: () => req<{ deleted: number }>('/scans/clear-failed', { method: 'POST' }),
  getFindings: (id: string) => req<Finding[]>(`/scans/${id}/findings`),
  getDiff: (id: string, baseline?: string) =>
    req<ScanDiff>(`/scans/${id}/report/diff${baseline ? `?baseline=${encodeURIComponent(baseline)}` : ''}`),

  // ---- administration (admin role)
  listUsers: () => req<User[]>('/users'),
  createUser: (username: string, password: string, role: Role) =>
    req<User>('/users', { method: 'POST', body: JSON.stringify({ username, password, role }) }),
  deleteUser: (id: string) => req<null>(`/users/${id}`, { method: 'DELETE' }),
  listTokens: () => req<ApiToken[]>('/tokens'),
  createToken: (name: string, role: Role) =>
    req<ApiToken>('/tokens', { method: 'POST', body: JSON.stringify({ name, role }) }),
  revokeToken: (id: string) => req<null>(`/tokens/${id}`, { method: 'DELETE' }),
  listAudit: (limit = 200, since?: string) => {
    const qs = new URLSearchParams({ limit: String(limit) })
    if (since) qs.set('since', since)
    return req<AuditEvent[]>(`/audit?${qs}`)
  },
  getCompliance: (id: string, standards?: string) =>
    req<ComplianceReport>(
      `/scans/${id}/report/compliance.json${standards ? `?standards=${standards}` : ''}`,
    ),
  // Open the full self-contained compliance HTML report in a new tab (fetched with
  // the API token so the browser can't request it unauthenticated).
  openComplianceHtml: async (id: string, standards?: string): Promise<void> => {
    const qs = standards ? `?standards=${standards}` : ''
    const res = await fetch(`${BASE}/scans/${id}/report/compliance.html${qs}`, {
      headers: authHeaders(),
    })
    if (!res.ok)
      throw new Error(
        res.status === 401 ? 'Set a valid API token first.' : `Report failed (${res.status})`,
      )
    const w = window.open('', '_blank')
    if (!w) throw new Error('Allow pop-ups for this site to open the report.')
    w.document.write(await res.text())
    w.document.title = `dast-compliance-${id}`
    w.document.close()
  },
  listIssues: (f: IssueFilters = {}) => {
    const qs = new URLSearchParams()
    if (f.severity?.length) qs.set('severity', f.severity.join(','))
    if (f.status?.length) qs.set('status', f.status.join(','))
    if (f.target?.trim()) qs.set('target', f.target.trim())
    if (f.check_id?.trim()) qs.set('check_id', f.check_id.trim())
    if (f.assignee?.trim()) qs.set('assignee', f.assignee.trim())
    if (f.workspace_id) qs.set('workspace_id', f.workspace_id)
    if (f.overdue) qs.set('overdue', 'true')
    if (f.q?.trim()) qs.set('q', f.q.trim())
    const s = qs.toString()
    return req<Issue[]>(`/findings${s ? `?${s}` : ''}`)
  },
  /** Set one issue's verdict. `assignee` "" clears it; omitted keeps it. */
  setTriage: (fingerprint: string, status: string, note = '', extra: { assignee?: string; due_at?: string } = {}) =>
    req<TriageResult>(`/findings/${encodeURIComponent(fingerprint)}/triage`, {
      method: 'POST',
      body: JSON.stringify({ status, note, ...extra }),
    }),
  /** All-or-nothing: omitted fields keep each issue's current value. */
  bulkTriage: (body: BulkTriageBody) =>
    req<{ updated: string[]; status: TriageStatus | null }>('/findings/triage/bulk', {
      method: 'POST', body: JSON.stringify(body),
    }),
  findingHistory: (fingerprint: string) =>
    req<HistoryEntry[]>(`/findings/${encodeURIComponent(fingerprint)}/history`),
  retest: (fingerprint: string) =>
    req<RetestResult>(`/findings/${encodeURIComponent(fingerprint)}/retest`, { method: 'POST' }),

  // ---- tickets (operator)
  createTicket: (fingerprint: string, integrationId: string, force = false) =>
    req<TicketResult>(`/findings/${encodeURIComponent(fingerprint)}/ticket`, {
      method: 'POST', body: JSON.stringify({ integration_id: integrationId, force }),
    }),
  syncTickets: () => req<TicketSyncResult>('/integrations/sync-tickets', { method: 'POST' }),

  // ---- integrations (admin)
  listIntegrations: () => req<Integration[]>('/integrations'),
  createIntegration: (body: IntegrationBody) =>
    req<Integration>('/integrations', { method: 'POST', body: JSON.stringify(body) }),
  updateIntegration: (id: string, patch: IntegrationPatch) =>
    req<Integration>(`/integrations/${id}`, { method: 'PATCH', body: JSON.stringify(patch) }),
  deleteIntegration: (id: string) => req<null>(`/integrations/${id}`, { method: 'DELETE' }),
  testIntegration: (id: string) =>
    req<IntegrationTestResult>(`/integrations/${id}/test`, { method: 'POST' }),

  // ---- compliance / diff exports
  downloadComplianceCsv: (id: string) =>
    saveDownload(`/scans/${id}/report/compliance.csv`, `compliance-${id}.csv`),
  downloadCompliancePdf: (id: string) =>
    saveDownload(`/scans/${id}/report/compliance.pdf`, `compliance-${id}.pdf`),
  openDiffHtml: (id: string, baseline?: string) =>
    openHtml(`/scans/${id}/report/diff.html${baseline ? `?baseline=${encodeURIComponent(baseline)}` : ''}`, `dast-diff-${id}`),

  // ---- workspaces (writes: admin)
  listWorkspaces: () => req<Workspace[]>('/workspaces'),
  getWorkspace: (id: string) => req<Workspace>(`/workspaces/${id}`),
  createWorkspace: (name: string) =>
    req<Workspace>('/workspaces', { method: 'POST', body: JSON.stringify({ name }) }),
  renameWorkspace: (id: string, name: string) =>
    req<Workspace>(`/workspaces/${id}`, { method: 'PATCH', body: JSON.stringify({ name }) }),
  deleteWorkspace: (id: string) => req<null>(`/workspaces/${id}`, { method: 'DELETE' }),
  listMembers: (id: string) => req<WorkspaceMember[]>(`/workspaces/${id}/members`),
  setMember: (id: string, userId: string, role: Role) =>
    req<WorkspaceMember>(`/workspaces/${id}/members/${encodeURIComponent(userId)}`, {
      method: 'PUT', body: JSON.stringify({ role }),
    }),
  removeMember: (id: string, userId: string) =>
    req<null>(`/workspaces/${id}/members/${encodeURIComponent(userId)}`, { method: 'DELETE' }),

  // ---- assets (writes: operator)
  listAssets: (workspaceId?: string) =>
    req<Asset[]>(`/assets${workspaceId ? `?workspace_id=${encodeURIComponent(workspaceId)}` : ''}`),
  getAsset: (id: string) => req<Asset>(`/assets/${id}`),
  createAsset: (body: AssetBody) =>
    req<Asset>('/assets', { method: 'POST', body: JSON.stringify(body) }),
  updateAsset: (id: string, body: Partial<AssetBody>) =>
    req<Asset>(`/assets/${id}`, { method: 'PATCH', body: JSON.stringify(body) }),
  deleteAsset: (id: string) => req<null>(`/assets/${id}`, { method: 'DELETE' }),
  assetScans: (id: string) => req<Scan[]>(`/assets/${id}/scans`),

  // ---- target ownership verification
  listVerifications: () => req<Verification[]>('/verifications'),
  startVerification: (host: string, method: VerificationMethod) =>
    req<Verification>('/verifications', { method: 'POST', body: JSON.stringify({ host, method }) }),
  checkVerification: (host: string) =>
    req<VerificationCheck>(`/verifications/${encodeURIComponent(host)}/check`, { method: 'POST' }),
  deleteVerification: (host: string) =>
    req<null>(`/verifications/${encodeURIComponent(host)}`, { method: 'DELETE' }),

  // ---- schedules (writes: operator)
  listSchedules: () => req<Schedule[]>('/schedules'),
  createSchedule: (body: ScheduleBody) =>
    req<Schedule>('/schedules', { method: 'POST', body: JSON.stringify(body) }),
  updateSchedule: (id: string, patch: SchedulePatch) =>
    req<Schedule>(`/schedules/${id}`, { method: 'PATCH', body: JSON.stringify(patch) }),
  deleteSchedule: (id: string) => req<null>(`/schedules/${id}`, { method: 'DELETE' }),

  // Download a report as a file (fetched with the API token, then saved to disk).
  downloadReport: async (id: string, fmt: 'json' | 'html' | 'sarif'): Promise<void> => {
    const res = await fetch(`${BASE}/scans/${id}/report.${fmt}`, { headers: authHeaders() })
    if (!res.ok)
      throw new Error(res.status === 401 ? 'Set a valid API token first.' : `Report failed (${res.status})`)
    const url = URL.createObjectURL(await res.blob())
    const a = document.createElement('a')
    a.href = url
    a.download = `dast-scan-${id}.${fmt}`
    document.body.appendChild(a)
    a.click()
    a.remove()
    setTimeout(() => URL.revokeObjectURL(url), 10_000)
  },
  // Generate a PDF: render the self-contained HTML report and hand it to the
  // browser's own print engine (choose "Save as PDF"). No server-side browser needed.
  printPdf: async (id: string): Promise<void> => {
    const res = await fetch(`${BASE}/scans/${id}/report.html`, { headers: authHeaders() })
    if (!res.ok)
      throw new Error(res.status === 401 ? 'Set a valid API token first.' : `Report failed (${res.status})`)
    const html = await res.text()
    const w = window.open('', '_blank')
    if (!w) throw new Error('Allow pop-ups for this site to export a PDF.')
    w.document.write(html)
    w.document.title = `dast-scan-${id}`
    w.document.close()
    const go = () => {
      w.focus()
      w.print()
    }
    // Give layout a beat to settle before opening the print dialog.
    if (w.document.readyState === 'complete') setTimeout(go, 400)
    else w.onload = () => setTimeout(go, 400)
  },
}
