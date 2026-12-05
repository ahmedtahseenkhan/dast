import type {
  ApiToken, Asset, AssetBody, AuditEvent, BulkTriageBody, ComplianceReport, ExecutiveBrief, Finding, HistoryEntry, Issue,
  IssueFilters, QuickScanBody, RetestResult, Role, Scan, ScanDiff, Schedule, ScheduleBody, SchedulePatch,
  Integration, IntegrationBody, IntegrationPatch, IntegrationTestResult, LoginResp, Me, MfaEnrollment,
  OidcConfig, OidcConfigBody, SamlConfig, SamlConfigBody, ScimToken, SessionInfo, SsoProviders,
  Branding, BrandingBody, ReportSchedule, ReportScheduleBody, ReportSchedulePatch, Share, ShareBody,
  ShareCreated, Trend, TicketResult, TicketSyncResult, TriageResult, TriageStatus, User, UserCreateBody, UserPatch,
  Verification, VerificationCheck, VerificationMethod, Workspace, WorkspaceMember,
  IntelStatus, IntelRefreshResult, MobileScanResult, MobileScanOptions, SurfaceDiff,
  ApiDefinitionBody, ApiDefinitionPreview, ApiInferResult, Target, TargetBody, TargetPatch, TargetScanBody,
  SuppressionRule, SuppressionRuleBody, SuppressionRuleCreated, Forecast, RelatedHostsSetting, LibraryCdnSetting, Technology, Campaign, CampaignBody,
  CheckEntry, PolicyBody, PolicyPatch, ScanLimits, ScanPolicy, ScanSpeed, SignInCheck,
  DiscoveredHost, DiscoverySettings, DiscoveryView, SignInProfile, SignInProfileBody,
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
const EXPIRES_KEY = 'dast_expires_at'
const MFA_ENROLL_KEY = 'dast_mfa_enroll'
// Why the last sign-out happened, read once by the login screen. sessionStorage so a
// stale reason never outlives the tab.
const LOGOUT_REASON_KEY = 'dast_logout_reason'
export const AUTH_EVENT = 'dast-auth-change'
/** Fired when the session may only enroll MFA (login response or a 403 that says so). */
export const MFA_ENROLL_EVENT = 'dast-mfa-enroll'

export type LogoutReason = 'expired' | 'signed_out'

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
/** When the stored session expires (ms since epoch), or null when unknown. */
export function getExpiresAt(): number | null {
  const raw = localStorage.getItem(EXPIRES_KEY)
  if (!raw) return null
  const t = new Date(raw).getTime()
  return Number.isNaN(t) ? null : t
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
/** Whether this session is restricted to MFA enrollment. */
export function isMfaEnrollmentRequired(): boolean {
  return isAuthed() && localStorage.getItem(MFA_ENROLL_KEY) === '1'
}
export function setMfaEnrollmentRequired(required: boolean): void {
  if (required) localStorage.setItem(MFA_ENROLL_KEY, '1')
  else localStorage.removeItem(MFA_ENROLL_KEY)
  window.dispatchEvent(new Event(MFA_ENROLL_EVENT))
}
/** Drop the local session. `reason` is shown once on the login screen. This does
 *  not call the API; use `signOut` to also revoke the session server-side. */
export function logout(reason?: LogoutReason): void {
  localStorage.removeItem(TOKEN_KEY)
  localStorage.removeItem(USER_KEY)
  localStorage.removeItem(ROLE_KEY)
  localStorage.removeItem(EXPIRES_KEY)
  localStorage.removeItem(MFA_ENROLL_KEY)
  try {
    if (reason) sessionStorage.setItem(LOGOUT_REASON_KEY, reason)
    else sessionStorage.removeItem(LOGOUT_REASON_KEY)
  } catch { /* storage blocked */ }
  window.dispatchEvent(new Event(AUTH_EVENT))
}
/** The reason for the last sign-out, cleared as it is read. */
export function takeLogoutReason(): LogoutReason | null {
  try {
    const r = sessionStorage.getItem(LOGOUT_REASON_KEY) as LogoutReason | null
    sessionStorage.removeItem(LOGOUT_REASON_KEY)
    return r
  } catch {
    return null
  }
}
/** Revoke this session on the server, then clear local state even if that fails. */
export async function signOut(): Promise<void> {
  try {
    if (isAuthed()) await fetch(`${BASE}/logout`, { method: 'POST', headers: authHeaders() })
  } catch { /* offline or already revoked: sign out locally regardless */ }
  logout('signed_out')
}
/** Store a signed-in LoginResp. Returns false when it carries no session token. */
function applyLogin(data: LoginResp): boolean {
  if (!data.token) return false
  setToken(data.token)
  localStorage.setItem(USER_KEY, data.username ?? '')
  localStorage.setItem(ROLE_KEY, data.role ?? '')
  if (data.expires_at) localStorage.setItem(EXPIRES_KEY, data.expires_at)
  else localStorage.removeItem(EXPIRES_KEY)
  if (data.mfa_enrollment_required) localStorage.setItem(MFA_ENROLL_KEY, '1')
  else localStorage.removeItem(MFA_ENROLL_KEY)
  try { sessionStorage.removeItem(LOGOUT_REASON_KEY) } catch { /* storage blocked */ }
  window.dispatchEvent(new Event(AUTH_EVENT))
  window.dispatchEvent(new Event(MFA_ENROLL_EVENT))
  return true
}
function authHeaders(base: Record<string, string> = {}): Record<string, string> {
  const t = getToken()
  return t ? { ...base, Authorization: `Bearer ${t}` } : base
}

/** A non-2xx API response. `message` is the server's `detail`; `status` lets callers
 *  branch on 403 / 409 / 422 / 502 / 503 without parsing text. `retryAfter` is the
 *  Retry-After header in seconds (account lockout), when the browser can read it. */
export class ApiError extends Error {
  status: number
  retryAfter: number | null
  mfaEnrollmentRequired: boolean
  constructor(status: number, message: string, retryAfter: number | null = null, mfaEnrollmentRequired = false) {
    super(message)
    this.name = 'ApiError'
    this.status = status
    this.retryAfter = retryAfter
    this.mfaEnrollmentRequired = mfaEnrollmentRequired
  }
}

async function errorFrom(res: Response): Promise<ApiError> {
  let detail = `${res.status} ${res.statusText}`
  let enroll = false
  try {
    const body = await res.json()
    if (body?.detail)
      detail = typeof body.detail === 'string' ? body.detail : JSON.stringify(body.detail)
    enroll = body?.mfa_enrollment_required === true
  } catch {
    /* ignore */
  }
  const ra = Number(res.headers.get('retry-after'))
  return new ApiError(res.status, detail, Number.isFinite(ra) && ra > 0 ? ra : null, enroll)
}

/** The filename from a Content-Disposition header, if the browser may read it. */
function dispositionFilename(res: Response): string | null {
  const cd = res.headers.get('content-disposition') ?? ''
  const star = /filename\*=(?:UTF-8'')?([^;]+)/i.exec(cd)
  if (star) { try { return decodeURIComponent(star[1].trim().replace(/^"|"$/g, '')) } catch { /* fall through */ } }
  const plain = /filename="?([^";]+)"?/i.exec(cd)
  return plain ? plain[1].trim() : null
}

/** Fetch a report with the API token and save it to disk. The server's
 *  Content-Disposition name wins over `filename` when present. */
async function saveDownload(path: string, filename: string): Promise<void> {
  const res = await fetch(BASE + path, { headers: authHeaders() })
  if (!res.ok) {
    if (res.status === 401) throw new ApiError(401, 'Set a valid API token first.')
    throw await errorFrom(res)
  }
  filename = dispositionFilename(res) ?? filename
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
  // The server's name for it (novascan-<target>-…), so "Save as PDF" offers it.
  const named = dispositionFilename(res)?.replace(/\.[a-z]+$/i, '')
  w.document.write(await res.text())
  w.document.title = named ?? title
  w.document.close()
}

interface ReqOpts extends RequestInit {
  /** Public sign-in routes: no Authorization header, and a 401 is a credential
   *  error to show rather than a lost session. */
  anonymous?: boolean
}

async function req<T>(path: string, opts: ReqOpts = {}): Promise<T> {
  const { anonymous = false, ...init } = opts
  const headers: Record<string, string> = { 'content-type': 'application/json' }
  const res = await fetch(BASE + path, {
    headers: anonymous ? headers : authHeaders(headers),
    ...init,
  })
  if (!res.ok) {
    const err = await errorFrom(res)
    if (res.status === 401 && !anonymous) {
      logout('expired') // token missing/expired/revoked → drop to the login screen
      throw new ApiError(401, 'Session expired — please log in again.')
    }
    if (res.status === 403 && err.mfaEnrollmentRequired && !anonymous) {
      setMfaEnrollmentRequired(true)
    }
    throw err
  }
  const text = await res.text()
  return (text ? JSON.parse(text) : null) as T
}

const json = (method: string, body?: unknown): RequestInit =>
  body === undefined ? { method } : { method, body: JSON.stringify(body) }

export const api = {
  base: BASE,
  health: () => req<{ status: string; browser_available?: boolean }>('/healthz'),
  // License status is public (no token) so the banner renders even when locked out.
  license: () => req<LicenseStatus>('/license'),
  // ---- sign-in (public)
  /** Step 1. Resolves with the LoginResp; when it carries a token the session is
   *  stored and AUTH_EVENT fires. `mfa_required` means call `loginMfa` next. */
  login: async (username: string, password: string): Promise<LoginResp> => {
    const data = await req<LoginResp>('/login', { ...json('POST', { username, password }), anonymous: true })
    applyLogin(data)
    return data
  },
  /** Step 2 with a 6-digit TOTP `code` or a one-time `recovery_code`. */
  loginMfa: async (mfaToken: string, second: { code: string } | { recovery_code: string }): Promise<LoginResp> => {
    const data = await req<LoginResp>('/login/mfa', { ...json('POST', { mfa_token: mfaToken, ...second }), anonymous: true })
    applyLogin(data)
    return data
  },
  ssoProviders: () => req<SsoProviders>('/auth/sso/providers', { anonymous: true }),
  /** Swap the single-use `#sso_code=` for a session. */
  ssoExchange: async (code: string): Promise<LoginResp> => {
    const data = await req<LoginResp>('/auth/sso/exchange', { ...json('POST', { code }), anonymous: true })
    applyLogin(data)
    return data
  },
  /** The browser URL that starts an SSO flow, returning to `redirectPath`. */
  ssoLoginHref: (loginUrl: string, redirectPath: string): string => {
    const base = /^https?:\/\//i.test(loginUrl) ? loginUrl : BASE + loginUrl
    const sep = base.includes('?') ? '&' : '?'
    return `${base}${sep}redirect=${encodeURIComponent(redirectPath)}`
  },
  logout: () => req<null>('/logout', json('POST')),

  // ---- self-service (any signed-in user)
  me: () => req<Me>('/me'),
  changePassword: (currentPassword: string, newPassword: string) =>
    req<null>('/me/password', json('POST', { current_password: currentPassword, new_password: newPassword })),
  mfaEnroll: () => req<MfaEnrollment>('/me/mfa/enroll', json('POST')),
  mfaConfirm: (code: string) => req<{ recovery_codes: string[] }>('/me/mfa/confirm', json('POST', { code })),
  mfaDisable: (password: string, code: string) =>
    req<null>('/me/mfa/disable', json('POST', { password, code })),
  /** Replace all recovery codes (password + current code; 409 when MFA is off). */
  mfaRegenerateRecoveryCodes: (password: string, code: string) =>
    req<{ recovery_codes: string[] }>('/me/mfa/recovery-codes', json('POST', { password, code })),
  /** Your sessions; admins may pass another user's id. */
  listSessions: (userId?: string) =>
    req<SessionInfo[]>(`/sessions${userId ? `?user_id=${encodeURIComponent(userId)}` : ''}`),
  revokeSession: (id: string) => req<null>(`/sessions/${encodeURIComponent(id)}`, json('DELETE')),

  // ---- identity administration (admin)
  updateUser: (id: string, patch: UserPatch) =>
    req<User>(`/users/${encodeURIComponent(id)}`, json('PATCH', patch)),
  unlockUser: (id: string) => req<null>(`/users/${encodeURIComponent(id)}/unlock`, json('POST')),
  resetUserMfa: (id: string) => req<null>(`/users/${encodeURIComponent(id)}/mfa/reset`, json('POST')),
  getOidcConfig: () => req<OidcConfig>('/auth/sso/oidc'),
  putOidcConfig: (body: OidcConfigBody) => req<OidcConfig>('/auth/sso/oidc', json('PUT', body)),
  getSamlConfig: () => req<SamlConfig>('/auth/sso/saml'),
  putSamlConfig: (body: SamlConfigBody) => req<SamlConfig>('/auth/sso/saml', json('PUT', body)),
  createScimToken: (name: string) => req<ScimToken>('/auth/scim/token', json('POST', { name })),
  /** Absolute SCIM base URL an IdP is configured with. */
  scimBaseUrl: (): string => new URL(`${BASE}/scim/v2`, window.location.origin).href,

  quickscan: (body: QuickScanBody) =>
    req<Scan>('/quickscan', { method: 'POST', body: JSON.stringify(body) }),
  listScans: () => req<Scan[]>('/scans'),
  getScan: (id: string) => req<Scan>(`/scans/${id}`),
  cancelScan: (id: string) => req<Scan>(`/scans/${id}/cancel`, { method: 'POST' }),
  rerunScan: (id: string) => req<Scan>(`/scans/${id}/rerun`, { method: 'POST' }),
  /** Carry on a stopped scan: the inputs it did not reach, on the pages it found. */
  continueScan: (id: string) => req<Scan>(`/scans/${id}/continue`, { method: 'POST' }),
  /** Crawl everything again, attack only pages new or changed since this scan. */
  incrementalScan: (id: string) => req<Scan>(`/scans/${id}/incremental`, { method: 'POST' }),
  /** Re-run only the checks of this scan's open findings, on their pages and inputs. */
  retestScan: (id: string, body: { allow_destructive?: boolean; speed?: ScanSpeed | null } = {}) =>
    req<Scan>(`/scans/${id}/retest`, json('POST', body)),
  deleteScan: (id: string) => req<null>(`/scans/${id}`, { method: 'DELETE' }),
  clearFailedScans: () => req<{ deleted: number }>('/scans/clear-failed', { method: 'POST' }),
  getFindings: (id: string) => req<Finding[]>(`/scans/${id}/findings`),
  getDiff: (id: string, baseline?: string) =>
    req<ScanDiff>(`/scans/${id}/report/diff${baseline ? `?baseline=${encodeURIComponent(baseline)}` : ''}`),
  /** Reachable-surface diff (endpoints + injectable inputs) vs. the baseline scan. */
  surfaceDiff: (id: string, baseline?: string) =>
    req<SurfaceDiff>(`/scans/${id}/report/surface-diff${baseline ? `?baseline=${encodeURIComponent(baseline)}` : ''}`),
  /** Open the surface-diff HTML fragment in a new tab (fetched with the token). */
  openSurfaceDiffHtml: (id: string, baseline?: string) =>
    openHtml(`/scans/${id}/report/surface-diff.html${baseline ? `?baseline=${encodeURIComponent(baseline)}` : ''}`, `novascan-attack-surface-changes-${id}`),

  // ---- administration (admin role)
  listUsers: () => req<User[]>('/users'),
  createUser: (body: UserCreateBody) => req<User>('/users', json('POST', body)),
  deleteUser: (id: string) => req<null>(`/users/${id}`, { method: 'DELETE' }),
  listTokens: () => req<ApiToken[]>('/tokens'),
  createToken: (name: string, role: Role, expiresInDays?: number) =>
    req<ApiToken>('/tokens', json('POST', { name, role, ...(expiresInDays ? { expires_in_days: expiresInDays } : {}) })),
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
    const named = dispositionFilename(res)?.replace(/\.[a-z]+$/i, '')
    const w = window.open('', '_blank')
    if (!w) throw new Error('Allow pop-ups for this site to open the report.')
    w.document.write(await res.text())
    w.document.title = named ?? `novascan-compliance-${id}`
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
  // ---- suppression rules: one verdict generalised to findings of the same shape
  listSuppressionRules: () => req<SuppressionRule[]>('/suppression-rules'),
  /** `dry_run` reports what would match and stores nothing. */
  createSuppressionRule: (body: SuppressionRuleBody) =>
    req<SuppressionRuleCreated>('/suppression-rules', { method: 'POST', body: JSON.stringify(body) }),
  deleteSuppressionRule: (id: string) =>
    req<null>(`/suppression-rules/${encodeURIComponent(id)}`, { method: 'DELETE' }),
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

  // ---- share links (create: operator)
  createShare: (scanId: string, body: ShareBody) =>
    req<ShareCreated>(`/scans/${encodeURIComponent(scanId)}/shares`, json('POST', body)),
  listShares: (scanId: string) => req<Share[]>(`/scans/${encodeURIComponent(scanId)}/shares`),
  revokeShare: (id: string) => req<null>(`/shares/${encodeURIComponent(id)}`, json('DELETE')),
  /** A share URL is relative when the server has no public URL configured. */
  absoluteShareUrl: (url: string): string =>
    /^https?:\/\//i.test(url) ? url : new URL(BASE + (url.startsWith('/') ? url : `/${url}`), window.location.origin).href,

  // ---- report email schedules (operator)
  listReportSchedules: () => req<ReportSchedule[]>('/report-schedules'),
  getReportSchedule: (id: string) => req<ReportSchedule>(`/report-schedules/${encodeURIComponent(id)}`),
  createReportSchedule: (body: ReportScheduleBody) => req<ReportSchedule>('/report-schedules', json('POST', body)),
  updateReportSchedule: (id: string, patch: ReportSchedulePatch) =>
    req<ReportSchedule>(`/report-schedules/${encodeURIComponent(id)}`, json('PATCH', patch)),
  deleteReportSchedule: (id: string) => req<null>(`/report-schedules/${encodeURIComponent(id)}`, json('DELETE')),
  /** Always 200: the outcome is in last_status / last_detail. */
  sendReportNow: (id: string) =>
    req<ReportSchedule>(`/report-schedules/${encodeURIComponent(id)}/send-now`, json('POST')),

  // ---- metrics / exports
  /** When open issues will likely be fixed and which will miss their SLA. */
  forecast: (workspaceId?: string) => {
    const qs = new URLSearchParams({ limit: '8' })
    if (workspaceId) qs.set('workspace_id', workspaceId)
    return req<Forecast>(`/metrics/forecast?${qs}`)
  },
  trend: (days: number, workspaceId?: string) => {
    const qs = new URLSearchParams({ days: String(days) })
    if (workspaceId) qs.set('workspace_id', workspaceId)
    return req<Trend>(`/metrics/trend?${qs}`)
  },
  /** `since`: ISO datetime; scans finished at or after it. */
  downloadFindingsExport: (since?: string, workspaceId?: string) => {
    const qs = new URLSearchParams()
    if (since) qs.set('since', since)
    if (workspaceId) qs.set('workspace_id', workspaceId)
    const s = qs.toString()
    return saveDownload(`/exports/findings.ndjson${s ? `?${s}` : ''}`, 'novascan-findings.ndjson')
  },

  // ---- organisation settings
  getBranding: () => req<Branding>('/settings/branding'),
  putBranding: (body: BrandingBody) => req<Branding>('/settings/branding', json('PUT', body)),
  getRelatedHostsSetting: () => req<RelatedHostsSetting>('/settings/related-hosts'),
  putRelatedHostsSetting: (lookup_enabled: boolean) =>
    req<RelatedHostsSetting>('/settings/related-hosts', json('PUT', { lookup_enabled })),
  getLibraryCdnSetting: () => req<LibraryCdnSetting>('/settings/browser-library-cdns'),
  putLibraryCdnSetting: (enabled: boolean) =>
    req<LibraryCdnSetting>('/settings/browser-library-cdns', json('PUT', { enabled })),

  // ---- compliance / diff exports
  downloadComplianceCsv: (id: string) =>
    saveDownload(`/scans/${id}/report/compliance.csv`, `novascan-compliance-${id}.csv`),
  downloadCompliancePdf: (id: string) =>
    saveDownload(`/scans/${id}/report/compliance.pdf`, `novascan-compliance-${id}.pdf`),
  openDiffHtml: (id: string, baseline?: string) =>
    openHtml(`/scans/${id}/report/diff.html${baseline ? `?baseline=${encodeURIComponent(baseline)}` : ''}`, `novascan-changes-${id}`),

  // ---- vulnerability intel feed (admin)
  intelStatus: () => req<IntelStatus>('/intel/status'),
  /** Refresh the CVE feed from OSV / NVD. `only` restricts to those product names;
   *  omitted, every registered product is refreshed. */
  intelRefresh: (only?: string[]) =>
    req<IntelRefreshResult>('/intel/refresh', json('POST', only && only.length ? { only } : {})),

  // ---- mobile app scanning (operator)
  getMobileScan: (id: string) => req<MobileScanResult>(`/mobile/scan/${encodeURIComponent(id)}`),
  /** Upload an .apk / .ipa as the raw request body; options ride in query params.
   *  A 413 (over DAST_MOBILE_MAX_UPLOAD_MB) surfaces as a clear "file too large". */
  mobileScan: async (file: File | Blob, opts: MobileScanOptions): Promise<MobileScanResult> => {
    const qs = new URLSearchParams({ authorized_by: opts.authorizedBy, confirm: 'true', filename: opts.filename })
    if (opts.scanBackend) qs.set('scan_backend', 'true')
    if (opts.overrideVerification) qs.set('override_verification', 'true')
    if (opts.workspaceId) qs.set('workspace_id', opts.workspaceId)
    const res = await fetch(`${BASE}/mobile/scan?${qs}`, {
      method: 'POST',
      headers: authHeaders({ 'content-type': 'application/octet-stream' }),
      body: file,
    })
    if (!res.ok) {
      const err = await errorFrom(res)
      if (res.status === 401) { logout('expired'); throw new ApiError(401, 'Session expired — please log in again.') }
      if (res.status === 403 && err.mfaEnrollmentRequired) setMfaEnrollmentRequired(true)
      if (res.status === 413) throw new ApiError(413, `File too large — ${err.message}`)
      throw err
    }
    const text = await res.text()
    return (text ? JSON.parse(text) : null) as MobileScanResult
  },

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

  /** Parse an API definition and report what it declares — endpoints and the
   *  authentication it expects — without storing it or scanning anything. */
  previewApiDefinition: (body: ApiDefinitionBody, baseUrl: string) =>
    req<ApiDefinitionPreview>('/api-definitions/preview',
      json('POST', { definition: body, base_url: baseUrl })),
  /** Describe the API in a HAR capture as OpenAPI 3. Nothing is stored. */
  inferApiDefinition: (content: string, baseUrl: string) =>
    req<ApiInferResult>('/api-definitions/infer', json('POST', { content, base_url: baseUrl })),

  // ---- saved targets (writes: operator). `ref` is the id or the exact name.
  listTargets: () => req<Target[]>('/targets'),
  // ---- group scans (campaigns)
  listCampaigns: () => req<Campaign[]>('/campaigns'),
  createCampaign: (body: CampaignBody) => req<Campaign>('/campaigns', json('POST', body)),
  deleteCampaign: (id: string) => req<null>(`/campaigns/${id}`, { method: 'DELETE' }),
  openCampaignReport: (id: string) => openHtml(`/campaigns/${id}/report.html`, `novascan-group-${id}`),
  /** Technologies across visible hosts, from each host's newest finished scan. */
  technologies: (workspaceId?: string) =>
    req<Technology[]>(`/technologies${workspaceId ? `?workspace_id=${encodeURIComponent(workspaceId)}` : ''}`),
  getTarget: (ref: string) => req<Target>(`/targets/${encodeURIComponent(ref)}`),
  createTarget: (body: TargetBody) => req<Target>('/targets', json('POST', body)),
  updateTarget: (ref: string, patch: TargetPatch) =>
    req<Target>(`/targets/${encodeURIComponent(ref)}`, json('PATCH', patch)),
  deleteTarget: (ref: string) => req<null>(`/targets/${encodeURIComponent(ref)}`, json('DELETE')),
  putTargetApiDefinition: (ref: string, body: ApiDefinitionBody) =>
    req<Target>(`/targets/${encodeURIComponent(ref)}/api-definition`, json('PUT', body)),
  deleteTargetApiDefinition: (ref: string) =>
    req<Target>(`/targets/${encodeURIComponent(ref)}/api-definition`, json('DELETE')),
  scanTarget: (ref: string, body: TargetScanBody = {}) =>
    req<Scan>(`/targets/${encodeURIComponent(ref)}/scan`, json('POST', body)),
  targetScans: (ref: string) => req<Scan[]>(`/targets/${encodeURIComponent(ref)}/scans`),

  // ---- sign-in profiles
  listSignInProfiles: () => req<SignInProfile[]>('/sign-in-profiles'),
  createSignInProfile: (body: SignInProfileBody) => req<SignInProfile>('/sign-in-profiles', json('POST', body)),
  updateSignInProfile: (id: string, body: Partial<SignInProfileBody>) =>
    req<SignInProfile>(`/sign-in-profiles/${encodeURIComponent(id)}`, json('PATCH', body)),
  deleteSignInProfile: (id: string) => req<null>(`/sign-in-profiles/${encodeURIComponent(id)}`, { method: 'DELETE' }),
  // ---- discovery workspace
  getDiscovery: () => req<DiscoveryView>('/discovery'),
  saveDiscoverySettings: (body: Omit<DiscoverySettings, 'updated_by' | 'updated_at'>) =>
    req<DiscoverySettings>('/discovery/settings', json('PUT', body)),
  runDiscovery: () => req<{ started: boolean; roots: string[] }>('/discovery/run', { method: 'POST' }),
  setDiscoveredStatus: (host: string, status: 'new' | 'ignored', note = '') =>
    req<DiscoveredHost>(`/discovery/hosts/${encodeURIComponent(host)}/status`, json('POST', { status, note })),
  authorizeDiscovered: (body: { hosts: string[]; scheme: 'https' | 'http'; authorized_by: string; confirm: boolean }) =>
    req<{ results: { host: string; authorized: boolean; reason?: string }[]; authorized: number; checked: number }>(
      '/discovery/authorize', json('POST', body)),
  downloadDiscoveryCsv: (): Promise<void> => saveDownload('/discovery.csv', 'novascan-discovery.csv'),
  /** Sign in as a scan with these settings would, without starting one. */
  signInCheck: (body: QuickScanBody) => req<SignInCheck>('/sign-in-check', json('POST', body)),
  /** This deployment's defaults and ceilings for a scan's speed settings. */
  scanLimits: () => req<ScanLimits>('/scan-limits'),

  // ---- scan policies: the check catalog and the policies that select from it
  listChecks: () => req<CheckEntry[]>('/checks'),
  listPolicies: () => req<ScanPolicy[]>('/policies'),
  getPolicy: (id: string) => req<ScanPolicy>(`/policies/${encodeURIComponent(id)}`),
  createPolicy: (body: PolicyBody) => req<ScanPolicy>('/policies', json('POST', body)),
  updatePolicy: (id: string, patch: PolicyPatch) =>
    req<ScanPolicy>(`/policies/${encodeURIComponent(id)}`, json('PATCH', patch)),
  deletePolicy: (id: string) => req<null>(`/policies/${encodeURIComponent(id)}`, { method: 'DELETE' }),

  // ---- schedules (writes: operator)
  listSchedules: () => req<Schedule[]>('/schedules'),
  createSchedule: (body: ScheduleBody) =>
    req<Schedule>('/schedules', { method: 'POST', body: JSON.stringify(body) }),
  updateSchedule: (id: string, patch: SchedulePatch) =>
    req<Schedule>(`/schedules/${id}`, { method: 'PATCH', body: JSON.stringify(patch) }),
  deleteSchedule: (id: string) => req<null>(`/schedules/${id}`, { method: 'DELETE' }),

  // Download a report as a file (fetched with the API token, then saved to disk).
  // Saved under the server's name for it: novascan-<target>-report-<when>.<fmt>.
  downloadReport: (id: string, fmt: 'json' | 'html' | 'sarif'): Promise<void> =>
    saveDownload(`/scans/${id}/report.${fmt}`, `novascan-report-${id}.${fmt}`),
  /** Any scan report file by its path under /scans/{id}/ (report.junit, report/executive.pdf…). */
  downloadScanFile: (id: string, path: string, fallbackName: string): Promise<void> =>
    saveDownload(`/scans/${id}/${path}`, fallbackName),
  /** Open any HTML report under /scans/{id}/ in a new tab. */
  openScanHtml: (id: string, path: string, title: string): Promise<void> =>
    openHtml(`/scans/${id}/${path}`, title),
  /** The executive brief as data, for the scan page. */
  executiveBrief: (id: string) => req<ExecutiveBrief>(`/scans/${id}/report/executive.json`),
  /** The one-page management summary, opened in a new tab (print it to save a PDF). */
  openExecutiveSummary: (id: string): Promise<void> =>
    openHtml(`/scans/${id}/report/executive.html`, `novascan-executive-summary-${id}`),
  // Generate a PDF: render the self-contained HTML report and hand it to the
  // browser's own print engine (choose "Save as PDF"). No server-side browser needed.
  printPdf: async (id: string): Promise<void> => {
    const res = await fetch(`${BASE}/scans/${id}/report.html`, { headers: authHeaders() })
    if (!res.ok)
      throw new Error(res.status === 401 ? 'Set a valid API token first.' : `Report failed (${res.status})`)
    const named = dispositionFilename(res)?.replace(/\.[a-z]+$/i, '')
    const html = await res.text()
    const w = window.open('', '_blank')
    if (!w) throw new Error('Allow pop-ups for this site to export a PDF.')
    w.document.write(html)
    // The browser offers the page title as the PDF's file name.
    w.document.title = named ?? `novascan-report-${id}`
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
