import type { ComplianceReport, Finding, Issue, QuickScanBody, Scan } from './types'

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
    let detail = `${res.status} ${res.statusText}`
    try {
      const body = await res.json()
      if (body?.detail)
        detail = typeof body.detail === 'string' ? body.detail : JSON.stringify(body.detail)
    } catch {
      /* ignore */
    }
    throw new Error(detail)
  }
  const text = await res.text()
  return (text ? JSON.parse(text) : null) as T
}

export const api = {
  base: BASE,
  health: () => req<{ status: string }>('/healthz'),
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
  listIssues: () => req<Issue[]>('/findings'),
  setTriage: (fingerprint: string, status: string, note = '') =>
    req(`/findings/${fingerprint}/triage`, {
      method: 'POST',
      body: JSON.stringify({ status, note }),
    }),
  retest: (fingerprint: string) =>
    req<{ retested: boolean; still_present?: boolean; status?: string; reason?: string }>(
      `/findings/${fingerprint}/retest`,
      { method: 'POST' },
    ),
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
