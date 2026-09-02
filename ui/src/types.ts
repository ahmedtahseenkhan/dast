export interface ScanResult {
  phase?: string
  // Sub-phase progress within `phase`. The crawl and the active pass each run for
  // most of a scan, so without these the bar has nothing to move on.
  phase_done?: number
  phase_total?: number
  authenticated?: boolean | null
  pages_crawled?: number
  injectable_inputs?: number
  skipped_out_of_scope?: number
  findings?: number
  findings_by_severity?: Record<string, number>
  requests_sent?: number
  stop_reason?: string | null
  note?: string | null
}

export interface Scan {
  id: string
  target: string | null
  seed_url: string
  status: string
  max_depth?: number
  max_pages?: number
  active?: boolean
  dynamic?: boolean
  started_at: string | null
  finished_at: string | null
  result: ScanResult | null
  error: string | null
  authorized_by?: string
  login?: LoginSummary | null
}

/** Values pre-filled into the New Scan form when cloning/editing a scan. */
export interface LoginSummary {
  mode: 'form' | 'cookie'
  login_url: string
  username: string
  username_field: string
  password_field: string
  csrf_field?: string | null
  verify_url?: string | null
  success_contains?: string | null
  extra_fields?: Record<string, string>
  cookies?: Record<string, string>
}

export interface ScanPrefill {
  url?: string
  depth?: number
  pages?: number
  active?: boolean
  dynamic?: boolean
  authorized_by?: string
  /** Non-secret login settings. The password / session cookie are never sent to the
   *  browser, so they must be re-entered when editing. */
  login?: LoginSummary | null
}

export interface Finding {
  check_id: string
  title: string
  severity: string
  confidence: number
  cwe: string
  owasp: string
  target_url: string
  param: string | null
  location: string | null
  method: string
  evidence: Record<string, unknown>
  remediation: string
  verified: boolean
  fingerprint: string
  status: string
}

export interface Issue {
  fingerprint: string
  check_id: string
  title: string
  severity: string
  cwe: string
  target_url: string
  param: string | null
  occurrences: number
  status: string
  note: string
}

export interface LoginConfig {
  login_url: string
  username_field: string
  password_field: string
  username: string
  password: string
  extra_fields?: Record<string, string>
  csrf_field?: string | null
  cookies?: Record<string, string>
  verify_url?: string | null
  success_contains?: string | null
  session_cookie?: string | null
}

export interface ComplianceControl {
  id: string
  title: string
  status: 'gap' | 'no_issues_observed'
  worst_severity: string | null
  findings: { check_id: string; title: string; severity: string; cwe: string; target_url: string }[]
}

export interface ComplianceStandard {
  key: string
  name: string
  note: string
  summary: { controls: number; gaps: number; no_issues: number; unmapped_findings: number }
  controls: ComplianceControl[]
  unmapped_findings: { title: string; cwe: string; severity: string }[]
}

export interface ComplianceReport {
  disclaimer: string
  standards: ComplianceStandard[]
}

export interface QuickScanBody {
  target_url: string
  authorized_by: string
  confirm: boolean
  max_depth: number
  max_pages?: number
  active: boolean
  dynamic: boolean
  /** Static headers sent on every request, e.g. {"Authorization": "Bearer …"}.
   *  Used by token-authenticated APIs (JWT in localStorage), which never issue a
   *  session cookie for the form-login flow to capture. */
  auth_headers?: Record<string, string> | null
  login?: LoginConfig | null
}

export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'] as const
export const TRIAGE_STATUSES = [
  'new',
  'confirmed',
  'false_positive',
  'accepted_risk',
  'fixed',
] as const
