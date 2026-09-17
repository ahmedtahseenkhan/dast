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
  // Coverage context: what this scan could and could not test, and why a crawl
  // may have been short (an SPA fetched without a browser, a WAF interstitial).
  links_found?: number
  profile?: string
  spa_suspected?: boolean
  waf_challenge?: string | null
  coverage_warnings?: string[]
  /** Out-of-band collaborator status for blind checks. */
  oast?: { configured: boolean; reachable_by_target: boolean; base_url_host?: string | null }
  /** host -> number of times the engine backed off after 429/503 responses. */
  backoff_events?: Record<string, number>
  rate_limited_hosts?: string[]
  /** High/critical findings replayed to confirm them before reporting. */
  reverified?: { attempted: number; confirmed: number }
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
  allow_destructive?: boolean
  profile?: string
  started_at: string | null
  finished_at: string | null
  result: ScanResult | null
  error: string | null
  authorized_by?: string
  login?: LoginSummary | null
  owner?: string | null
  workspace_id?: string | null
  asset_id?: string | null
  rate_limit_rps?: number | null
  exclude_paths?: string[]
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
  profile?: string
  authorized_by?: string
  workspace_id?: string | null
  rate_limit_rps?: number | null
  exclude_paths?: string[]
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
  cvss_score?: number
  cvss_vector?: string
  stride?: string[]
  /** The sanitised proving exchange; null for blind / out-of-band findings. */
  transaction?: Transaction | null
  curl?: string | null
  references?: string[]
  /** Triage state for the fingerprint. */
  note?: string
  assignee?: string | null
  due_at?: string | null
}

export interface Transaction {
  request: { method: string; url: string; headers: Record<string, string>; body: string | null }
  response: { status: number; headers: Record<string, string>; body: string | null; elapsed_ms: number | null }
}

export interface DiffRow {
  check_id: string
  title: string
  severity: string
  cwe: string
  target_url: string
  param: string | null
  fingerprint: string
  previous_severity?: string
}

/** GET /scans/{id}/report/diff — this scan against the previous scan of the target. */
export interface ScanDiff {
  current_scan_id: string
  baseline_scan_id: string | null
  has_baseline: boolean
  summary: { new: number; fixed: number; unchanged: number; regressed: number; severity_increased: number; total_current: number }
  new: DiffRow[]
  regressed: DiffRow[]
  fixed: DiffRow[]
  unchanged: DiffRow[]
  severity_increased: DiffRow[]
}

export type Role = 'viewer' | 'operator' | 'admin'

export interface User {
  id: string
  username: string
  role: Role
  disabled: boolean
  created_at: string
}

export interface ApiToken {
  id: string
  name: string
  prefix: string
  role: Role
  created_at?: string
  /** Only present in the create response — shown once. */
  token?: string
}

export interface AuditEvent {
  event: string
  timestamp: string
  target: string | null
  detail: Record<string, unknown>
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
  assignee?: string | null
  due_at?: string | null
  first_seen?: string | null
  last_seen?: string | null
  age_days?: number | null
  sla_breached?: boolean
  updated_by?: string
  updated_at?: string | null
  scan_ids?: string[]
  ticket_url?: string | null
  ticket_key?: string | null
}

export interface IssueFilters {
  severity?: string[]
  status?: string[]
  target?: string
  check_id?: string
  assignee?: string
  workspace_id?: string
  overdue?: boolean
  q?: string
}

export interface TriageResult {
  fingerprint: string
  status: string
  note: string
  assignee: string | null
  due_at: string | null
}

export interface BulkTriageBody {
  fingerprints: string[]
  status?: TriageStatus
  note?: string
  assignee?: string
  due_at?: string
}

export interface HistoryEntry {
  kind: 'triage' | 'retest'
  at: string
  status: string | null
  note: string
  assignee: string | null
  actor: string
  outcome: string | null
  detail: string
  scan_id: string | null
}

export interface RetestResult {
  fingerprint?: string
  retested: boolean
  still_present?: boolean | null
  status?: string | null
  reason?: string | null
  regressed?: boolean
}

export interface Workspace {
  id: string
  name: string
  created_at: string
}

export interface WorkspaceMember {
  workspace_id: string
  user_id: string
  role: Role
}

export const ASSET_ENVIRONMENTS = ['prod', 'staging', 'dev', 'other'] as const
export const ASSET_CRITICALITIES = ['low', 'medium', 'high', 'critical'] as const
export type AssetEnvironment = (typeof ASSET_ENVIRONMENTS)[number]
export type AssetCriticality = (typeof ASSET_CRITICALITIES)[number]

export interface Asset {
  id: string
  host: string
  environment: AssetEnvironment
  owner: string
  criticality: AssetCriticality
  tags: string[]
  workspace_id: string | null
  created_at: string
}

export interface AssetBody {
  host: string
  environment: AssetEnvironment
  owner: string
  criticality: AssetCriticality
  tags: string[]
  workspace_id?: string | null
}

export type VerificationMethod = 'dns-txt' | 'http-file'

export interface Verification {
  host: string
  method: VerificationMethod
  verified: boolean
  verified_at: string | null
  verified_by: string | null
  created_at: string | null
  token: string
  dns_record: string
  http_url: string
  http_content: string
  instructions: string
}

export interface VerificationCheck {
  host: string
  method: VerificationMethod
  ok: boolean
  detail: string
  verified: boolean
}

export interface Schedule {
  id: string
  seed_url: string
  target: string | null
  cron: string | null
  interval_seconds: number | null
  enabled: boolean
  next_run_at: string | null
  last_run_at: string | null
  max_depth: number
  max_pages: number
  active: boolean
  dynamic: boolean
  profile: string
  allow_destructive?: boolean
  rate_limit_rps?: number | null
  exclude_paths?: string[]
  authorized_by: string
  owner: string | null
  workspace_id: string | null
  created_at: string | null
}

export interface ScheduleBody {
  target_url: string
  authorized_by: string
  confirm: boolean
  cron?: string
  interval_seconds?: number
  max_depth: number
  max_pages: number
  active: boolean
  dynamic: boolean
  profile: 'light' | 'deep'
  workspace_id?: string
  allow_destructive?: boolean
  rate_limit_rps?: number
  exclude_paths?: string[]
}

export type SchedulePatch = Partial<Pick<Schedule,
  'enabled' | 'cron' | 'interval_seconds' | 'max_depth' | 'max_pages' | 'active' | 'dynamic' | 'workspace_id'
  | 'allow_destructive' | 'rate_limit_rps' | 'exclude_paths'>> & {
  profile?: 'light' | 'deep'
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
  profile?: 'light' | 'deep'
  workspace_id?: string
  rate_limit_rps?: number
  override_verification?: boolean
  exclude_paths?: string[]
}

export const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'] as const
export const TRIAGE_STATUSES = [
  'new',
  'confirmed',
  'false_positive',
  'accepted_risk',
  'fixed',
] as const
export type TriageStatus = (typeof TRIAGE_STATUSES)[number]

export const CHANNEL_KINDS = ['slack', 'webhook', 'teams', 'email'] as const
export const TRACKER_KINDS = ['jira', 'github', 'gitlab', 'linear'] as const
export type ChannelKind = (typeof CHANNEL_KINDS)[number]
export type TrackerKind = (typeof TRACKER_KINDS)[number]
export type IntegrationKind = ChannelKind | TrackerKind

export const NOTIFY_EVENTS = [
  'scan.completed', 'scan.failed', 'finding.new_high', 'finding.regressed', 'sla.breached',
] as const
export type NotifyEvent = (typeof NOTIFY_EVENTS)[number]

/** A JSON value as stored in an integration config (secrets arrive masked). */
export type ConfigValue = string | number | boolean | null | string[] | Record<string, string>

export interface IntegrationRules {
  events?: NotifyEvent[]
  min_severity?: string | null
  workspace_id?: string | null
}

export interface Integration {
  id: string
  kind: IntegrationKind
  name: string
  /** null when the stored config no longer decrypts; secrets masked otherwise. */
  config: Record<string, ConfigValue> | null
  rules: IntegrationRules
  enabled: boolean
  created_at: string | null
  updated_at: string | null
}

export interface IntegrationBody {
  kind: IntegrationKind
  name: string
  config: Record<string, ConfigValue>
  rules: IntegrationRules
  enabled: boolean
}

export type IntegrationPatch = Partial<Omit<IntegrationBody, 'kind'>>

export interface IntegrationTestResult {
  ok: boolean
  detail: string
  sent?: number | null
  errors: string[]
}

export interface TicketResult {
  url: string
  key: string
}

export interface TicketSyncResult {
  checked: number
  closed: string[]
  errors: string[]
}
