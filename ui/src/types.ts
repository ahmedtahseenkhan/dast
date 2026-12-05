/** A technology the scan detected on the target, and the evidence it rests on. */
export interface StackTech {
  tech: string
  label: string
  layer: 'server' | 'cdn' | 'platform' | 'frontend'
  evidence: string[]
}

/** A fix snippet written for one detected technology. */
export interface FixSnippet {
  tech: string
  label: string
  /** Where the snippet goes ("nginx.conf — server block"). */
  where: string
  language: string
  code: string
  note: string
  /** The evidence the technology was detected from. */
  because: string
}

export interface ScanResult {
  phase?: string
  /** The scan policy as it ran: which catalog checks it enabled and which it left out. */
  policy?: {
    id: string; name: string; group: string; builtin: boolean; full: boolean
    checks: string[]; excluded: string[]; catalog_size: number
  } | null
  /** Technologies detected from the scan's own responses. */
  stack?: StackTech[]
  // Sub-phase progress within `phase`. The crawl and the active pass each run for
  // most of a scan, so without these the bar has nothing to move on.
  phase_done?: number
  phase_total?: number
  /** A waiting scan: when its window opens (ISO), and the window in words. */
  not_before?: string
  window?: string
  /** Seconds left in the phase, extrapolated and never past the deadline. */
  eta_seconds?: number
  /** When the scan's probing time limit falls (ISO). */
  deadline_at?: string
  /** The speed and limits the scan ran with; `set` holds the ones it was given. */
  speed?: {
    concurrency: number; browser_concurrency: number; time_limit_seconds: number
    request_budget: number; rate_limit_rps: number | null; set: ScanSpeed
  }
  authenticated?: boolean | null
  /** How each other account (personas) signed in for the access-control checks. */
  identities?: IdentityOutcome[]
  /** A changed-pages-only scan: what changed since the scan it compares with. */
  incremental?: {
    of: string; pages: number; unchanged_pages: number
    counts: { changed: number; new: number; gone: number }
    changed_pages: string[]; new_pages: string[]; gone_pages: string[]
    carried_findings: { fingerprint: string; check_id: string; title: string; severity: string; url: string; param: string }[]
  } | null
  /** Inputs on unchanged pages a changed-pages-only scan left out. */
  inputs_unchanged?: number
  pages_crawled?: number
  /** Inputs the crawl found. */
  injectable_inputs?: number
  /** Inputs the active pass tested, of those it set out to test (after the cap). */
  inputs_tested?: number
  /** Inputs the active pass did not finish, as [endpoint, location, name]. */
  inputs_untested?: [string, string, string][]
  /** How far each detection pass got. */
  passes?: { pass: string; state: string; unit: string; done: number; total: number }[]
  inputs_total?: number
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
  /** The target domain's other hosts, which this scan did not test (api/related_hosts.py). */
  related_hosts?: RelatedHosts | null
  /** Per-endpoint result of the API baseline pass: which endpoints the scan could
   *  actually reach, so "no findings" can be read as tested rather than skipped. */
  api_coverage?: ApiCoverage | null
  /** Contract drift vs the previous scan of this target. */
  api_drift?: ApiDrift | null
  /** Out-of-band collaborator status for blind checks. */
  oast?: { configured: boolean; reachable_by_target: boolean; base_url_host?: string | null }
  /** host -> number of times the engine backed off after 429/503 responses. */
  backoff_events?: Record<string, number>
  rate_limited_hosts?: string[]
  /** High/critical findings replayed to confirm them before reporting. */
  reverified?: { attempted: number; confirmed: number }
}

/** Whether an empty result from a scan means anything. Computed server-side with
 *  the rule every report uses: a failed, stopped, session-lost or unreachable scan
 *  is not complete, so it never reads as clean. */
export interface Completeness {
  complete: boolean
  state: 'complete' | 'partial' | 'failed' | 'unfinished'
  /** One sentence; empty when complete. */
  reason: string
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
  /** The scan policy's display name. */
  policy_name?: string | null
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
  speed?: ScanSpeed | null
  window?: ScanWindow | null
  /** For a retest: the scan whose open findings it re-ran. */
  retest_of?: string | null
  /** For a continuation: the stopped scan whose untested work it carries on. */
  continues?: string | null
  /** For a changed-pages-only scan: the scan whose pages it compares with. */
  incremental_of?: string | null
  exclude_paths?: string[]
  /** The saved target this scan was started from, if any. */
  saved_target_id?: string | null
  /** Summary of the API definition the scan imported (never the document). */
  api_definition?: ApiDefinitionSummary | null
  completeness?: Completeness
  /** Same-site origins scope blocked, for "Add this address & re-run". */
  addable_origins?: string[]
  /** Origins beyond the seed's this scan could reach (with its seed and login). */
  additional_origins?: string[]
}

export type ApiDefinitionFormat =
  | 'auto' | 'openapi' | 'postman' | 'har' | 'graphql' | 'wsdl' | 'raml' | 'wadl'

/** An API definition to test instead of crawling. Stored encrypted server-side. */
export interface ApiDefinitionBody {
  format?: ApiDefinitionFormat
  /** The document itself. Give this or source_url, never both. */
  content?: string
  /** Fetch the definition from here at the start of every scan, so a scheduled or
   *  CI run tests the API as it is now rather than as it was when uploaded. */
  source_url?: string
  environment?: string | null
  filename?: string | null
}

export interface ApiDefinitionSummary {
  format: string
  endpoints: number
  inputs: number
  filename?: string | null
  updated_at?: string
  /** Operations the document declares, and how many of them the scan tests. The
   *  two differ whenever the operator narrowed the endpoint selection. */
  operations?: number
  selected?: number
  auth_schemes?: string[]
  warnings?: string[]
  /** Set when the definition was fetched from a URL rather than uploaded. */
  source_url?: string
  fetched_at?: string
  digest?: string
}

/** Operations the API gained or lost since the last scan of this target. */
export interface ApiDrift {
  baseline_scan_id: string
  previous_digest?: string | null
  current_digest?: string | null
  added: string[]
  removed: string[]
}

/** OAuth2 machine-to-machine auth. The scanner fetches a token from the identity
 *  provider and refreshes it when it expires mid-scan. The token endpoint is
 *  authorized to its own path under the scan's attestation. */
export interface OAuthConfig {
  token_url: string
  client_id: string
  client_secret?: string
  grant?: 'client_credentials' | 'password' | 'refresh_token'
  scope?: string | null
  username?: string | null
  password?: string | null
  refresh_token?: string | null
  /** Send the client credentials as an HTTP Basic header instead of in the body. */
  use_basic_auth?: boolean
}

/** A token minted from the API's own auth endpoint and refreshed on an interval.
 *  Without the refresh, a long scan finishes logged out and reports clean — a
 *  logged-out API answers 401 to everything. */
export interface DynamicTokenConfig {
  token_url: string
  method?: string
  headers?: Record<string, string>
  body?: string
  extract_kind?: 'json' | 'xpath' | 'header' | 'body'
  extract_expr?: string
  apply_location?: 'header' | 'query' | 'cookie'
  apply_name?: string
  apply_prefix?: string
  refresh_every_s?: number
}

/** Whether a scan crawls a site or tests what an API definition declares. */
export type SiteType = 'web' | 'api'

/** One operation of an API definition, as the endpoint list identifies it. */
export interface EndpointSelector {
  method: string
  /** The path as the document writes it — templated for OpenAPI. */
  path: string
}

/** An endpoint the definition declares, as the preview reports it. */
export interface ApiEndpoint extends EndpointSelector {
  key: string
  url: string
  content_type?: string | null
  auth: string[]
  deprecated: boolean
  summary: string
  inputs: number
  /** POST/PUT/PATCH/DELETE — a real change to a real API, so opt-in. */
  writes: boolean
}

/** Authentication a definition declares. Names and types only, never credentials. */
export interface ApiAuthScheme {
  name: string
  type: 'basic' | 'bearer' | 'apikey' | 'oauth2' | 'digest' | 'openidconnect' | 'unknown'
  location?: string | null
  parameter?: string | null
  token_url?: string | null
  scopes: string[]
  description: string
}

export type ApiCoverageStatus =
  | 'tested' | 'needs_credentials' | 'not_found' | 'rejected'
  | 'server_error' | 'unreachable' | 'refused' | 'not_baselined'

export interface ApiEndpointCoverage {
  operation: string
  method: string
  path: string
  url: string
  status: ApiCoverageStatus
  status_code?: number | null
  content_type?: string | null
  bytes?: number | null
  elapsed_ms?: number | null
  /** The validator's own words when it rejected the request — what tells you how to
   *  fix the sample, rather than just that it failed. */
  detail: string
}

export interface ApiCoverage {
  tested: number
  total: number
  counts: Record<string, number>
  endpoints: ApiEndpointCoverage[]
}

export interface ApiDefinitionPreview {
  format: string
  endpoints: ApiEndpoint[]
  auth_schemes: ApiAuthScheme[]
  warnings: string[]
  inputs: number
}

/** An OpenAPI 3 document inferred from a HAR capture (statistics, not a model). */
export interface ApiInferResult {
  openapi: Record<string, unknown>
  operations: number
  /** Requests that contributed to the document. */
  samples: number
  /** Entries left out, by reason: static, analytics, other_host, page, preflight, … */
  skipped: Record<string, number>
  warnings: string[]
}

/** A registered application or API: scanned from the dashboard, a schedule or CI. */
export interface Target {
  id: string
  name: string
  seed_url: string
  host: string | null
  kind: 'web' | 'api'
  owner?: string | null
  workspace_id?: string | null
  authorized_by: string
  notes: string
  max_depth: number
  max_pages: number
  active: boolean
  dynamic: boolean
  profile: string
  /** The scan policy's display name. */
  policy_name?: string | null
  allow_destructive: boolean
  rate_limit_rps?: number | null
  speed?: ScanSpeed | null
  window?: ScanWindow | null
  exclude_paths: string[]
  /** Which credentials are stored — never the secrets. */
  auth_kinds: string[]
  login?: LoginSummary | null
  auth_header_names: string[]
  oauth_token_url?: string | null
  api_definition?: ApiDefinitionSummary | null
  site_type: SiteType
  endpoint_filter: EndpointSelector[]
  last_scan?: {
    id: string
    status: string
    created_at: string | null
    finished_at: string | null
    findings_by_severity: Record<string, number>
    /** Why a failed / stopped scan ended; null when it completed. */
    error?: string | null
    stop_reason?: string | null
    completeness?: Completeness
  } | null
  schedule_ids: string[]
  /** Origins beyond the seed's that this target's scans may reach. */
  additional_origins?: string[]
  created_at: string | null
  updated_at: string | null
  sign_in_profile_id?: string | null
  sign_in_profile_name?: string | null
}

export interface TargetBody {
  /** Other origins of the same app (its API), authorized with the target. */
  additional_origins?: string[]
  name: string
  seed_url: string
  authorized_by: string
  confirm: boolean
  notes?: string
  max_depth: number
  max_pages: number
  active: boolean
  dynamic: boolean
  profile: string
  rate_limit_rps?: number
  speed?: ScanSpeed | null
  window?: ScanWindow | null
  exclude_paths?: string[]
  auth_headers?: Record<string, string> | null
  /** A fixed credential carried in the URL or a cookie instead of a header. */
  auth_query?: Record<string, string> | null
  auth_cookies?: Record<string, string> | null
  login?: LoginConfig | null
  oauth?: OAuthConfig | null
  dynamic_token?: DynamicTokenConfig | null
  /** A second, lower-privilege identity: enables the BOLA/IDOR and privilege
   *  escalation checks, which cannot be judged from one identity. */
  secondary_login?: LoginConfig | null
  /** Other accounts for the access-control checks (never returned by the API). */
  personas?: PersonaBody[] | null
  api_definition?: ApiDefinitionBody | null
  site_type?: SiteType
  endpoint_filter?: EndpointSelector[]
  workspace_id?: string
  override_verification?: boolean
  /** Sign in with this sign-in profile instead of credentials given here. */
  sign_in_profile?: string | null
}

/** Partial update. A credential key that is present replaces it (null removes it). */
export type TargetPatch = Partial<Omit<TargetBody, 'api_definition' | 'confirm' | 'rate_limit_rps'>> & {
  confirm?: boolean
  /** null clears the target's rate limit. */
  rate_limit_rps?: number | null
  speed?: ScanSpeed | null
  window?: ScanWindow | null
}

export interface TargetScanBody {
  api_definition?: ApiDefinitionBody
  /** Narrow (or, as [], widen back to all) the operations for this one scan. */
  endpoint_filter?: EndpointSelector[]
  profile?: string
  override_verification?: boolean
}

/** Values pre-filled into the New Scan form when cloning/editing a scan. */
export interface LoginSummary {
  mode: 'form' | 'cookie'
  login_url: string
  username: string
  browser?: boolean
  /** A saved browser session is stored (the session itself is never sent back). */
  has_browser_state?: boolean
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
  speed?: ScanSpeed | null
  window?: ScanWindow | null
  exclude_paths?: string[]
  /** Origins to fill in. The authorization tick is still the operator's. */
  additional_origins?: string[]
  /** Set by "Add this address & re-run": some of the origins are newly blocked ones. */
  origins_from_block?: boolean
  /** Non-secret login settings. The password / session cookie are never sent to the
   *  browser, so they must be re-entered when editing. */
  login?: LoginSummary | null
  /** Editing a saved target rather than starting a one-off scan. */
  target?: Target
  /** Start an API scan of a definition we already found — e.g. from an exposed
   *  OpenAPI document reported by the api-docs-exposure check. */
  site_type?: SiteType
  api_definition_url?: string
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
  /** How it was established (detection/provenance.py). `verified` only says the
   *  signal reproduced, which an inferred difference also does. */
  provenance?: 'confirmed' | 'observed' | 'inferred'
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
  /** Snippets for the detected stack; empty when nothing specific applies. */
  fixes?: FixSnippet[]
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
  summary: { new: number; fixed: number; unchanged: number; regressed: number; severity_increased: number; not_retested: number; total_current: number }
  new: DiffRow[]
  regressed: DiffRow[]
  fixed: DiffRow[]
  unchanged: DiffRow[]
  severity_increased: DiffRow[]
  /** In the previous scan, absent now, but this scan did not finish, tested less, or
   *  never reached the finding's page or input: not fixed. */
  not_retested: DiffRow[]
  /** Why this scan cannot call any previous finding fixed (it tested less). */
  not_comparable?: string[]
  /** Where this scan's coverage fell under half the previous scan's. */
  coverage_collapsed?: string[]
}

export type Role = 'viewer' | 'operator' | 'admin'

/** Where an account's identity comes from. `api_token` / `anonymous` only appear on
 *  GET /me for callers that are not user sessions. */
export type AuthSource = 'local' | 'oidc' | 'saml' | 'scim' | 'api_token' | 'anonymous'

export interface User {
  id: string
  username: string
  role: Role
  disabled: boolean
  created_at: string
  auth_source?: AuthSource
  email?: string | null
  mfa_enabled?: boolean
  /** May still use a password when DAST_SSO_ONLY is on. */
  break_glass?: boolean
  locked?: boolean
  locked_until?: string | null
  failed_logins?: number
}

/** POST /users */
export interface UserCreateBody {
  username: string
  password: string
  role: Role
  email?: string | null
}

/** PATCH /users/{id}. `email` "" or null clears it. */
export interface UserPatch {
  role?: Role
  disabled?: boolean
  break_glass?: boolean
  email?: string | null
}

export type TokenKind = 'api' | 'scim'

export interface ApiToken {
  id: string
  name: string
  prefix: string
  role: Role
  created_at?: string
  kind?: TokenKind | string
  expires_at?: string | null
  last_used_at?: string | null
  /** Only present in the create response — shown once. */
  token?: string
}

/* ------------------------------------------------------------- identity */

/** The outcome of a sign-in step (POST /login, /login/mfa, /auth/sso/exchange). */
export interface LoginResp {
  token: string | null
  role: string | null
  username: string | null
  expires_at: string | null
  mfa_required: boolean
  mfa_token: string | null
  mfa_enrollment_required: boolean
}

export interface SsoProvider {
  kind: 'oidc' | 'saml' | string
  name: string
  /** Relative to the API base (e.g. "/auth/sso/oidc/login"). */
  login_url: string
}

export interface SsoProviders {
  providers: SsoProvider[]
  password_login_enabled: boolean
}

export interface Me {
  id: string
  username: string
  role: string
  mfa_enabled: boolean
  auth_source: AuthSource
  sso_only: boolean
  email: string | null
  mfa_enrollment_required: boolean
  /** null when MFA is off. */
  recovery_codes_remaining: number | null
}

export interface MfaEnrollment {
  secret: string
  otpauth_uri: string
}

export interface SessionInfo {
  id: string
  prefix: string
  created_at: string
  expires_at: string | null
  last_used_at: string | null
  current: boolean
  /** Narrowed to MFA enrollment. */
  restricted: boolean
}

export interface OidcConfig {
  enabled: boolean
  /** Login button label ("Sign in with …"); null = the default name. */
  display_name?: string | null
  issuer: string
  client_id: string
  client_secret_set: boolean
  scopes: string[]
  role_claim: string | null
  role_mapping: Record<string, string>
  default_role: string
  allowed_domains: string[]
  auto_provision: boolean
  group_claim: string | null
  group_workspace_mapping: Record<string, string>
  /** Read-only: register this callback URL with the IdP. null without DAST_PUBLIC_URL. */
  redirect_uri: string | null
  updated_at?: string | null
}

export interface OidcConfigBody {
  enabled: boolean
  display_name: string | null
  issuer: string
  client_id: string
  /** Write-only. Omit or null to keep the stored secret. */
  client_secret?: string | null
  scopes: string[]
  role_claim: string | null
  role_mapping: Record<string, Role>
  default_role: Role
  allowed_domains: string[]
  auto_provision: boolean
  group_claim: string | null
  group_workspace_mapping: Record<string, string>
}

export interface SamlConfig {
  enabled: boolean
  /** Login button label ("Sign in with …"); null = the default name. */
  display_name?: string | null
  idp_entity_id: string
  idp_sso_url: string
  idp_x509_cert: string
  sp_entity_id: string
  acs_url: string | null
  metadata_url: string | null
  attribute_email: string | null
  attribute_role: string | null
  attribute_groups: string | null
  role_mapping: Record<string, string>
  default_role: string
  auto_provision: boolean
  group_workspace_mapping: Record<string, string>
  want_assertions_signed: boolean
  updated_at?: string | null
}

export interface SamlConfigBody {
  enabled: boolean
  display_name: string | null
  idp_entity_id: string
  idp_sso_url: string
  idp_x509_cert: string
  sp_entity_id: string | null
  attribute_email: string | null
  attribute_role: string | null
  attribute_groups: string | null
  role_mapping: Record<string, Role>
  default_role: Role
  auto_provision: boolean
  group_workspace_mapping: Record<string, string>
  want_assertions_signed: boolean
}

export interface ScimToken {
  id: string
  name: string
  prefix: string
  /** Shown once. */
  token: string
  created_at: string
}

export interface AuditEvent {
  event: string
  timestamp: string
  target: string | null
  detail: Record<string, unknown>
}

export interface Priority {
  score: number
  band: string
  factors: string[]
}

export interface Issue {
  fingerprint: string
  check_id: string
  title: string
  severity: string
  cvss_score?: number
  verified?: boolean
  requires_auth?: boolean
  priority?: Priority | null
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
  /** ISO date the SLA runs out, from the severity's deadline or a set due date. */
  sla_due?: string | null
  sla_breached?: boolean
  updated_by?: string
  updated_at?: string | null
  scan_ids?: string[]
  ticket_url?: string | null
  ticket_key?: string | null
}

export type SuppressionScope = 'similar' | 'check_on_host'

export interface SuppressionRule {
  id: string
  check_id: string
  host: string
  path_pattern: string
  param: string | null
  location: string | null
  status: 'false_positive' | 'accepted_risk'
  note: string
  source_fingerprint: string
  owner?: string | null
  workspace_id?: string | null
  created_at?: string | null
  hits: number
  last_matched_at?: string | null
  /** One readable line: what the rule covers. */
  description: string
}

export interface SuppressionRuleBody {
  fingerprint: string
  scope: SuppressionScope
  status: 'false_positive' | 'accepted_risk'
  note: string
  apply_existing?: boolean
  dry_run?: boolean
}

export interface SuppressionRuleCreated {
  rule: SuppressionRule
  /** Fingerprints triaged now (or that would be, for a dry run). */
  applied: string[]
  dry_run: boolean
}

/** Kaplan–Meier remediation forecast (GET /metrics/forecast). */
export interface ForecastModel {
  severity: string
  /** 'severity' — its own curve; 'pooled' — too few fixes, all severities; null — none. */
  basis: 'severity' | 'pooled' | null
  events: number
  censored: number
  median_days: number | null
  p80_days: number | null
  longest_days: number | null
}

export type ForecastBand = 'overdue' | 'likely' | 'at_risk' | 'on_track' | 'unknown' | 'no_deadline'

export interface ForecastIssue {
  fingerprint: string
  title: string
  severity: string
  target_url: string
  age_days: number
  due: string | null
  band: ForecastBand
  p_breach: number | null
  predicted_fix: string | null
  basis: string | null
}

export interface Forecast {
  generated_at: string
  models: ForecastModel[]
  issues: ForecastIssue[]
  issues_total: number
  summary: Record<string, number>
  flow: {
    weeks: number; open_now: number; arrivals_per_week: number; closures_per_week: number
    projected: Record<string, number>; clears_in_weeks: number | null; sentence: string
  }
  notes: string[]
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
  /** The scan policy's display name. */
  policy_name?: string | null
  allow_destructive?: boolean
  rate_limit_rps?: number | null
  speed?: ScanSpeed | null
  window?: ScanWindow | null
  exclude_paths?: string[]
  authorized_by: string
  owner: string | null
  workspace_id: string | null
  created_at: string | null
  /** Set when every fired scan is built from this saved target. */
  target_id?: string | null
}

export interface ScheduleBody {
  /** A URL schedule needs target_url + attestation; a target schedule only target_id. */
  target_url?: string
  target_id?: string
  authorized_by?: string
  confirm?: boolean
  cron?: string
  interval_seconds?: number
  max_depth?: number
  max_pages?: number
  active?: boolean
  dynamic?: boolean
  profile?: string
  workspace_id?: string
  allow_destructive?: boolean
  rate_limit_rps?: number
  speed?: ScanSpeed | null
  window?: ScanWindow | null
  exclude_paths?: string[]
}

export type SchedulePatch = Partial<Pick<Schedule,
  'enabled' | 'cron' | 'interval_seconds' | 'max_depth' | 'max_pages' | 'active' | 'dynamic' | 'workspace_id'
  | 'allow_destructive' | 'rate_limit_rps' | 'exclude_paths' | 'speed'>> & {
  profile?: string
}

/** Another account the IDOR and privilege-escalation checks compare with the main one. */
export interface PersonaBody {
  label: string
  /** lower: less privilege than the main account; peer: another user at its level. */
  level: 'lower' | 'peer'
  login?: LoginConfig | null
  auth_headers?: Record<string, string> | null
  /** May see the main account's data (a teammate): not asked for its objects. */
  shares_data?: boolean
}

/** How each other account signed in during a scan (result.identities). */
export interface IdentityOutcome {
  label: string
  level: 'lower' | 'peer'
  signed_in: boolean
  detail: string
}

export interface LoginConfig {
  /** Login mechanism. Omitted/'form' is a form POST (or 'cookie' when session_cookie
   *  is set); 'digest' does an HTTP Digest handshake against login_url; 'basic'
   *  sends HTTP Basic on every request and has no login step. */
  mode?: 'form' | 'cookie' | 'digest' | 'basic'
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
  /** Refines the Digest success check when a bad password still returns 200. */
  failure_contains?: string | null
  session_cookie?: string | null
  /** Log in by driving the login page in a real browser (JS-drawn and multi-step logins). */
  browser?: boolean
  /** A browser session a person logged into: a session file, or localStorage copied
   *  from the console. A live credential — never returned by the API. */
  browser_state?: string | null
  /** Authenticator secret for a login that asks for a one-time code (never returned). */
  totp_secret?: string | null
  totp_field?: string | null
  /** Text only a signed-out page shows, or a /regex/. */
  signed_out_contains?: string | null
  /** A path or URL a signed-out request is redirected to. */
  signed_out_redirect?: string | null
}

export interface ComplianceControl {
  id: string
  title: string
  /** to_confirm: every finding behind it was inferred; a possible gap to check by hand. */
  status: 'gap' | 'to_confirm' | 'no_issues_observed' | 'not_assessed'
  worst_severity: string | null
  findings: { check_id: string; title: string; severity: string; cwe: string; target_url: string }[]
}

export interface ComplianceStandard {
  key: string
  name: string
  note: string
  summary: {
    controls: number; gaps: number; to_confirm?: number; no_issues: number
    not_assessed?: number; unmapped_findings: number
  }
  controls: ComplianceControl[]
  unmapped_findings: { title: string; cwe: string; severity: string }[]
}

/** The executive brief of one scan (GET /scans/{id}/report/executive.json). */
export interface ExecutiveBrief {
  target: string
  scan_id: string
  generated_at: string
  /** critical | high | medium | low | clean | incomplete */
  posture: string
  posture_label: string
  headline: string
  overview: string[]
  categories: { key: string; title: string; impact: string; count: number; worst: string; verified: number }[]
  actions: {
    check_id: string; title: string; severity: string; count: number; priority: number; band: string
    where: string[]; what: string; due: string | null; overdue: boolean; reasons: string[]
  }[]
  change: string | null
  not_covered: string[]
  owasp: string[]
  counts: Record<string, number>
}

export interface ComplianceReport {
  disclaimer: string
  standards: ComplianceStandard[]
}

export interface QuickScanBody {
  /** Other origins of the same app (its API), authorized with the target. */
  additional_origins?: string[]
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
  /** A fixed credential carried in the URL or a cookie instead of a header. */
  auth_query?: Record<string, string> | null
  auth_cookies?: Record<string, string> | null
  login?: LoginConfig | null
  profile?: string
  workspace_id?: string
  rate_limit_rps?: number
  speed?: ScanSpeed | null
  window?: ScanWindow | null
  override_verification?: boolean
  exclude_paths?: string[]
  oauth?: OAuthConfig | null
  dynamic_token?: DynamicTokenConfig | null
  secondary_login?: LoginConfig | null
  /** Other accounts for the access-control checks (never returned by the API). */
  personas?: PersonaBody[] | null
  api_definition?: ApiDefinitionBody | null
  site_type?: SiteType
  endpoint_filter?: EndpointSelector[]
  /** Sign in with this sign-in profile instead of credentials given here. */
  sign_in_profile?: string | null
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
export const SIEM_KINDS = ['splunk_hec', 'syslog', 'http_ndjson', 'elastic', 'sentinel'] as const
export type ChannelKind = (typeof CHANNEL_KINDS)[number]
export type TrackerKind = (typeof TRACKER_KINDS)[number]
export type SiemKind = (typeof SIEM_KINDS)[number]
export type IntegrationKind = ChannelKind | TrackerKind | SiemKind

export const NOTIFY_EVENTS = [
  'scan.completed', 'scan.failed', 'finding.new_high', 'finding.regressed', 'sla.breached',
] as const
/** SIEM destinations also accept every finding of a completed scan. */
export const SIEM_EVENTS = [...NOTIFY_EVENTS, 'finding.all'] as const
export type NotifyEvent = (typeof SIEM_EVENTS)[number]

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

/* ------------------------------------------------------------ share links */

export type ShareFormat = 'html' | 'pdf' | 'json'

export interface ShareBody {
  format: ShareFormat
  /** Clamped server-side to 1..720; default 168. */
  expires_in_hours?: number
  note?: string
}

/** POST /scans/{id}/shares — the only response carrying the token (inside `url`). */
export interface ShareCreated {
  id: string
  url: string
  format: ShareFormat
  expires_at: string
}

export interface Share {
  id: string
  scan_id: string
  format: ShareFormat
  created_by: string | null
  created_at: string | null
  expires_at: string | null
  revoked_at: string | null
  last_accessed_at: string | null
  access_count: number
  note: string
  /** Not revoked and not expired. */
  active: boolean
}

/* ----------------------------------------------------- report schedules */

export type ReportFormat = 'pdf' | 'html'

export interface ReportSchedule {
  id: string
  name: string
  owner: string | null
  workspace_id: string | null
  target: string | null
  asset_id: string | null
  cron: string | null
  interval_seconds: number | null
  format: ReportFormat
  include_compliance: boolean
  recipients: string[]
  integration_id: string
  include_share_link: boolean
  share_expires_in_hours: number
  only_if_changed: boolean
  enabled: boolean
  next_run_at: string | null
  last_run_at: string | null
  /** sent | skipped | failed */
  last_status: string | null
  last_detail: string | null
  last_scan_id: string | null
  created_at: string | null
}

export interface ReportScheduleBody {
  name: string
  target: string | null
  asset_id: string | null
  cron: string | null
  interval_seconds: number | null
  format: ReportFormat
  include_compliance: boolean
  recipients: string[]
  integration_id: string
  include_share_link: boolean
  share_expires_in_hours: number
  only_if_changed: boolean
  enabled: boolean
  workspace_id: string | null
}

export type ReportSchedulePatch = Partial<ReportScheduleBody>

/* ------------------------------------------------------------------ trend */

export type Severity = (typeof SEVERITIES)[number]

export interface TrendDay {
  /** YYYY-MM-DD */
  date: string
  open: Record<Severity, number>
  new: number
  fixed: number
  accepted: number
  /** Closed as false positive that day: not a fix, so not counted in `fixed`. */
  dismissed?: number
}

export interface Trend {
  generated_at: string
  /** Oldest first. */
  days: TrendDay[]
  mttr_days: Record<string, number | null>
  totals: { open: number; new_last_7d: number; fixed_last_7d: number }
}

/* --------------------------------------------------------------- branding */

export type BrandingField = 'org_name' | 'logo_url' | 'report_title' | 'prepared_for'

export interface Branding {
  org_name: string
  logo_url: string
  report_title: string
  prepared_for: string
  source: Record<BrandingField, 'settings' | 'env' | 'default'>
}

export type BrandingBody = Record<BrandingField, string>

/* ------------------------------------------------ vulnerability intel feed */

/** One row of GET /intel/status — a feed source's freshness. `feed` is the
 *  aggregate; `osv` / `nvd` / `seed` are the per-source rows. */
export interface IntelSourceStatus {
  source: string
  last_fetched_at: string | null
  last_success_at: string | null
  record_count: number
  content_hash: string | null
  last_error: string | null
}

/** GET /intel/status */
export interface IntelStatus {
  sources: IntelSourceStatus[]
}

/** POST /intel/refresh */
export interface IntelRefreshResult {
  changed: boolean
  records: number
  products: number
  /** source name → error message; empty when every source was reached. */
  errors: Record<string, string>
  content_hash: string | null
  sources: IntelSourceStatus[]
}

/* ---------------------------------------------------- mobile app scanning */

/** One MASVS category in a mobile scan's coverage summary. */
export interface MasvsCategory {
  id: string
  title: string
  finding_count: number
  severity_counts: Record<string, number>
}

export interface MasvsSummary {
  categories: MasvsCategory[]
  total_findings: number
  severity_totals: Record<string, number>
}

/** POST /mobile/scan and GET /mobile/scan/{id}. */
export interface MobileScanResult {
  id: string
  platform: string | null
  package_ref: string
  status: string
  has_backend_endpoints: boolean
  backend_endpoint_count: number
  /** The auto-launched backend DAST scan id, when scan_backend was requested. */
  backend_scan_id: string | null
  authorized_by: string
  masvs: MasvsSummary
  created_at?: string | null
  findings: Finding[]
}

/** Options for POST /mobile/scan (the package is the raw request body). */
export interface MobileScanOptions {
  authorizedBy: string
  filename: string
  scanBackend?: boolean
  overrideVerification?: boolean
  workspaceId?: string
}

/* --------------------------------------------------------- surface diff */

/** One reachable-surface entry: an endpoint (param/location null) or an
 *  injectable input on it. */
export interface SurfaceDiffRow {
  method: string
  url_template: string
  param: string | null
  location: string | null
}

/** GET /scans/{id}/report/surface-diff — endpoints/inputs added or removed
 *  against a baseline scan. */
export interface SurfaceDiff {
  summary: { added: number; removed: number; unchanged: number; total_previous: number; total_current: number }
  added: SurfaceDiffRow[]
  removed: SurfaceDiffRow[]
  unchanged: SurfaceDiffRow[]
  baseline_scan_id: string | null
}

/** Hosts of the scanned domain outside this scan's scope: linked from its pages, or
 *  found in public certificate logs / DNS. Nothing on them was tested. */
export interface RelatedHosts {
  root: string
  /** "done" | "partial: …" | "off" | "not applicable" | "failed: …" */
  lookup: string
  hosts: { host: string; sources: string[]; addresses: string[] }[]
  more: number
}

/** Whether scans look up the target domain's other hosts in public certificate logs. */
export interface RelatedHostsSetting {
  lookup_enabled: boolean
  source: 'settings' | 'env' | 'default'
}

/** Whether the scan's browser loads a page's libraries from public CDNs. */
export interface LibraryCdnSetting {
  enabled: boolean
  source: 'settings' | 'env' | 'default'
  hosts: string[]
}

/* ------------------------------------------------------------ technologies */

export interface TechnologyHost {
  host: string
  scan_id: string
  scanned_at: string | null
  evidence: string[]
  /** Versions a response disclosed; empty when none did. */
  versions: string[]
  /** outdated: known CVEs at the disclosed version. unconfirmed: a distribution build. */
  status: 'outdated' | 'unconfirmed' | null
  cves: number
  worst: string | null
  open_counts: Record<string, number>
}

export interface Technology {
  tech: string
  label: string
  layer: 'server' | 'cdn' | 'platform' | 'frontend' | 'library' | string
  host_count: number
  outdated_hosts: number
  unconfirmed_hosts: number
  versions: string[]
  worst: string | null
  open_counts: Record<string, number>
  hosts: TechnologyHost[]
}

/* --------------------------------------------------------------- campaigns */

/** A group scan: one scan per target, one rolled-up report. */
export interface Campaign {
  id: string
  name: string
  client: string
  authorized_by: string
  created_at: string
  scan_ids: string[]
  rollup: {
    targets: number; finished: number; running: number; findings: number
    findings_by_severity: Record<string, number>; scans_by_status: Record<string, number>
  }
  scans: Scan[]
  owner?: string | null
  workspace_id?: string | null
}

export interface CampaignBody {
  name: string
  client?: string
  targets: string[]
  authorized_by: string
  confirm: boolean
  max_depth?: number
  max_pages?: number
  active?: boolean
  dynamic?: boolean
  /** Scan policy id for every scan in the group. */
  profile?: string
  rate_limit_rps?: number | null
  speed?: ScanSpeed | null
  window?: ScanWindow | null
  workspace_id?: string | null
  /** Sign in with this sign-in profile instead of credentials given here. */
  sign_in_profile?: string | null
}


// ---- scan policies: which checks a scan runs (GET /checks, /policies)
export type PolicyGroup = 'general' | 'focused' | 'compliance' | 'custom'

export interface CheckEntry {
  id: string
  name: string
  /** passive | site | flow | active | post-scan */
  stages: string[]
  /** passive | safe | intrusive | destructive */
  risk: string
  owasp: string
  owasp_category: string
  cwes: string[]
  severity: string
  /** vulnerability | hardening | note */
  kind: string
  /** destructive | oast | browser | second-identity | login | api-definition */
  needs: string[]
  site_types: string[]
  summary: string
}

/** Which discovered inputs the active pass attacks; null fields keep full coverage. */
export interface AttackSettings {
  locations?: string[] | null
  max_inputs_per_page?: number | null
  route_samples?: number | null
  header_endpoints?: number | null
  /** Each injection check tries at most this many payloads of each technique. */
  payload_limit?: number | null
}

export interface PolicyUsage {
  targets: { id: string; name: string }[]
  schedules: { id: string; seed_url: string }[]
}

export interface ScanPolicy {
  id: string
  name: string
  description: string
  group: PolicyGroup
  builtin: boolean
  checks: string[]
  check_count: number
  catalog_size: number
  base: string | null
  include_new: boolean
  attack: AttackSettings | null
  created_by: string | null
  created_at: string | null
  updated_at: string | null
  used_by: PolicyUsage | null
}

export interface PolicyBody {
  name: string
  description?: string
  base?: string | null
  checks?: string[]
  include_new?: boolean
  attack?: AttackSettings | null
}

export type PolicyPatch = Partial<Pick<PolicyBody, 'name' | 'description' | 'checks' | 'include_new' | 'attack'>>


// ---- speed and limits: how fast a scan works and how long it may run
export interface ScanSpeed {
  /** Active-pass tests run at once (1-8). */
  concurrency?: number
  /** Pages the browser checks load at once (1-8). */
  browser_concurrency?: number
  time_limit_minutes?: number
  request_budget?: number
}

export interface ScanLimits {
  concurrency_default: number
  browser_concurrency_default: number
  concurrency_max: number
  time_limit_minutes_default: number
  time_limit_minutes_max: number
  request_budget_default: number
  request_budget_max: number
}

// ---- the pre-scan sign-in check (POST /sign-in-check)
export interface SignInView {
  status: number; title: string; bytes: number; login_form: boolean
  /** Where a redirect sends the visitor. */
  redirect?: string | null
}
export interface SignInCheck {
  signed_in: boolean | null
  detail: string | null
  page: string
  signed_in_view: SignInView | null
  anonymous_view: SignInView | null
  distinguishable: boolean
  similarity: number | null
  sign_out_signals: string[]
  verdict: string
  /** How each other account signed in. */
  identities?: IdentityOutcome[]
}

/** When a target may be scanned (days 0 = Monday; HH:MM local; end <= start = overnight). */
export interface ScanWindow {
  days: number[]
  start: string
  end: string
  timezone: string
  continue_next: boolean
}

// ---- the discovery workspace (GET /discovery)
export interface DiscoveredHost {
  host: string
  root: string
  sources: string[]
  addresses: string[]
  cname: string[]
  first_seen: string | null
  last_seen: string | null
  status: 'new' | 'ignored'
  note: string
  score: number
  band: 'high' | 'medium' | 'low'
  reasons: string[]
  is_target: boolean
  /** Already authorized for scanning (its home page may be fetched once per run). */
  authorized: boolean
  last_scanned: string | null
  /** What its home page showed when discovery fetched it: only ever an authorized host. */
  answer: DiscoveryAnswer | null
}

export interface DiscoveryAnswer {
  answered: boolean
  checked_at: string
  url: string
  status?: number
  title?: string
  server?: string
  sign_in_form?: boolean
  default_page?: boolean
  listing?: boolean
  plain_http_only?: boolean
  error?: string
}

export interface DiscoverySettings {
  seeds: string[]
  exclusions: string[]
  include_targets: boolean
  /** Fetch the home page of hosts already authorized for scanning, once per run. */
  check_authorized: boolean
  /** Organisation names as certificates state them, searched for in certificate logs. */
  organisations: string[]
  updated_by?: string | null
  updated_at?: string | null
}

export interface DiscoveryRun {
  state: 'running' | 'done' | 'interrupted'
  started_at: string
  finished_at?: string
  roots: string[]
  certificate_logs: boolean
  hosts: number
  new_hosts: number
  /** Authorized hosts whose home page was fetched. */
  checked?: number
  errors: string[]
}

export interface DiscoveryView {
  settings: DiscoverySettings
  certificate_logs: boolean
  roots: string[]
  run: DiscoveryRun | null
  hosts: DiscoveredHost[]
}

// ---- sign-in profiles: one login for several targets (GET /sign-in-profiles)
export interface SignInProfile {
  id: string
  name: string
  description: string
  hosts: string[]
  auth_kinds: string[]
  summary: { kinds?: string[]; login_url?: string; username?: string; browser?: boolean
    mode?: string; has_totp?: boolean; header_names?: string[]; token_url?: string }
  created_by: string | null
  created_at: string | null
  updated_at: string | null
  used_by: { id: string; name: string }[]
}

export interface SignInProfileBody {
  name: string
  description?: string
  hosts: string[]
  login?: LoginConfig | null
  auth_headers?: Record<string, string> | null
}
