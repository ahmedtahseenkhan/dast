import { type ChangeEvent, useEffect, useState } from 'react'
import { Link, useLocation, useNavigate } from 'react-router-dom'
import { api, hasRole } from '../api'
import type {
  ApiDefinitionBody, ApiDefinitionFormat, ApiDefinitionPreview, DynamicTokenConfig,
  LoginConfig, OAuthConfig, QuickScanBody,
  ScanPrefill, ScanSpeed, ScanWindow, SiteType, Target, TargetBody, TargetPatch,
  SignInCheck, SignInProfile, Workspace,
} from '../types'
import { Card, Icon, Notice } from '../ui'
import { ApiDefinitionCard, endpointFilterFor, type PickedFile } from './ApiDefinitionCard'
import { PolicyPicker, policyLabel, usePolicies } from './PolicyPicker'
import { hostOf, profileFits } from './SignInProfiles'
import { SpeedFields, speedBody, speedProblem, speedSummary, useScanLimits } from './SpeedFields'
import { WindowFields, windowSummary } from './WindowFields'
import {
  DynamicTokenFields, EMPTY_DYNAMIC_TOKEN, WHERE_LABEL, type TokenWhere,
} from './DynamicTokenFields'

const LOCAL = /^https?:\/\/(localhost|127\.0\.0\.1)(:|\/|$)/i

/** A saved target as New Scan pre-fill values (secrets are never available). */
function prefillFromTarget(t: Target): ScanPrefill {
  return {
    url: t.seed_url, depth: t.max_depth, pages: t.max_pages, active: t.active, dynamic: t.dynamic,
    profile: t.profile, authorized_by: t.authorized_by, workspace_id: t.workspace_id,
    rate_limit_rps: t.rate_limit_rps, speed: t.speed ?? null, window: t.window ?? null, exclude_paths: t.exclude_paths, login: t.login ?? null, target: t,
    additional_origins: t.additional_origins,
  }
}

/** An exact origin as a person types one; the server validates it properly. */
const ORIGIN = /^https?:\/\/[^\s/?#@*]+\/?$/i

const originOf = (u: string): string => { try { return new URL(u).origin } catch { return '' } }
export function NewScan() {
  const nav = useNavigate()
  const locState = useLocation().state as { prefill?: ScanPrefill; newTarget?: boolean } | null
  const editTarget = locState?.prefill?.target
  const pre = editTarget ? prefillFromTarget(editTarget) : locState?.prefill
  const [url, setUrl] = useState(pre?.url ?? '')
  const [authBy, setAuthBy] = useState(pre?.authorized_by ?? '')
  // Never pre-ticked: re-running against a target is a fresh authorization decision,
  // so the operator re-attests every time even when everything else is pre-filled.
  const [confirm, setConfirm] = useState(false)
  const [depth, setDepth] = useState(pre?.depth ?? 2)
  const [pages, setPages] = useState(pre?.pages ?? 50)
  const [active, setActive] = useState(pre?.active ?? true)
  const [dynamic, setDynamic] = useState(pre?.dynamic ?? false)
  const [profile, setProfile] = useState<string>(pre?.profile || 'deep')
  const { policies, loaded: policiesLoaded } = usePolicies()
  const policy = policies.find((p) => p.id === profile)
  const [browserAvailable, setBrowserAvailable] = useState<boolean | null>(null)

  // JS/SPA rendering defaults ON wherever the server can actually do it. Off by
  // default, a single-page app crawls as one page and every active check has
  // nothing to test — the scan looks finished and is empty.
  useEffect(() => {
    api.health().then((h) => {
      const ok = Boolean(h.browser_available)
      setBrowserAvailable(ok)
      if (ok && pre?.dynamic === undefined) setDynamic(true)
    }).catch(() => setBrowserAvailable(null))
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  const preLogin = pre?.login ?? null
  const preToken = Boolean(editTarget?.auth_kinds.includes('auth_headers')) && !preLogin
  const [useLogin, setUseLogin] = useState(Boolean(preLogin) || preToken || Boolean(editTarget?.sign_in_profile_id))
  // A saved sign-in profile in place of credentials typed here: one SSO or test
  // account several targets share. Its secrets never reach the browser.
  const [signInProfiles, setSignInProfiles] = useState<SignInProfile[]>([])
  const [signInProfileId, setSignInProfileId] = useState(editTarget?.sign_in_profile_id ?? '')
  useEffect(() => { api.listSignInProfiles().then(setSignInProfiles).catch(() => setSignInProfiles([])) }, [])
  const viaProfile = useLogin && Boolean(signInProfileId)
  const pickedProfile = signInProfiles.find((p) => p.id === signInProfileId)
  const [authMode, setAuthMode] = useState<
    'form' | 'cookie' | 'token' | 'digest' | 'oauth' | 'basic'
  >(preToken ? 'token' : (preLogin?.mode as 'form' | 'cookie' | 'digest' | undefined) ?? 'form')
  const [sessionCookie, setSessionCookie] = useState('')
  // A browser session a person logged into: a session file, or storage copied from
  // the console. Like the cookie, never sent back by the server, so never pre-filled.
  const [browserState, setBrowserState] = useState('')
  const [browserStateName, setBrowserStateName] = useState<string | null>(null)
  // Log in through a real browser. Follows the JS / SPA rendering choice until the
  // operator picks: an app that needs a browser to render usually needs one to log in.
  const [browserLoginChoice, setBrowserLoginChoice] = useState<boolean | null>(
    preLogin ? Boolean(preLogin.browser) : null,
  )
  const browserLogin = browserLoginChoice ?? dynamic
  // A fixed token can ride in a header, a query parameter or a cookie; a dynamic one
  // is fetched from the API's own auth endpoint and re-minted before it expires.
  const [tokenKind, setTokenKind] = useState<'fixed' | 'dynamic'>('fixed')
  const [tokenWhere, setTokenWhere] = useState<TokenWhere>('header')
  const [dynamicToken, setDynamicToken] = useState<DynamicTokenConfig>(EMPTY_DYNAMIC_TOKEN)
  // OAuth2 machine-to-machine: the engine has supported this since the depth
  // roadmap, but until now only the CLI and the raw API could reach it.
  const [oauth, setOauth] = useState<OAuthConfig>({
    token_url: editTarget?.oauth_token_url ?? '', client_id: '', client_secret: '',
    grant: 'client_credentials', scope: '', use_basic_auth: false,
  })
  // A second, lower-privilege identity. Without it the BOLA/IDOR and privilege
  // escalation checks cannot run at all — they need two identities to compare.
  const [useSecondary, setUseSecondary] = useState(false)
  const [secondary, setSecondary] = useState<LoginConfig>({
    login_url: '', username_field: 'username', password_field: 'password',
    username: '', password: '',
  })
  const [headerName, setHeaderName] = useState(editTarget?.auth_header_names[0] ?? 'Authorization')
  const [headerValue, setHeaderValue] = useState('')
  const [login, setLogin] = useState<LoginConfig>({
    login_url: preLogin?.login_url ?? '',
    username_field: preLogin?.username_field ?? 'username',
    password_field: preLogin?.password_field ?? 'password',
    username: preLogin?.username ?? '',
    password: '', // secrets are never sent to the browser — re-enter it
    csrf_field: preLogin?.csrf_field ?? '',
    cookies: {},
    verify_url: preLogin?.verify_url ?? '',
    success_contains: preLogin?.success_contains ?? '',
  })
  const kvToStr = (kv?: Record<string, string> | null) =>
    Object.entries(kv ?? {}).map(([k, v]) => `${k}=${v}`).join(', ')
  const [cookiesStr, setCookiesStr] = useState(kvToStr(preLogin?.cookies))
  const [extraStr, setExtraStr] = useState(kvToStr(preLogin?.extra_fields))

  const [err, setErr] = useState<string | null>(null)
  const [busy, setBusy] = useState(false)
  const [signInCheck, setSignInCheck] = useState<SignInCheck | null>(null)
  // Which button the current error belongs to: the sign-in check shows its own.
  const [errFrom, setErrFrom] = useState<'scan' | 'check'>('scan')
  const [originsText, setOriginsText] = useState((pre?.additional_origins ?? []).join('\n'))
  const origins = originsText.split(/[\s,]+/).filter(Boolean)

  // API definition: test the endpoints it declares instead of crawling.
  const [siteType, setSiteType] = useState<SiteType>(
    pre?.site_type ?? editTarget?.site_type ?? (editTarget?.api_definition ? 'api' : 'web'))
  const [definition, setDefinition] = useState<PickedFile | null>(null)
  const [defFormat, setDefFormat] = useState<ApiDefinitionFormat>('auto')
  const [postmanEnv, setPostmanEnv] = useState<PickedFile | null>(null)
  const [preview, setPreview] = useState<ApiDefinitionPreview | null>(null)
  // A definition fetched at scan time instead of uploaded; mutually exclusive
  // with a picked file, as the API requires.
  const [defSourceUrl, setDefSourceUrl] = useState(
    pre?.api_definition_url ?? editTarget?.api_definition?.source_url ?? '')
  const [selected, setSelected] = useState<Set<string>>(new Set())
  function definitionBody(): ApiDefinitionBody | null {
    // Exactly one source, which is what the API accepts: a URL is re-read every run,
    // an uploaded file is a snapshot of the day it was exported.
    const url = defSourceUrl.trim()
    if (url && url !== 'https://') return { format: defFormat, source_url: url }
    if (!definition) return null
    return {
      format: defFormat, content: definition.content, filename: definition.name,
      ...(postmanEnv ? { environment: postmanEnv.content } : {}),
    }
  }

  // Saved target: register it (with its login and definition) for schedules and CI.
  const [saveTarget, setSaveTarget] = useState(Boolean(locState?.newTarget || editTarget))
  const [targetName, setTargetName] = useState(editTarget?.name ?? '')
  const [notes, setNotes] = useState(editTarget?.notes ?? '')
  // Editing: stored credentials stay unless the operator chooses to replace them.
  const [replaceCreds, setReplaceCreds] = useState(!editTarget)
  // Another host, port or scheme can be another app: it needs the attestation again.
  const hostChanged = Boolean(editTarget) && originOf(url.trim()) !== originOf(editTarget!.seed_url)
  // Only addresses the target does not already have need the attestation.
  const savedOrigins = new Set((editTarget?.additional_origins ?? []).map(originOf))
  const newOrigins = origins.filter((o) => !savedOrigins.has(originOf(o)))

  // Advanced: tenancy, pacing, exclusions, and the admin verification override.
  const isAdmin = hasRole('admin')
  const [workspaces, setWorkspaces] = useState<Workspace[]>([])
  const [workspaceId, setWorkspaceId] = useState(pre?.workspace_id ?? '')
  const [rateLimit, setRateLimit] = useState(pre?.rate_limit_rps != null ? String(pre.rate_limit_rps) : '')
  const [speed, setSpeed] = useState<ScanSpeed>(pre?.speed ?? {})
  const [scanWindow, setScanWindow] = useState<ScanWindow | null>(pre?.window ?? null)
  const limits = useScanLimits()
  const [excludeText, setExcludeText] = useState((pre?.exclude_paths ?? []).join('\n'))
  const advancedPrefilled = Boolean(pre?.workspace_id || pre?.exclude_paths?.length)
  const [verifyDetail, setVerifyDetail] = useState<string | null>(null)
  const [overrideVerification, setOverrideVerification] = useState(false)
  useEffect(() => {
    api.listWorkspaces().then(setWorkspaces).catch(() => setWorkspaces([]))
  }, [])
  const excludePaths = excludeText.split('\n').map((l) => l.trim()).filter(Boolean)

  function parseKv(s: string): Record<string, string> {
    const out: Record<string, string> = {}
    s.split(/[,\n]/).map((p) => p.trim()).filter(Boolean).forEach((p) => {
      const i = p.indexOf('=')
      if (i > 0) out[p.slice(0, i).trim()] = p.slice(i + 1).trim()
    })
    return out
  }

  // Pasting a bare JWT into an `Authorization` header is the most common mistake —
  // it must be sent as `Bearer <token>`. Add the scheme when it's clearly missing,
  // but never touch a custom header (X-API-Key etc.) or a value that already has one.
  function authHeader(): Record<string, string> {
    const name = headerName.trim() || 'Authorization'
    let value = headerValue.trim()
    if (name.toLowerCase() === 'authorization' && !/^(bearer|basic|token|digest)\s/i.test(value)) {
      value = `Bearer ${value}`
    }
    return { [name]: value }
  }

  // ---- the brief: the form as it stands, in plain words
  const urlOk = /^https?:\/\//i.test(url.trim())
  const needsAttestation = !editTarget || hostChanged || newOrigins.length > 0
  const todo = [
    !urlOk && 'Enter the target URL',
    saveTarget && !targetName.trim() && 'Name the target',
    needsAttestation && !authBy.trim() && 'Say who authorizes this scan',
    needsAttestation && !confirm && 'Confirm you are authorized to test it',
    policiesLoaded && !policy && 'Choose a scan policy that exists',
  ].filter((t): t is string => Boolean(t))
  const keepsStored = Boolean(editTarget) && !replaceCreds
  const signIn = keepsStored
    ? (editTarget!.sign_in_profile_name ? 'Sign-in profile kept'
      : editTarget!.auth_kinds.length ? 'Stored credentials kept' : null)
    : !useLogin ? null
      : viaProfile ? 'Sign-in profile'
      : authMode === 'form' ? (browserLogin ? 'Browser login' : 'Form login')
        : authMode === 'cookie' ? 'Saved browser session'
          : authMode === 'token' ? (tokenKind === 'dynamic' ? 'API token, refreshed by the scanner' : 'Fixed API token')
            : authMode === 'digest' ? 'HTTP Digest' : authMode === 'oauth' ? 'OAuth 2.0' : 'HTTP Basic'
  const signInWho = !keepsStored && useLogin && !viaProfile && (authMode === 'form' || authMode === 'digest' || authMode === 'basic')
    ? login.username.trim() : ''
  const signInNote = !signIn ? 'Only pages reachable without a login'
    : keepsStored ? (editTarget!.sign_in_profile_name ?? editTarget!.auth_kinds.join(', '))
      : viaProfile ? (pickedProfile?.name ?? '') : signInWho ? `as ${signInWho}` : ''

  async function start(action: 'scan' | 'save' | 'check' = 'scan') {
    setErrFrom(action === 'check' ? 'check' : 'scan')
    setErr(null)
    if (!/^https?:\/\//i.test(url.trim())) { setErr('Enter a full URL, e.g. https://example.com'); return }
    const badOrigin = origins.find((o) => !ORIGIN.test(o))
    if (badOrigin) { setErr(`“${badOrigin}” is not an origin. Use scheme, host and port only, e.g. https://api.example.com or http://10.0.0.5:8000.`); return }
    if (needsAttestation && !confirm) { setErr('You must confirm you are authorized to test this target.'); return }
    if (needsAttestation && !authBy.trim()) { setErr('Enter who is authorizing this scan.'); return }
    if (saveTarget && !targetName.trim()) { setErr('Give the target a name — pipelines and schedules refer to it by name.'); return }
    const sendCreds = replaceCreds
    // Credentials typed on this page; a sign-in profile replaces them.
    const manual = useLogin && !signInProfileId
    const tokenMode = manual && authMode === 'token'
    if (sendCreds && manual && authMode === 'cookie' && !sessionCookie.trim() && !browserState.trim()) {
      setErr('Paste the session cookie, or add the browser session file.'); return
    }
    if (sendCreds && manual && authMode === 'form' && browserLogin && !login.login_url.trim()) {
      setErr('Enter the login page URL.'); return
    }
    if (sendCreds && tokenMode && tokenKind === 'fixed' && !headerValue.trim()) {
      setErr('Paste the API token to send.'); return
    }
    if (sendCreds && tokenMode && tokenKind === 'dynamic' && !dynamicToken.token_url.trim()) {
      setErr('Enter the URL of the service that issues the token.'); return
    }
    if (sendCreds && manual && authMode === 'basic' && !login.username.trim()) {
      setErr('Enter the username for HTTP Basic authentication.'); return
    }
    if (sendCreds && manual && authMode === 'digest' && !login.login_url.trim()) { setErr('Enter the URL that requires HTTP Digest authentication.'); return }
    if (sendCreds && manual && authMode === 'oauth' && !(oauth.token_url.trim() && oauth.client_id.trim())) {
      setErr('Enter the OAuth token endpoint and client ID.'); return
    }
    if (sendCreds && useSecondary && !(secondary.login_url.trim() && secondary.username.trim())) {
      setErr('The second identity needs a login URL and a username — or turn it off.'); return
    }
    // Pre-filled forms never carry the password; submitted blank, the app reports
    // "invalid credentials" a minute later and the real cause is invisible.
    if (sendCreds && manual && authMode === 'form' && login.username.trim() && !login.password) {
      setErr('Enter the password. It is never pre-filled, so a re-run needs it again.'); return
    }
    let rps: number | undefined
    if (rateLimit.trim()) {
      rps = Number(rateLimit)
      if (!Number.isFinite(rps) || rps <= 0 || rps > 100) { setErr('Rate limit must be a number above 0 and at most 100 requests/second.'); return }
    }
    const badSpeed = speedProblem(speed, limits)
    if (badSpeed) { setErr(badSpeed); return }
    setBusy(true)
    try {
      const oauthMode = manual && authMode === 'oauth'
      const basicMode = manual && authMode === 'basic'
      // A fixed token rides wherever the operator said; only the header form gets
      // the automatic "Bearer " prefix, since a query or cookie value is sent raw.
      const fixedToken = tokenMode && tokenKind === 'fixed' && headerValue.trim()
      const creds: Pick<
        QuickScanBody,
        'auth_headers' | 'auth_query' | 'auth_cookies' | 'login' | 'oauth'
        | 'dynamic_token' | 'secondary_login'
      > = {
        auth_headers: fixedToken && tokenWhere === 'header' ? authHeader() : null,
        auth_query: fixedToken && tokenWhere === 'query'
          ? { [headerName.trim() || 'api_key']: headerValue.trim() } : null,
        auth_cookies: fixedToken && tokenWhere === 'cookie'
          ? { [headerName.trim() || 'session']: headerValue.trim() } : null,
        dynamic_token: tokenMode && tokenKind === 'dynamic'
          ? { ...dynamicToken, token_url: dynamicToken.token_url.trim() }
          : null,
        oauth: oauthMode
          ? {
              ...oauth,
              token_url: oauth.token_url.trim(),
              client_id: oauth.client_id.trim(),
              scope: oauth.scope?.trim() || null,
            }
          : null,
        secondary_login: useSecondary
          ? {
            ...secondary, verify_url: secondary.verify_url || null,
            // The same app, so the same way in — and the same "Organization" field.
            browser: authMode === 'form' && browserLogin,
            extra_fields: authMode === 'form' && browserLogin ? parseKv(extraStr) : undefined,
          }
          : null,
        // Basic is a header computed server-side from these two fields; it has no
        // login step, but the credentials travel in the login block to get there.
        login: basicMode
          ? { ...login, mode: 'basic' as const, login_url: '' }
          : !manual || tokenMode || oauthMode
          ? null
          : authMode === 'cookie'
            ? {
                ...login, login_url: '', username: '', password: '',
                session_cookie: sessionCookie.trim() || null,
                browser_state: browserState.trim() || null,
                // Storage copied from the console carries no address; the target's
                // is where it came from.
                verify_url: login.verify_url || (browserState.trim() ? url.trim() : null) || null,
                success_contains: login.success_contains || null,
              }
            : authMode === 'digest'
              ? {
                  mode: 'digest' as const,
                  login_url: login.login_url,
                  username: login.username,
                  password: login.password,
                  username_field: login.username_field,
                  password_field: login.password_field,
                  success_contains: login.success_contains || null,
                  failure_contains: login.failure_contains || null,
                }
              : {
                ...login,
                csrf_field: login.csrf_field || null,
                verify_url: login.verify_url || null,
                success_contains: login.success_contains || null,
                cookies: parseKv(cookiesStr),
                extra_fields: parseKv(extraStr),
                browser: browserLogin,
              },
      }
      // With a profile only the second account (another identity) travels beside it.
      const signInBody = viaProfile
        ? { sign_in_profile: signInProfileId, secondary_login: creds.secondary_login }
        : creds
      const endpointFilter = endpointFilterFor(preview, selected)
      const settings = {
        max_depth: depth, max_pages: pages, active, dynamic, profile,
        site_type: siteType,
        ...(endpointFilter.length ? { endpoint_filter: endpointFilter } : {}),
        ...(workspaceId ? { workspace_id: workspaceId } : {}),
        ...(rps !== undefined ? { rate_limit_rps: rps } : {}),
        ...(speedBody(speed) ? { speed: speedBody(speed) } : {}),
        ...(scanWindow ? { window: scanWindow } : {}),
        ...(excludePaths.length ? { exclude_paths: excludePaths } : {}),
        // Editing a target replaces its list, so an emptied box clears it.
        ...(origins.length || editTarget ? { additional_origins: origins } : {}),
        ...(isAdmin && verifyDetail && overrideVerification ? { override_verification: true } : {}),
      }
      const apiDefinition = definitionBody()

      if (action === 'check') {
        // The same body a scan would send; the server signs in and compares the views.
        setSignInCheck(await api.signInCheck({
          target_url: url.trim(), authorized_by: authBy.trim(), confirm, ...settings, ...signInBody,
        }))
        return
      }
      if (!saveTarget) {
        const body: QuickScanBody = {
          target_url: url.trim(), authorized_by: authBy.trim(), confirm, ...settings, ...signInBody,
          ...(apiDefinition ? { api_definition: apiDefinition } : {}),
        }
        const scan = await api.quickscan(body)
        nav(`/scans/${scan.id}`)
        return
      }

      let target: Target
      if (editTarget) {
        const patch: TargetPatch = {
          name: targetName.trim(), seed_url: url.trim(), notes, ...settings,
          ...(needsAttestation ? { authorized_by: authBy.trim(), confirm } : {}),
          // Credentials typed here detach the target from its profile.
          ...(sendCreds ? (viaProfile ? signInBody : { ...creds, sign_in_profile: null }) : {}),
          exclude_paths: excludePaths,
          rate_limit_rps: rps ?? null,
          // Blank fields return the target to the server's defaults.
          speed: speedBody(speed),
          window: scanWindow,
        }
        target = await api.updateTarget(editTarget.id, patch)
        if (apiDefinition) target = await api.putTargetApiDefinition(target.id, apiDefinition)
      } else {
        const body: TargetBody = {
          name: targetName.trim(), seed_url: url.trim(), authorized_by: authBy.trim(), confirm, notes,
          ...settings, ...signInBody, ...(apiDefinition ? { api_definition: apiDefinition } : {}),
        }
        target = await api.createTarget(body)
      }
      if (action === 'save') { nav('/targets'); return }
      const scan = await api.scanTarget(target.id)
      nav(`/scans/${scan.id}`)
    } catch (e) {
      const msg = String(e instanceof Error ? e.message : e)
      // 422 from DAST_REQUIRE_TARGET_VERIFICATION: keep the steps readable and, for
      // admins, offer the audited override.
      if (/has not been verified|REQUIRE_TARGET_VERIFICATION/i.test(msg)) {
        setVerifyDetail(msg.replace(/\. To verify: /, '.\n\nTo verify: ').replace(/, then POST/, ',\nthen POST'))
      } else {
        setVerifyDetail(null)
        setErr(msg)
      }
    } finally {
      setBusy(false)
    }
  }

  const set = (k: keyof LoginConfig) => (e: ChangeEvent<HTMLInputElement>) =>
    setLogin({ ...login, [k]: e.target.value })

  return (
    <>
      <div className="page-head">
        <h2>{editTarget ? `Edit target: ${editTarget.name}` : locState?.newTarget ? 'New target' : pre ? 'Edit & re-run' : 'New scan'}</h2>
        <p>{editTarget
          ? 'Change the target\'s settings. Its stored login and API definition are kept unless you replace them.'
          : pre
            ? 'Pre-filled from a previous scan. Adjust anything (add a login, change depth), then start.'
            : 'Paste a target URL — scope and authorization are derived automatically. Active checks send real payloads, so only scan systems you own or are permitted to test.'}</p>
      </div>

      <div className="scan-layout">
      <div className="scan-form"><div className="form-grid">
        <Card title="Target" className="lead">
          <label className="fld">What are you scanning?</label>
          <div className="seg" style={{ display: 'inline-flex' }}>
            <button type="button" className={siteType === 'web' ? 'on' : ''}
              onClick={() => setSiteType('web')}>Web app</button>
            <button type="button" className={siteType === 'api' ? 'on' : ''}
              onClick={() => setSiteType('api')}>API</button>
          </div>
          <div className="hint" style={{ marginBottom: 14 }}>
            {siteType === 'api'
              ? 'The API definition below is the attack surface — there is nothing to crawl. Checks that only apply to HTML pages are skipped.'
              : 'The scanner crawls the site to find pages and inputs.'}
          </div>

          <label className="fld">{siteType === 'api' ? 'API base URL' : 'Target URL'}</label>
          <input type="text" value={url}
            placeholder={siteType === 'api' ? 'https://api.example.com/v1' : 'https://staging.example.com/'}
            onChange={(e) => { setUrl(e.target.value); setVerifyDetail(null); setOverrideVerification(false) }} />
          {LOCAL.test(url.trim()) && (
            <p className="hint">Running in Docker: <code>localhost</code> is mapped to your
              machine automatically, so this reaches a service on your host.</p>
          )}

          <div style={{ marginTop: 14 }}>
            <label className="fld" htmlFor="scan-origins">Additional in-scope origins (optional)</label>
            <textarea id="scan-origins" rows={2} value={originsText} aria-describedby="scan-origins-hint"
              placeholder={'https://api.example.com\nhttp://10.0.0.5:8000'}
              style={{ fontFamily: 'var(--font-mono)', fontSize: 12 }}
              onChange={(e) => { setOriginsText(e.target.value); setConfirm(false); setVerifyDetail(null); setOverrideVerification(false) }} />
            {Boolean(pre?.origins_from_block) && origins.length > 0 && (
              <p className="hint" role="status">
                <strong>Filled in from the scan that was blocked.</strong> Check it is this app's, then tick the
                authorization box{pre?.login ? ' and enter the password again' : ''}.
              </p>
            )}
            <p className="hint" id="scan-origins-hint">For an app whose API is on another port or subdomain. One exact
              address per line. They are tested like the target, payloads included. A scan reaches only its target, these
              addresses and its login, never your other targets.</p>
          </div>
        </Card>

        <Card title="Checks and depth">
          <PolicyPicker id="scan-policy" value={profile} onChange={setProfile} />

          <div className="row row-wrap field-gap" style={{ display: siteType === 'api' ? 'none' : undefined }}>
            <div>
              <label className="fld">Crawl depth</label>
              <input type="number" min={0} max={10} value={depth}
                onChange={(e) => setDepth(Number(e.target.value))} />
            </div>
            <div>
              <label className="fld">Max pages</label>
              <input type="number" min={1} max={2000} value={pages}
                onChange={(e) => setPages(Number(e.target.value))} />
            </div>
          </div>
          <div className="row row-wrap" style={{ display: siteType === 'api' ? 'none' : undefined }}>
            <div>
              <label className="fld">Checks</label>
              <label className="check" style={{ height: 38 }}>
                <input type="checkbox" checked={active} onChange={(e) => setActive(e.target.checked)} />
                Active (send payloads)
              </label>
            </div>
            <div>
              <label className="fld">Rendering</label>
              <label className="check" style={{ height: 38 }}>
                <input type="checkbox" checked={dynamic} onChange={(e) => setDynamic(e.target.checked)} />
                JS / SPA (browser)
              </label>
              {browserAvailable === false && (
                <div className="hint">No browser on this server — SPAs will crawl as one page. Install the browser extra to enable.</div>
              )}
            </div>
          </div>
        </Card>

        {(siteType === 'api' || definition || editTarget?.api_definition) && (
          <div className="full"><ApiDefinitionCard
            baseUrl={url}
            definition={definition} setDefinition={setDefinition}
            format={defFormat} setFormat={setDefFormat}
            postmanEnv={postmanEnv} setPostmanEnv={setPostmanEnv}
            selected={selected} setSelected={setSelected}
            preview={preview} setPreview={setPreview}
            storedSummary={editTarget?.api_definition}
            onFileError={setErr}
            sourceUrl={defSourceUrl} setSourceUrl={setDefSourceUrl}
          /></div>
        )}

        <div className="wide grid">
          {editTarget && (
            <label className="check">
              <input type="checkbox" checked={replaceCreds} onChange={(e) => setReplaceCreds(e.target.checked)} />
              Replace the stored credentials ({editTarget.sign_in_profile_name
                ? `sign-in profile ${editTarget.sign_in_profile_name}`
                : editTarget.auth_kinds.length ? editTarget.auth_kinds.join(', ') : 'none stored'})
            </label>
          )}
          {(!editTarget || replaceCreds) && (
          <Card title={<label className="check" style={{ margin: 0, fontWeight: 600 }}>
            <input type="checkbox" checked={useLogin} onChange={(e) => setUseLogin(e.target.checked)} />
            Authenticated scan (log in first)
          </label>}>
            {!useLogin ? (
              <p className="muted" style={{ margin: 0 }}>
                Enable to scan pages behind a login: a username and password (session cookie
                or a token in the login response), a pasted session cookie, an API token the
                scanner fetches and refreshes itself, OAuth 2.0, HTTP Digest or Basic.
              </p>
            ) : (
              <>
                <div style={{ display: 'flex', flexWrap: 'wrap', alignItems: 'center', gap: 10, marginBottom: 12 }}>
                  <button type="button" className="ghost sm" disabled={busy || keepsStored}
                    title={keepsStored ? 'Replace the stored credentials to check them here' : 'Sign in now, as the scan would, and compare a signed-in page with a signed-out one'}
                    onClick={() => { setSignInCheck(null); void start('check') }}>
                    Check sign-in
                  </button>
                  <span className="hint" style={{ margin: 0 }}>Signs in once without starting a scan. Needs the authorization below.</span>
                </div>
                {errFrom === 'check' && err && <Notice error={err} />}
                {signInCheck && <SignInResult check={signInCheck} />}
                {preLogin && (
                  <div className="notice" style={{ marginTop: 0 }}>
                    Login settings were carried over from the previous scan. For security the{' '}
                    {preLogin.mode === 'cookie' ? 'session cookie is' : 'password is'} never
                    sent back to the browser — re-enter it below.
                  </div>
                )}
                {signInProfiles.length > 0 && (
                  <div style={{ marginBottom: 14 }}>
                    <label className="fld" htmlFor="scan-sip">Sign in with</label>
                    <select id="scan-sip" value={signInProfileId}
                      onChange={(e) => { setSignInProfileId(e.target.value); setSignInCheck(null) }}>
                      <option value="">Credentials entered below</option>
                      {signInProfiles.map((p) => {
                        const fits = profileFits(p, url)
                        return (
                          <option key={p.id} value={p.id} disabled={!fits && p.id !== signInProfileId}>
                            {p.name}{fits ? '' : ` (not for ${hostOf(url)})`}
                          </option>
                        )
                      })}
                    </select>
                    {pickedProfile && (
                      <p className="hint">
                        {pickedProfile.summary.username ? <>Signs in as <b>{pickedProfile.summary.username}</b>
                          {pickedProfile.summary.login_url ? <> at <span className="mono">{pickedProfile.summary.login_url}</span></> : null}</>
                          : `Sends ${pickedProfile.auth_kinds.join(', ')}`}
                        {pickedProfile.summary.has_totp ? ', with a one-time code' : ''}. For{' '}
                        <span className="mono">{pickedProfile.hosts.join(', ')}</span>.
                        {!profileFits(pickedProfile, url) && <b> Not for {hostOf(url)}: the scan would be refused.</b>}
                        {' '}<Link to="/sign-in-profiles">Manage profiles</Link>
                      </p>
                    )}
                  </div>
                )}
                {!signInProfileId && (<>
                <div className="seg seg-grid" style={{ marginBottom: 14 }}>
                  <button type="button" className={authMode === 'form' ? 'on' : ''}
                    onClick={() => setAuthMode('form')}>Username &amp; password</button>
                  <button type="button" className={authMode === 'cookie' ? 'on' : ''}
                    onClick={() => setAuthMode('cookie')}>Browser session (OTP / 2FA / SSO)</button>
                  <button type="button" className={authMode === 'token' ? 'on' : ''}
                    onClick={() => setAuthMode('token')}>API token (Bearer / JWT)</button>
                  <button type="button" className={authMode === 'digest' ? 'on' : ''}
                    onClick={() => setAuthMode('digest')}>HTTP Digest</button>
                  <button type="button" className={authMode === 'oauth' ? 'on' : ''}
                    onClick={() => setAuthMode('oauth')}>OAuth 2.0</button>
                  <button type="button" className={authMode === 'basic' ? 'on' : ''}
                    onClick={() => setAuthMode('basic')}>HTTP Basic</button>
                </div>

                {authMode === 'token' ? (
                  <>
                    <div className="seg" style={{ marginBottom: 14 }}>
                      <button type="button" className={tokenKind === 'fixed' ? 'on' : ''}
                        onClick={() => setTokenKind('fixed')}>Fixed token</button>
                      <button type="button" className={tokenKind === 'dynamic' ? 'on' : ''}
                        onClick={() => setTokenKind('dynamic')}>
                        Dynamic (fetched &amp; refreshed)
                      </button>
                    </div>
                    {tokenKind === 'dynamic' ? (
                      <DynamicTokenFields value={dynamicToken} onChange={setDynamicToken} />
                    ) : (
                  <>
                    <p className="muted" style={{ marginTop: 0 }}>
                      For apps that keep a token instead of a session cookie — React / Angular /
                      Vue front-ends on a JSON API. Log in on your site, open DevTools →
                      Application → Local Storage, and copy the token value. The scanner sends it
                      on every request, so it reaches everything behind the login.
                    </p>
                    <div className="row">
                      <div style={{ flex: '0 0 150px' }}>
                        <label className="fld" htmlFor="tok-where">Send it in</label>
                        <select id="tok-where" value={tokenWhere}
                          onChange={(e) => setTokenWhere(e.target.value as TokenWhere)}>
                          <option value="header">A header</option>
                          <option value="query">A query parameter</option>
                          <option value="cookie">A cookie</option>
                        </select>
                      </div>
                      <div style={{ flex: '0 0 190px' }}>
                        <label className="fld">{WHERE_LABEL[tokenWhere]}</label>
                        <input type="text" value={headerName}
                          placeholder={tokenWhere === 'header' ? 'Authorization' : 'api_key'}
                          onChange={(e) => setHeaderName(e.target.value)} />
                      </div>
                      <div>
                        <label className="fld">Token</label>
                        <input type="password" value={headerValue} placeholder="eyJhbGciOiJIUzI1NiIs…"
                          onChange={(e) => setHeaderValue(e.target.value)} />
                      </div>
                    </div>
                    <p className="hint">
                      Paste the token on its own — <code>Bearer </code> is added automatically for
                      the <code>Authorization</code> header. For an API key, change the header name
                      (e.g. <code>X-API-Key</code>) and the value is sent verbatim.
                    </p>
                    <div className="notice" style={{ marginTop: 12 }}>
                      Tokens expire. If yours does mid-scan, every later request comes back 401
                      and the findings go thin for reasons that look like the app&apos;s — switch
                      to <strong>Dynamic</strong> above and the scanner mints fresh ones as it goes.
                    </div>
                  </>
                    )}
                  </>
                ) : authMode === 'basic' ? (
                  <>
                    <p className="muted" style={{ marginTop: 0 }}>
                      HTTP Basic — the credential rides on every request. Use this when the API
                      expects <code>Authorization: Basic …</code>. The scanner encodes it for you,
                      so there is no base64 to paste and no typo to debug.
                    </p>
                    <div className="row">
                      <div><label className="fld">Username</label>
                        <input type="text" value={login.username} onChange={set('username')} /></div>
                      <div><label className="fld">Password</label>
                        <input type="password" value={login.password} onChange={set('password')} /></div>
                    </div>
                  </>
                ) : authMode === 'cookie' ? (
                  <>
                    <p className="muted" style={{ marginTop: 0 }}>
                      For logins a script cannot do: a one-time code, SSO, a CAPTCHA. You log in
                      yourself once, and the scanner reuses that session.
                    </p>
                    <ol className="hint" style={{ paddingLeft: 18, marginTop: 0 }}>
                      <li>
                        <strong>Easiest:</strong> run <code>dast-scan record-session {url.trim() || 'https://your-app/login'}</code>.
                        A browser window opens; log in, press Enter, and add the <code>session.json</code> it
                        saves below. Without NovaScan installed,{' '}
                        <code>npx playwright codegen --save-storage=session.json {url.trim() || 'https://your-app/login'}</code>{' '}
                        does the same.
                      </li>
                      <li>
                        Or, logged in in your own browser: DevTools → Console, run{' '}
                        <code>{'copy(JSON.stringify({localStorage: {...localStorage}, sessionStorage: {...sessionStorage}}))'}</code>{' '}
                        and paste it below. Add the cookie too (DevTools → Network → any request to the
                        site → Request Headers → <code>cookie</code>): a page script cannot read the
                        HttpOnly ones.
                      </li>
                    </ol>
                    <label className="fld" htmlFor="browser-session-file">Session file</label>
                    <input id="browser-session-file" type="file" accept=".json,application/json"
                      onChange={async (e) => {
                        const file = e.target.files?.[0]
                        if (!file) return
                        setBrowserState(await file.text())
                        setBrowserStateName(file.name)
                      }} />
                    <label className="fld" htmlFor="browser-session-text">…or paste the browser storage</label>
                    <textarea id="browser-session-text" rows={3}
                      value={browserStateName ? `(${browserStateName} — ${browserState.length.toLocaleString()} characters)` : browserState}
                      readOnly={Boolean(browserStateName)}
                      placeholder={'{"localStorage": {…}, "sessionStorage": {…}}'}
                      style={{ fontFamily: 'var(--font-mono)', fontSize: 12 }}
                      onChange={(e) => setBrowserState(e.target.value)} />
                    {browserStateName && (
                      <button type="button" className="linkish"
                        onClick={() => { setBrowserState(''); setBrowserStateName(null) }}>Remove the file</button>
                    )}
                    {preLogin?.has_browser_state && !browserState && (
                      <p className="hint">A browser session is stored for this scan; for security it is never shown again. Add a new one to replace it.</p>
                    )}
                    <label className="fld">Session cookie header</label>
                    <textarea rows={3} value={sessionCookie}
                      placeholder="laravel_session=eyJ…; XSRF-TOKEN=…"
                      style={{ fontFamily: 'var(--font-mono)', fontSize: 12 }}
                      onChange={(e) => setSessionCookie(e.target.value)} />
                    <div className="row" style={{ marginTop: 12 }}>
                      <div><label className="fld">Verify URL (a page that needs login; the crawl starts there too)</label>
                        <input type="text" value={login.verify_url || ''} placeholder="https://…/dashboard"
                          onChange={set('verify_url')} /></div>
                      <div><label className="fld">Success text on that page</label>
                        <input type="text" value={login.success_contains || ''} placeholder="Logout / your name"
                          onChange={set('success_contains')} /></div>
                    </div>
                  </>
                ) : authMode === 'oauth' ? (
                  <>
                    <p className="muted" style={{ marginTop: 0 }}>
                      For APIs that mint their own short-lived tokens. The scanner exchanges
                      these credentials at the token endpoint and refreshes the token when it
                      expires mid-scan — so a long scan does not silently finish logged out.
                    </p>
                    <label className="fld">Token endpoint URL</label>
                    <input type="text" value={oauth.token_url} placeholder="https://id.example.com/oauth2/token"
                      onChange={(e) => setOauth({ ...oauth, token_url: e.target.value })} />
                    <div className="row" style={{ marginTop: 12 }}>
                      <div><label className="fld">Client ID</label>
                        <input type="text" value={oauth.client_id}
                          onChange={(e) => setOauth({ ...oauth, client_id: e.target.value })} /></div>
                      <div><label className="fld">Client secret</label>
                        <input type="password" value={oauth.client_secret ?? ''}
                          onChange={(e) => setOauth({ ...oauth, client_secret: e.target.value })} /></div>
                    </div>
                    <div className="row" style={{ marginTop: 12 }}>
                      <div style={{ flex: '0 0 220px' }}>
                        <label className="fld" htmlFor="oauth-grant">Grant</label>
                        <select id="oauth-grant" value={oauth.grant ?? 'client_credentials'}
                          onChange={(e) => setOauth({ ...oauth, grant: e.target.value as OAuthConfig['grant'] })}>
                          <option value="client_credentials">Client credentials</option>
                          <option value="password">Password</option>
                          <option value="refresh_token">Refresh token</option>
                        </select>
                      </div>
                      <div><label className="fld">Scope (optional)</label>
                        <input type="text" value={oauth.scope ?? ''} placeholder="read write"
                          onChange={(e) => setOauth({ ...oauth, scope: e.target.value })} /></div>
                    </div>
                    {oauth.grant === 'password' && (
                      <div className="row" style={{ marginTop: 12 }}>
                        <div><label className="fld">Username</label>
                          <input type="text" value={oauth.username ?? ''}
                            onChange={(e) => setOauth({ ...oauth, username: e.target.value })} /></div>
                        <div><label className="fld">Password</label>
                          <input type="password" value={oauth.password ?? ''}
                            onChange={(e) => setOauth({ ...oauth, password: e.target.value })} /></div>
                      </div>
                    )}
                    {oauth.grant === 'refresh_token' && (
                      <>
                        <label className="fld" style={{ marginTop: 12 }}>Refresh token</label>
                        <input type="password" value={oauth.refresh_token ?? ''}
                          onChange={(e) => setOauth({ ...oauth, refresh_token: e.target.value })} />
                      </>
                    )}
                    <label className="check" style={{ marginTop: 12 }}>
                      <input type="checkbox" checked={Boolean(oauth.use_basic_auth)}
                        onChange={(e) => setOauth({ ...oauth, use_basic_auth: e.target.checked })} />
                      Send the client credentials as an HTTP Basic header instead of in the body
                    </label>
                    <p className="hint">
                      The token endpoint is usually a different host from the API. It is
                      authorized under this scan&apos;s attestation, restricted to that one path.
                    </p>
                  </>
                ) : authMode === 'digest' ? (
                  <>
                    <p className="muted" style={{ marginTop: 0 }}>
                      For sites protected by HTTP Digest access authentication (the browser&apos;s
                      native username/password dialog, <code>WWW-Authenticate: Digest</code>). The
                      scanner performs the digest handshake against the URL below and reuses those
                      credentials on every request.
                    </p>
                    <label className="fld">URL requiring Digest auth</label>
                    <input type="text" value={login.login_url} placeholder="https://…/protected"
                      onChange={set('login_url')} />
                    <div className="row" style={{ marginTop: 12 }}>
                      <div><label className="fld">Username</label>
                        <input type="text" value={login.username} onChange={set('username')} /></div>
                      <div><label className="fld">Password</label>
                        <input type="password" value={login.password} onChange={set('password')} /></div>
                    </div>
                    <details className="adv" style={{ marginTop: 12 }}>
                      <summary>Advanced (refine the success check)</summary>
                      <label className="fld">Success text (a string the protected page contains)</label>
                      <input type="text" value={login.success_contains || ''} placeholder="Logout / your name" onChange={set('success_contains')} />
                      <label className="fld">Failure text (shown when the credentials are wrong)</label>
                      <input type="text" value={login.failure_contains || ''} placeholder="Unauthorized" onChange={set('failure_contains')} />
                    </details>
                  </>
                ) : (
                  <>
                <label className="check" style={{ marginTop: 0 }}>
                  <input type="checkbox" checked={browserLogin}
                    onChange={(e) => setBrowserLoginChoice(e.target.checked)} />
                  Log in with a real browser
                </label>
                <p className="hint" style={{ marginTop: 4 }}>
                  {browserLogin
                    ? <>The scanner opens the login page in Chromium, types the details below, presses
                      Sign in, and keeps everything the app saves: cookies (including secure HttpOnly
                      ones) and browser storage. For login pages built with React, Vue or Angular, and
                      logins that ask for the email first.</>
                    : <>The scanner posts the page&apos;s login form and keeps the session cookie, or a
                      token the login returns in JSON. Tick the box if the login page is built with
                      JavaScript.</>}
                </p>
                {browserLogin && !dynamic && (
                  <div className="notice">
                    Also tick <strong>JS / SPA (browser)</strong> rendering above, or the crawl will
                    not see the app&apos;s pages.
                  </div>
                )}
                <label className="fld">Login URL</label>
                <input type="text" value={login.login_url} placeholder="https://…/login"
                  onChange={set('login_url')} />
                <div className="row" style={{ marginTop: 12 }}>
                  <div><label className="fld">Username</label>
                    <input type="text" value={login.username} onChange={set('username')} /></div>
                  <div><label className="fld">Password</label>
                    <input type="password" value={login.password} onChange={set('password')} /></div>
                </div>
                {browserLogin && (
                  <>
                    <label className="fld" htmlFor="login-other-fields">Other fields on the login page</label>
                    <input id="login-other-fields" type="text" value={extraStr} placeholder="Organization=acme"
                      onChange={(e) => setExtraStr(e.target.value)} />
                    <p className="hint">
                      The field&apos;s label as it reads on the page, then its value. Separate several
                      with commas.
                    </p>
                  </>
                )}
                <p className="hint">
                  If the app asks for a one-time code, add the test account&apos;s code secret under Advanced.
                  If it signs in through SSO or shows a CAPTCHA, use{' '}
                  <button type="button" className="linkish" onClick={() => setAuthMode('cookie')}>Browser session</button>{' '}
                  instead.
                </p>
                <details className="adv" style={{ marginTop: 12 }}>
                  <summary>Field names (detected automatically &mdash; override only if login fails)</summary>
                  <div className="row" style={{ marginTop: 10 }}>
                    <div><label className="fld">Username field name</label>
                      <input type="text" value={login.username_field} placeholder="auto" onChange={set('username_field')} /></div>
                    <div><label className="fld">Password field name</label>
                      <input type="text" value={login.password_field} placeholder="auto" onChange={set('password_field')} /></div>
                  </div>
                  <p className="hint">
                    The scanner reads the login page and submits the form&apos;s own field names
                    and hidden tokens, to the URL the form posts to. These are the input
                    <em>names</em> in the HTML, not the labels on screen &mdash; a page showing
                    &ldquo;Username:&rdquo; often names the box <code>uid</code>. Anything you put
                    here is used only if the form really has a field by that name.
                  </p>
                </details>
                <details className="adv" style={{ marginTop: 12 }}>
                  <summary>Advanced (CSRF token, cookies, verification)</summary>
                  <div className="row" style={{ marginTop: 10 }}>
                    <div><label className="fld">CSRF field name</label>
                      <input type="text" value={login.csrf_field || ''} placeholder="user_token" onChange={set('csrf_field')} /></div>
                    <div><label className="fld">Verify URL (protected page)</label>
                      <input type="text" value={login.verify_url || ''} placeholder="https://…/dashboard" onChange={set('verify_url')} /></div>
                  </div>
                  <label className="fld">Success text (on the verify page)</label>
                  <input type="text" value={login.success_contains || ''} placeholder="Logout" onChange={set('success_contains')} />
                  <label className="fld">One-time code secret (if the login asks for a code)</label>
                  <input type="password" autoComplete="off" value={login.totp_secret || ''}
                    placeholder="base32 secret or otpauth:// link of the test account" onChange={set('totp_secret')} />
                  <div className="row" style={{ marginTop: 10 }}>
                    <div><label className="fld">Code field name (optional)</label>
                      <input type="text" value={login.totp_field || ''} placeholder="found by its label" onChange={set('totp_field')} /></div>
                  </div>
                  <div className="row" style={{ marginTop: 10 }}>
                    <div><label className="fld">Signed out when a page says</label>
                      <input type="text" value={login.signed_out_contains || ''} placeholder="Your session has expired" onChange={set('signed_out_contains')} /></div>
                    <div><label className="fld">Signed out when sent to</label>
                      <input type="text" value={login.signed_out_redirect || ''} placeholder="sso.example.com/authorize" onChange={set('signed_out_redirect')} /></div>
                  </div>
                  <p className="hint">Only when the scanner cannot tell on its own: an app that answers a signed-out request
                    with a normal page, or sends it somewhere not called login.</p>
                  <label className="fld">Pre-login cookies (name=value, comma-sep)</label>
                  <input type="text" value={cookiesStr} placeholder="security=low" onChange={(e) => setCookiesStr(e.target.value)} />
                  {!browserLogin && (
                    <>
                      <label className="fld">Extra form fields (name=value, comma-sep)</label>
                      <input type="text" value={extraStr} placeholder="Login=Login" onChange={(e) => setExtraStr(e.target.value)} />
                    </>
                  )}
                </details>
                  </>
                )}
                </>)}
              </>
            )}
          </Card>
          )}
        </div>

        <Card title={<label className="check" style={{ margin: 0, fontWeight: 600 }}>
          <input type="checkbox" checked={useSecondary}
            onChange={(e) => setUseSecondary(e.target.checked)} />
          Second account (authorization testing)
        </label>}>
          {!useSecondary ? (
            <p className="muted" style={{ margin: 0 }}>
              Whether one user can reach another user&apos;s data cannot be judged from a
              single identity. Give the scanner a second, lower-privilege account and it
              additionally runs the BOLA/IDOR and privilege-escalation checks — the two
              findings buyers ask about most. Without it they are skipped.
            </p>
          ) : (
            <>
              <p className="muted" style={{ marginTop: 0 }}>
                Use a <strong>different</strong> account from the one above, with fewer
                privileges. The scanner asks whether this account can reach the first
                account&apos;s objects, and whether it can reach privileged endpoints.
              </p>
              <label className="fld">Login URL</label>
              <input type="text" value={secondary.login_url} placeholder="https://…/login"
                onChange={(e) => setSecondary({ ...secondary, login_url: e.target.value })} />
              <div className="row" style={{ marginTop: 12 }}>
                <div><label className="fld">Username</label>
                  <input type="text" value={secondary.username}
                    onChange={(e) => setSecondary({ ...secondary, username: e.target.value })} /></div>
                <div><label className="fld">Password</label>
                  <input type="password" value={secondary.password}
                    onChange={(e) => setSecondary({ ...secondary, password: e.target.value })} /></div>
              </div>
              <p className="hint">
                Field names are detected from the login page, as above. This account is
                stored encrypted and is never returned to the browser.
              </p>
            </>
          )}
        </Card>

        <Card title={<label className="check" style={{ margin: 0, fontWeight: 600 }}>
          <input type="checkbox" checked={saveTarget} disabled={Boolean(editTarget)} onChange={(e) => setSaveTarget(e.target.checked)} />
          Save as a target (for schedules and CI pipelines)
        </label>}>
          {!saveTarget ? (
            <p className="muted" style={{ margin: 0 }}>
              Saving keeps the URL, settings, login and API definition (encrypted) so a schedule or a pipeline can scan
              it by name without anyone re-entering credentials.
            </p>
          ) : (
            <>
              <label className="fld" htmlFor="target-name">Target name</label>
              <input id="target-name" type="text" value={targetName} placeholder="orders-api"
                onChange={(e) => setTargetName(e.target.value)} />
              <p className="hint">Pipelines use it: <code>novascan-ci.py --saved-target {targetName.trim() || 'orders-api'}</code></p>
              <label className="fld" htmlFor="target-notes">Notes (optional)</label>
              <input id="target-notes" type="text" value={notes} placeholder="Owner, environment, test account…"
                onChange={(e) => setNotes(e.target.value)} />
            </>
          )}
        </Card>

        <Card title="Speed and limits" className="wide">
          <div className="row row-wrap" style={{ alignItems: 'flex-end' }}>
            <SpeedFields idPrefix="scan-speed" value={speed} onChange={setSpeed} limits={limits} />
            <div>
              <label className="fld" htmlFor="scan-rps">Rate limit (requests/second)</label>
              <input id="scan-rps" type="number" min={0.1} max={100} step="any" value={rateLimit}
                placeholder="blank = server default" onChange={(e) => setRateLimit(e.target.value)} />
            </div>
          </div>
          <p className="hint">Tests at once changes speed, not what is tested. A time limit or request budget can stop a
            scan early; the report then lists what was not tested. Use a rate limit or one test at a time for fragile
            production systems.</p>
          <div style={{ marginTop: 12 }}>
            <WindowFields idPrefix="scan-window" value={scanWindow} onChange={setScanWindow} />
          </div>
        </Card>

        <Card title="Advanced" className="wide">
          <details className="adv" open={advancedPrefilled || undefined}>
            <summary>Workspace and excluded paths</summary>
            {workspaces.length > 0 && (
              <>
                <label className="fld" htmlFor="scan-workspace">Workspace</label>
                <select id="scan-workspace" value={workspaceId} onChange={(e) => setWorkspaceId(e.target.value)}>
                  <option value="">No workspace (personal)</option>
                  {workspaces.map((w) => <option key={w.id} value={w.id}>{w.name}</option>)}
                </select>
              </>
            )}
            <label className="fld" htmlFor="scan-exclude">Exclude paths (one regex per line)</label>
            <textarea id="scan-exclude" rows={3} value={excludeText} placeholder={'^/logout\n^/admin/delete'}
              style={{ fontFamily: 'var(--font-mono)', fontSize: 12 }}
              onChange={(e) => setExcludeText(e.target.value)} />
            <p className="hint">Matched against the URL path. They are saved to this host's scope, so later scans of the host skip them too.</p>
          </details>
        </Card>

      </div></div>

      {/* The brief: what will be scanned as the form stands, the authorization, and
          the start button. It stays in view beside the form, so an error shows up
          next to the button that caused it. */}
      <aside className="card scan-brief" aria-label="Scan brief">
        <div className="card-h">Scan brief</div>
        <dl className="brief-list">
          <dt>Target</dt>
          <dd className={urlOk ? 'mono' : 'unset'}>{urlOk ? url.trim() : 'Not set yet'}</dd>
          {origins.length > 0 && (
            <>
              <dt>Also in scope</dt>
              <dd className="mono">{origins.map((o, i) => <div key={`${i}-${o}`}>{o}</div>)}</dd>
            </>
          )}
          <dt>Method</dt>
          <dd>
            {siteType === 'api' ? 'API, from its definition' : `Web app, crawl ${depth} deep, up to ${pages} pages`}
            {siteType === 'api' && !definitionBody() && !editTarget?.api_definition && <small>No definition added yet</small>}
          </dd>
          <dt>Checks</dt>
          <dd className={policy ? undefined : 'warn'}>
            {policyLabel(policies, profile)}
            <small>
              {!policy ? 'Policy not found'
                : policy.check_count === 0 && policy.catalog_size > 0 ? 'Crawl only, no checks'
                  : !active ? 'Passive only, no payloads'
                    : policy.catalog_size && policy.check_count < policy.catalog_size
                      ? `${policy.check_count} of ${policy.catalog_size} checks`
                      : profile === 'light' ? 'Recon and passive checks only' : 'Sends real test payloads'}
            </small>
          </dd>
          <dt>Speed</dt>
          <dd>
            {speedSummary(speed, limits) || 'Server defaults'}
            {rateLimit.trim() && <small>At most {rateLimit.trim()} requests/second</small>}
            {scanWindow && <small>Window: {windowSummary(scanWindow)}</small>}
          </dd>
          {siteType !== 'api' && (
            <>
              <dt>Rendering</dt>
              <dd className={dynamic ? undefined : 'warn'}>
                {dynamic ? 'Browser (JS / SPA)' : 'HTTP only'}
                {!dynamic && <small>A single-page app will crawl as one page</small>}
              </dd>
            </>
          )}
          <dt>Sign-in</dt>
          <dd className={signIn ? undefined : 'unset'}>
            {signIn ?? 'None'}
            <small>{signInNote}</small>
          </dd>
          <dt>2nd account</dt>
          <dd className={useSecondary ? undefined : 'unset'}>
            {useSecondary ? (secondary.username.trim() || 'Added') : 'None'}
            {!useSecondary && <small>BOLA / IDOR checks are skipped</small>}
          </dd>
          {saveTarget && (
            <>
              <dt>Saved as</dt>
              <dd className={targetName.trim() ? 'mono' : 'unset'}>{targetName.trim() || 'Not named yet'}</dd>
            </>
          )}
        </dl>

        <div className="brief-sec">
          <span className="lbl">Authorization</span>
          {editTarget && !hostChanged && !origins.length && (
            <p className="hint" style={{ marginTop: 0 }}>Authorized by {editTarget.authorized_by || '—'} when the target was saved.
              Re-attest only if you change the host.</p>
          )}
          <label className="fld" htmlFor="scan-auth-by">Authorized by</label>
          <input id="scan-auth-by" type="text" value={authBy} placeholder="you@example.com"
            onChange={(e) => setAuthBy(e.target.value)} />
          <label className="check" style={{ marginTop: 12, alignItems: 'flex-start' }}>
            <input type="checkbox" checked={confirm} style={{ marginTop: 3 }} onChange={(e) => setConfirm(e.target.checked)} />
            {origins.length
              ? 'I confirm I am authorized to security-test this target and these origins:'
              : 'I confirm I am authorized to security-test this target.'}
          </label>
          {origins.length > 0 && (
            <ul className="hint mono" style={{ overflowWrap: 'anywhere' }}>
              {origins.map((o, i) => <li key={`${i}-${o}`}>{o}</li>)}
            </ul>
          )}
        </div>

        <div className="brief-sec">
          {todo.length > 0 && (
            <ul className="todo" aria-label="Still needed before the scan can start">
              {todo.map((t) => <li key={t}>{t}</li>)}
            </ul>
          )}
          {verifyDetail && (
            <div role="alert">
              <Notice error={verifyDetail} preWrap />
              <p className="hint">Verify the host under <a href="/org?tab=verification" onClick={(e) => { e.preventDefault(); nav('/org?tab=verification') }}>Organization → Ownership verification</a>, then start the scan again.</p>
              {isAdmin && (
                <label className="check" style={{ marginTop: 6 }}>
                  <input type="checkbox" checked={overrideVerification} onChange={(e) => setOverrideVerification(e.target.checked)} />
                  Override ownership verification for this scan (admin; recorded in the audit log)
                </label>
              )}
            </div>
          )}
          <Notice error={errFrom === 'scan' ? err : null} />
          <div className="brief-actions">
            <button className="lg block" onClick={() => start('scan')} disabled={busy}>
              {busy ? <><span className="spinner" /> Starting…</> : <><Icon.scan /> {saveTarget ? 'Save & scan' : 'Start scan'}</>}
            </button>
            {saveTarget && (
              <button className="ghost block" onClick={() => start('save')} disabled={busy}>
                {editTarget ? 'Save changes' : 'Save target'}
              </button>
            )}
          </div>
        </div>
      </aside>
      </div>
    </>
  )
}

/** What the pre-scan sign-in check found: the verdict, the two views side by side,
 *  and what the scan will read as "signed out". */
function SignInResult({ check }: { check: SignInCheck }) {
  const good = check.signed_in === true && check.distinguishable
  const view = (label: string, v: SignInCheck['signed_in_view']) => (
    <div>
      <div className="section-label" style={{ marginTop: 0 }}>{label}</div>
      {v ? (
        <p className="mono" style={{ fontSize: 12, margin: '4px 0 0' }}>
          {v.status} · {v.bytes.toLocaleString()} bytes{v.login_form ? ' · login form' : ''}
          {v.title && <><br />{v.title}</>}
        </p>
      ) : <p className="muted" style={{ fontSize: 12, margin: '4px 0 0' }}>not fetched</p>}
    </div>
  )
  return (
    <div className={`notice ${good ? 'ok' : 'err'}`} style={{ marginBottom: 12, marginTop: 0 }} role="status">
      <p style={{ margin: '0 0 8px' }}><b>{check.verdict}</b></p>
      <div className="row row-wrap" style={{ gap: 24 }}>
        {view('Signed in', check.signed_in_view)}
        {view('Signed out', check.anonymous_view)}
      </div>
      <p className="hint" style={{ margin: '8px 0 0' }}>Check page: <span className="mono">{check.page}</span>.
        The scan treats as signed out: {check.sign_out_signals.join('; ')}.</p>
    </div>
  )
}
