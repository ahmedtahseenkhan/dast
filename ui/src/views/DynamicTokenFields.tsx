import { useId } from 'react'
import type { DynamicTokenConfig } from '../types'

/** Where a token can ride on every scan request. */
export type TokenWhere = 'header' | 'query' | 'cookie'

export const WHERE_LABEL: Record<TokenWhere, string> = {
  header: 'Header name',
  query: 'Parameter name',
  cookie: 'Cookie name',
}

export const EMPTY_DYNAMIC_TOKEN: DynamicTokenConfig = {
  token_url: '',
  method: 'POST',
  body: '',
  extract_kind: 'json',
  // Top-level `access_token` is what OAuth-style and FastAPI/Express logins return;
  // wrapped responses (`data.access_token`) are the exception, not the default.
  extract_expr: 'access_token',
  apply_location: 'header',
  apply_name: 'Authorization',
  apply_prefix: 'Bearer ',
  refresh_every_s: 3300,
}

/** Describe an API's own login endpoint, so the scanner can mint tokens as it goes.
 *
 *  A pasted token is a scan that starts authenticated and finishes logged out: the
 *  token expires partway through, every later request is answered 401, and the
 *  report is indistinguishable from a clean one. These fields are what let the
 *  scanner get a new one instead. */
export function DynamicTokenFields({
  value, onChange,
}: {
  value: DynamicTokenConfig
  onChange: (next: DynamicTokenConfig) => void
}) {
  const ids = {
    method: useId(), kind: useId(), where: useId(), refresh: useId(),
  }
  const set = <K extends keyof DynamicTokenConfig>(key: K, v: DynamicTokenConfig[K]) =>
    onChange({ ...value, [key]: v })

  const extractLabel =
    value.extract_kind === 'xpath' ? 'XPath'
    : value.extract_kind === 'header' ? 'Header name'
    : value.extract_kind === 'body' ? 'Not needed — the body is the token'
    : 'Field path'

  return (
    <>
      <p className="muted" style={{ marginTop: 0 }}>
        For an API that issues its own short-lived tokens. The scanner calls your auth
        endpoint, reads the token out of the response, sends it on every request, and
        mints a fresh one before it expires — so a long scan does not quietly finish
        logged out.
      </p>

      <label className="fld">Auth service URL</label>
      <input type="text" value={value.token_url} placeholder="https://api.example.com/auth/login"
        onChange={(e) => set('token_url', e.target.value)} />

      <div className="row" style={{ marginTop: 12 }}>
        <div style={{ flex: '0 0 120px' }}>
          <label className="fld" htmlFor={ids.method}>Method</label>
          <select id={ids.method} value={value.method ?? 'POST'}
            onChange={(e) => set('method', e.target.value)}>
            <option>POST</option><option>GET</option><option>PUT</option>
          </select>
        </div>
        <div>
          <label className="fld">Request body</label>
          <input type="text" value={value.body ?? ''}
            placeholder={'{"username":"scanner","password":"…"}'}
            style={{ fontFamily: 'ui-monospace, monospace', fontSize: 12 }}
            onChange={(e) => set('body', e.target.value)} />
        </div>
      </div>

      <div className="row" style={{ marginTop: 12 }}>
        <div style={{ flex: '0 0 200px' }}>
          <label className="fld" htmlFor={ids.kind}>Token is in</label>
          <select id={ids.kind} value={value.extract_kind ?? 'json'}
            onChange={(e) => set('extract_kind', e.target.value as DynamicTokenConfig['extract_kind'])}>
            <option value="json">A JSON field</option>
            <option value="xpath">An XML element (XPath)</option>
            <option value="header">A response header</option>
            <option value="body">The whole response body</option>
          </select>
        </div>
        <div>
          <label className="fld">{extractLabel}</label>
          <input type="text" value={value.extract_expr ?? ''}
            disabled={value.extract_kind === 'body'} placeholder="data.access_token"
            onChange={(e) => set('extract_expr', e.target.value)} />
        </div>
      </div>
      {value.extract_kind === 'json' && (
        <p className="hint">
          Use dots to go deeper — <code>data.access_token</code>, or{' '}
          <code>items.0.token</code> to index a list.
        </p>
      )}

      <div className="row" style={{ marginTop: 12 }}>
        <div style={{ flex: '0 0 150px' }}>
          <label className="fld" htmlFor={ids.where}>Send it in</label>
          <select id={ids.where} value={value.apply_location ?? 'header'}
            onChange={(e) => set('apply_location', e.target.value as TokenWhere)}>
            <option value="header">A header</option>
            <option value="query">A query parameter</option>
            <option value="cookie">A cookie</option>
          </select>
        </div>
        <div style={{ flex: '0 0 200px' }}>
          <label className="fld">{WHERE_LABEL[(value.apply_location ?? 'header') as TokenWhere]}</label>
          <input type="text" value={value.apply_name ?? ''} placeholder="Authorization"
            onChange={(e) => set('apply_name', e.target.value)} />
        </div>
        <div style={{ flex: '0 0 150px' }}>
          <label className="fld">Prefix</label>
          <input type="text" value={value.apply_prefix ?? ''} placeholder="Bearer "
            onChange={(e) => set('apply_prefix', e.target.value)} />
        </div>
      </div>

      <label className="fld" htmlFor={ids.refresh} style={{ marginTop: 12 }}>
        Re-fetch every (minutes)
      </label>
      <input id={ids.refresh} type="number" min={1} max={1440} style={{ maxWidth: 160 }}
        value={Math.round((value.refresh_every_s ?? 3300) / 60)}
        onChange={(e) => set(
          'refresh_every_s',
          Math.max(60, Math.min(86400, Math.round(Number(e.target.value) * 60) || 3300)),
        )} />
      <p className="hint">
        Set this below your token&apos;s lifetime. The scanner also re-fetches
        immediately if a request comes back 401, so this is the belt to that
        braces — it keeps the expiry from costing you a probe at all.
      </p>
    </>
  )
}
