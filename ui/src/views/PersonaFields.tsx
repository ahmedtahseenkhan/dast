import type { PersonaBody } from '../types'

/* Other accounts for the access-control checks (personas). The scan signs in as its
 * main account; each row here is another one, and the scan asks it for the main
 * account's objects (IDOR) and, when it has less privilege, for the pages only the main
 * account is offered (privilege escalation). Secrets go in and never come back. */

export interface PersonaRow {
  label: string
  /** team: less privilege, and may see the main account's data (a teammate). */
  level: 'lower' | 'team' | 'peer'
  kind: 'login' | 'token'
  login_url: string
  username: string
  password: string
  header: string
  token: string
}

export const MAX_PERSONAS = 5
export const newPersona = (label: string): PersonaRow => ({
  label, level: 'lower', kind: 'login', login_url: '', username: '', password: '',
  header: 'Authorization', token: '',
})

/** What is missing, or null when every row can be sent. */
export function personaProblem(rows: PersonaRow[]): string | null {
  const incomplete = rows.find((r) => !r.label.trim() || (r.kind === 'login'
    ? !(r.login_url.trim() && r.username.trim() && r.password) : !r.token.trim()))
  if (incomplete) {
    return `Complete the other account “${incomplete.label.trim() || 'unnamed'}”: a label and its login URL, `
      + 'username and password, or its token. Or turn other accounts off.'
  }
  const labels = rows.map((r) => r.label.trim().toLowerCase())
  if (new Set(labels).size !== labels.length) return 'Give each other account a different label.'
  return null
}

/** The rows as the API takes them. A login row signs in the way the main login does. */
export function personaBodies(rows: PersonaRow[], how: { browser: boolean; extra?: Record<string, string> }): PersonaBody[] {
  return rows.map((r) => {
    const who = { label: r.label.trim(), level: r.level === 'team' ? 'lower' as const : r.level, shares_data: r.level === 'team' }
    if (r.kind === 'token') {
      const name = r.header.trim() || 'Authorization'
      let value = r.token.trim()
      if (name.toLowerCase() === 'authorization' && !/^(bearer|basic|token|digest)\s/i.test(value)) value = `Bearer ${value}`
      return { ...who, auth_headers: { [name]: value } }
    }
    return {
      ...who,
      login: {
        login_url: r.login_url.trim(), username: r.username.trim(), password: r.password,
        username_field: 'username', password_field: 'password',
        browser: how.browser, extra_fields: how.browser ? how.extra : undefined,
      },
    }
  })
}

export function PersonaFields({ rows, onChange }: { rows: PersonaRow[]; onChange: (rows: PersonaRow[]) => void }) {
  const set = (i: number, patch: Partial<PersonaRow>) => onChange(rows.map((r, j) => (j === i ? { ...r, ...patch } : r)))
  return (
    <div className="persona-list">
      {rows.map((r, i) => (
        <fieldset key={i} className="persona">
          <legend className="sr-only">Other account {i + 1}</legend>
          <div className="persona-head">
            <div><label className="fld" htmlFor={`pa-label-${i}`}>Label</label>
              <input id={`pa-label-${i}`} type="text" value={r.label} placeholder="member" maxLength={40}
                onChange={(e) => set(i, { label: e.target.value })} /></div>
            <div><label className="fld" htmlFor={`pa-level-${i}`}>Compared with the main account</label>
              <select id={`pa-level-${i}`} value={r.level} onChange={(e) => set(i, { level: e.target.value as PersonaRow['level'] })}>
                <option value="lower">Less privilege, must not see its data</option>
                <option value="team">Less privilege, same team</option>
                <option value="peer">Another customer or tenant</option>
              </select></div>
            <div className="seg" role="group" aria-label="How it signs in">
              <button type="button" className={r.kind === 'login' ? 'on' : ''} onClick={() => set(i, { kind: 'login' })}>Login</button>
              <button type="button" className={r.kind === 'token' ? 'on' : ''} onClick={() => set(i, { kind: 'token' })}>Token</button>
            </div>
            <button type="button" className="ghost sm" aria-label={`Remove ${r.label || 'this account'}`}
              onClick={() => onChange(rows.filter((_, j) => j !== i))} disabled={rows.length === 1}>Remove</button>
          </div>
          {r.kind === 'login' ? (
            <div className="persona-body">
              <div className="wide"><label className="fld" htmlFor={`pa-url-${i}`}>Login URL</label>
                <input id={`pa-url-${i}`} type="text" value={r.login_url} placeholder="https://…/login"
                  onChange={(e) => set(i, { login_url: e.target.value })} /></div>
              <div><label className="fld" htmlFor={`pa-user-${i}`}>Username</label>
                <input id={`pa-user-${i}`} type="text" value={r.username} onChange={(e) => set(i, { username: e.target.value })} /></div>
              <div><label className="fld" htmlFor={`pa-pass-${i}`}>Password</label>
                <input id={`pa-pass-${i}`} type="password" autoComplete="new-password" value={r.password}
                  onChange={(e) => set(i, { password: e.target.value })} /></div>
            </div>
          ) : (
            <div className="persona-body">
              <div><label className="fld" htmlFor={`pa-h-${i}`}>Header</label>
                <input id={`pa-h-${i}`} type="text" value={r.header} onChange={(e) => set(i, { header: e.target.value })} /></div>
              <div className="rest"><label className="fld" htmlFor={`pa-t-${i}`}>Token</label>
                <input id={`pa-t-${i}`} type="password" autoComplete="off" value={r.token} placeholder="eyJ… (Bearer is added)"
                  onChange={(e) => set(i, { token: e.target.value })} /></div>
            </div>
          )}
        </fieldset>
      ))}
      {rows.length < MAX_PERSONAS && (
        <button type="button" className="ghost sm" onClick={() => onChange([...rows, newPersona('')])}>Add another account</button>
      )}
    </div>
  )
}
