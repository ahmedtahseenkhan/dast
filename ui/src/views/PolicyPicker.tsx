import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { api } from '../api'
import type { PolicyGroup, ScanPolicy } from '../types'

/* Choosing which checks a scan runs. One select, grouped the way the Policies page
 * groups them, with the chosen policy's description and check count under it. Used
 * by New scan, Schedules and Group scans so a policy reads the same everywhere. */

export const GROUP_LABEL: Record<PolicyGroup, string> = {
  general: 'General', focused: 'Focused', compliance: 'Compliance', custom: 'Custom',
}
const GROUP_ORDER: PolicyGroup[] = ['general', 'focused', 'compliance', 'custom']

// What a server from before policies offers; the select still works against it.
const FALLBACK: ScanPolicy[] = [
  { id: 'deep', name: 'Full scan', description: 'Every check.', group: 'general', builtin: true,
    checks: [], check_count: 0, catalog_size: 0, base: null, include_new: false, attack: null,
    created_by: null, created_at: null, updated_at: null, used_by: null },
  { id: 'light', name: 'Light', description: 'Recon, configuration and passive checks.', group: 'general',
    builtin: true, checks: [], check_count: 0, catalog_size: 0, base: null, include_new: false, attack: null,
    created_by: null, created_at: null, updated_at: null, used_by: null },
]

let cache: Promise<ScanPolicy[]> | null = null

/** Every policy, fetched once per page load; `refresh` after creating or editing one. */
export function usePolicies(): { policies: ScanPolicy[]; loaded: boolean; refresh: () => void } {
  const [policies, setPolicies] = useState<ScanPolicy[]>(FALLBACK)
  const [loaded, setLoaded] = useState(false)
  const [tick, setTick] = useState(0)
  useEffect(() => {
    let stop = false
    cache = cache ?? api.listPolicies()
    cache.then((p) => { if (!stop) { setPolicies(p); setLoaded(true) } })
      .catch(() => { cache = null; if (!stop) setLoaded(true) })
    return () => { stop = true }
  }, [tick])
  return { policies, loaded, refresh: () => { cache = null; setTick((t) => t + 1) } }
}

export function forgetPolicies(): void { cache = null }

export function policyLabel(policies: ScanPolicy[], id: string | null | undefined, fallback?: string | null): string {
  const found = policies.find((p) => p.id === (id || 'deep'))
  return found?.name ?? fallback ?? (id === 'light' ? 'Light' : id && id !== 'deep' ? id : 'Full scan')
}

export function PolicyPicker({ id, value, onChange, compact = false }: {
  id: string
  value: string
  onChange: (policyId: string) => void
  /** Leave out the description line (a narrow form). */
  compact?: boolean
}) {
  const { policies } = usePolicies()
  const known = policies.some((p) => p.id === value)
  const chosen = policies.find((p) => p.id === value)
  return (
    <div>
      <label className="fld" htmlFor={id}>Scan policy</label>
      <select id={id} value={value} onChange={(e) => onChange(e.target.value)} aria-describedby={`${id}-hint`}>
        {!known && <option value={value}>{value} (not found)</option>}
        {GROUP_ORDER.map((g) => {
          const inGroup = policies.filter((p) => p.group === g)
          if (!inGroup.length) return null
          return (
            <optgroup key={g} label={GROUP_LABEL[g]}>
              {inGroup.map((p) => (
                <option key={p.id} value={p.id}>
                  {p.name}{p.catalog_size ? ` · ${p.check_count} checks` : ''}
                </option>
              ))}
            </optgroup>
          )
        })}
      </select>
      {!compact && (
        <p className="hint" id={`${id}-hint`}>
          {chosen ? chosen.description : 'This policy no longer exists. Choose another before starting.'}
          {chosen && chosen.catalog_size > 0 && chosen.check_count < chosen.catalog_size && (
            <> Includes {chosen.check_count} of {chosen.catalog_size} checks; the report lists the rest as not tested.</>
          )}
          {' '}<Link to="/policies">Browse or make a policy</Link>
        </p>
      )}
    </div>
  )
}
