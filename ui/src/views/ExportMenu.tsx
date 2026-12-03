import { useEffect, useRef, useState } from 'react'
import { ApiError, api } from '../api'
import type { ComplianceStandard } from '../types'
import { Icon } from '../ui'

/* Every report a scan can produce, behind one button. Before this the formats were
 * spread over the page (HTML/JSON/SARIF on the severity card, compliance CSV/PDF on
 * the compliance card) and the server-rendered PDFs and JUnit had no button at all.
 *
 * A server PDF needs Chromium in the server image. Without it the server answers
 * 501, and the item falls back to the browser's print dialog on the HTML version,
 * so "PDF" works either way. */

interface Item {
  key: string
  label: string
  /** Short format tag shown on the right: HTML, PDF, CSV… */
  fmt: string
  hint?: string
  run: () => Promise<void>
}

const isNoPdf = (e: unknown) => e instanceof ApiError && e.status === 501

export function ExportMenu({ scanId, onError }: { scanId: string; onError: (msg: string) => void }) {
  const [open, setOpen] = useState(false)
  const [busy, setBusy] = useState<string | null>(null)
  const [standards, setStandards] = useState<Pick<ComplianceStandard, 'key' | 'name'>[] | null>(null)
  const wrap = useRef<HTMLDivElement>(null)
  const btn = useRef<HTMLButtonElement>(null)

  useEffect(() => {
    if (!open) return
    const onDown = (e: MouseEvent) => { if (!wrap.current?.contains(e.target as Node)) setOpen(false) }
    const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') { setOpen(false); btn.current?.focus() } }
    document.addEventListener('mousedown', onDown)
    document.addEventListener('keydown', onKey)
    return () => { document.removeEventListener('mousedown', onDown); document.removeEventListener('keydown', onKey) }
  }, [open])

  // The framework list comes from the server, so a framework added there appears
  // here without a UI change.
  useEffect(() => {
    if (!open || standards) return
    let stop = false
    api.getCompliance(scanId)
      .then((r) => { if (!stop) setStandards(r.standards.map((s) => ({ key: s.key, name: s.name }))) })
      .catch(() => { if (!stop) setStandards([]) })
    return () => { stop = true }
  }, [open, standards, scanId])

  const run = async (it: Item) => {
    setBusy(it.key)
    try { await it.run(); setOpen(false) }
    catch (e) { onError(String(e instanceof Error ? e.message : e)); setOpen(false) }
    finally { setBusy(null) }
  }

  const groups: { title: string; items: Item[] }[] = [
    {
      title: 'Reports',
      items: [
        { key: 'tech-html', label: 'Technical report', fmt: 'HTML', hint: 'Every finding with evidence and fixes',
          run: () => api.downloadReport(scanId, 'html') },
        { key: 'tech-pdf', label: 'Technical report', fmt: 'PDF',
          run: () => api.downloadScanFile(scanId, 'report.pdf', `novascan-report-${scanId}.pdf`)
            .catch((e) => { if (isNoPdf(e)) return api.printPdf(scanId); throw e }) },
        { key: 'exec-html', label: 'Executive summary', fmt: 'HTML', hint: 'Posture, impact, what to fix first',
          run: () => api.openExecutiveSummary(scanId) },
        { key: 'exec-pdf', label: 'Executive summary', fmt: 'PDF',
          run: () => api.downloadScanFile(scanId, 'report/executive.pdf', `novascan-executive-summary-${scanId}.pdf`)
            .catch((e) => { if (isNoPdf(e)) return api.openExecutiveSummary(scanId); throw e }) },
      ],
    },
    {
      title: 'Compliance',
      items: [
        { key: 'comp-all', label: 'All frameworks', fmt: 'HTML', run: () => api.openComplianceHtml(scanId) },
        ...(standards ?? []).map((s): Item => ({
          key: `comp-${s.key}`, label: s.name, fmt: 'HTML', run: () => api.openComplianceHtml(scanId, s.key),
        })),
        { key: 'comp-csv', label: 'Control mapping', fmt: 'CSV', run: () => api.downloadComplianceCsv(scanId) },
        { key: 'comp-pdf', label: 'All frameworks', fmt: 'PDF', run: () => api.downloadCompliancePdf(scanId) },
      ],
    },
    {
      title: 'Changes',
      items: [
        { key: 'diff', label: 'Since the previous scan', fmt: 'HTML', hint: 'New, fixed and still-open findings',
          run: () => api.openDiffHtml(scanId) },
        { key: 'surface', label: 'Attack surface changes', fmt: 'HTML', hint: 'Endpoints and inputs added or gone',
          run: () => api.openSurfaceDiffHtml(scanId) },
      ],
    },
    {
      title: 'Data',
      items: [
        { key: 'json', label: 'Findings and scan data', fmt: 'JSON', run: () => api.downloadReport(scanId, 'json') },
        { key: 'sarif', label: 'Code scanning upload', fmt: 'SARIF', hint: 'GitHub, GitLab, Azure DevOps',
          run: () => api.downloadReport(scanId, 'sarif') },
        { key: 'junit', label: 'Test results for CI', fmt: 'JUnit', hint: 'One failed test per finding',
          run: () => api.downloadScanFile(scanId, 'report.junit', `novascan-report-${scanId}.xml`) },
        { key: 'sbom', label: 'Components seen (SBOM)', fmt: 'CycloneDX',
          hint: 'What the site disclosed, with known vulnerabilities',
          run: () => api.downloadScanFile(scanId, 'report/sbom.cdx.json', `novascan-sbom-${scanId}.cdx.json`) },
      ],
    },
  ]

  return (
    <div className="usermenu" ref={wrap}>
      <button ref={btn} type="button" className="sm" aria-haspopup="true" aria-expanded={open}
        aria-controls={`export-pop-${scanId}`} onClick={() => setOpen(!open)}>
        <Icon.download /> Export <span aria-hidden="true">▾</span>
      </button>
      {open && (
        <div className="usermenu-pop export-pop" id={`export-pop-${scanId}`}>
          {[['Reports', 'Changes', 'Data'], ['Compliance']].map((col) => (
           <div key={col[0]} className="export-col">
          {groups.filter((g) => col.includes(g.title)).map((g) => (
            <div key={g.title} className="export-group" role="group" aria-label={g.title}>
              <div className="export-h">{g.title}</div>
              {g.items.map((it) => (
                <button key={it.key} type="button" disabled={busy !== null} onClick={() => run(it)}>
                  <span className="export-l">
                    {it.label}
                    {it.hint && <small>{it.hint}</small>}
                  </span>
                  <span className="export-f">{busy === it.key ? <span className="spinner" /> : it.fmt}</span>
                </button>
              ))}
              {g.title === 'Compliance' && standards === null && <div className="export-wait"><span className="spinner" /> Loading frameworks…</div>}
            </div>
          ))}
           </div>
          ))}
        </div>
      )}
    </div>
  )
}
