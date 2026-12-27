import type { Source } from '../api'

const KINDS: Record<string, string> = {
  event: 'Event', evt: 'Event', playbook: 'Playbook', attack: 'ATT&CK technique', cve: 'CVE', cwe: 'CWE',
  threat_intel: 'Threat intelligence', graph: 'Graph', log: 'Log',
}
export const kindLabel = (kind: string) => KINDS[kind] ?? kind
export const sourceAnchor = (id: string) => `source-${id}`

function show(id: string) {
  const element = document.getElementById(sourceAnchor(id))
  if (!element) return
  if (element instanceof HTMLDetailsElement) element.open = true
  element.scrollIntoView({ block: 'center' })
  element.focus({ preventScroll: true })
  element.classList.add('found')
  window.setTimeout(() => element.classList.remove('found'), 2000)
}

export function SourceLink({ id, source }: { id: string; source: Source | undefined }) {
  if (!source?.known) {
    return <span className="source source-unknown">{id}: not found in the evidence</span>
  }
  return (
    <button className="source" onClick={() => show(id)} title={source.title}>
      <span className="source-kind">{kindLabel(source.kind)}</span> {id}
    </button>
  )
}
