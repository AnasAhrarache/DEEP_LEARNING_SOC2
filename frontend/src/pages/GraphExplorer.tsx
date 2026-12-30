import { useLayoutEffect, useRef, useState, type FormEvent } from 'react'
import { useSearchParams } from 'react-router-dom'
import { useLoad, type AlertSummary, type Graph } from '../api'
import { Icon } from '../components/icons'
import { Empty, Failure, Loading, Page, Panel, words } from '../components/ui'

const FAMILIES = [
  { id: 'alert', name: 'Alert and events', labels: ['alert', 'event', 'log'] },
  { id: 'entity', name: 'Users, hosts and addresses', labels: ['user', 'host', 'ip', 'domain', 'file', 'process', 'account', 'url', 'service'] },
  { id: 'threat', name: 'Attack knowledge', labels: ['technique', 'tactic', 'group', 'software', 'malware', 'threatintel', 'attack'] },
  { id: 'weakness', name: 'Vulnerabilities', labels: ['vulnerability', 'vulnerabilityref', 'weakness', 'cve', 'cwe'] },
  { id: 'defence', name: 'Playbooks and mitigations', labels: ['playbook', 'mitigation'] },
  { id: 'other', name: 'Other', labels: [] as string[] },
]
const familyOf = (label: string) => (FAMILIES.find((f) => f.labels.includes(label.toLowerCase())) ?? FAMILIES[5]!).id

const BOX = { w: 188, h: 44 }
interface Point { x: number; y: number }
const short = (text: string) => (text.length > 23 ? `${text.slice(0, 22)}…` : text)
const overlap = (a: Point, b: Point) => Math.abs(a.x - b.x) < BOX.w + 14 && Math.abs(a.y - b.y) < BOX.h + 14

/** The chosen node in the middle, the others on rings around it. A ring holds only as many nodes as fit without overlap. */
function layout(graph: Graph, centre: string) {
  const order = (id: string) => FAMILIES.findIndex((f) => f.id === id)
  const left = graph.nodes.filter((n) => n.id !== centre).sort((a, b) => order(familyOf(a.label)) - order(familyOf(b.label)))
  const place = new Map<string, Point>([[centre, { x: 0, y: 0 }]])
  for (let ring = 0; left.length > 0; ring++) {
    const a = 280 + ring * 215, b = 165 + ring * 85
    for (let size = left.length; size > 0; size--) {
      const points = Array.from({ length: size }, (_, n) => {
        const angle = (2 * Math.PI * (n + (ring % 2) / 2)) / size - Math.PI / 2
        return { x: Math.cos(angle) * a, y: Math.sin(angle) * b }
      })
      const taken = [...place.values()]
      if (size > 1 && points.some((p, n) => taken.some((q) => overlap(p, q)) || points.some((q, m) => m > n && overlap(p, q)))) continue
      left.splice(0, size).forEach((node, n) => place.set(node.id, points[n]!))
      break
    }
  }
  const xs = [...place.values()].map((p) => Math.abs(p.x)), ys = [...place.values()].map((p) => Math.abs(p.y))
  return { place, width: 2 * Math.max(...xs, 300) + BOX.w + 40, height: 2 * Math.max(...ys, 150) + BOX.h + 40 }
}

/** The point where the line from `from` meets the box around `to`, so that the arrow is not hidden. */
function edgeOf(from: Point, to: Point): Point {
  const dx = from.x - to.x, dy = from.y - to.y
  const t = Math.min(1, (BOX.w / 2 + 3) / (Math.abs(dx) || 1e-6), (BOX.h / 2 + 3) / (Math.abs(dy) || 1e-6))
  return { x: to.x + dx * t, y: to.y + dy * t }
}

function Drawing({ graph, centre, onSelect }: { graph: Graph; centre: string; onSelect: (id: string) => void }) {
  const { place, width, height } = layout(graph, centre)
  const frame = useRef<HTMLDivElement>(null)
  useLayoutEffect(() => { // a graph wider than the page opens on its middle
    if (frame.current) frame.current.scrollLeft = (frame.current.scrollWidth - frame.current.clientWidth) / 2
  }, [centre, width])
  return (
    <div className="graph-scroll" ref={frame}>
      <svg className="graph" viewBox={`${-width / 2} ${-height / 2} ${width} ${height}`} style={{ minWidth: Math.min(width * 0.8, 1100) }}
        role="group" aria-label={`Neighbours of ${centre}`}>
        <defs><marker id="arrow" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="5" markerHeight="5" orient="auto-start-reverse">
          <path d="M0 0L8 4L0 8z" /></marker></defs>
        {graph.edges.map((e) => {
          const a = place.get(e.source), b = place.get(e.target)
          if (!a || !b) return null
          const start = edgeOf(b, a), end = edgeOf(a, b)
          const main = e.source === centre || e.target === centre
          return <g key={`${e.source}|${e.target}|${e.type}`} className={main ? 'edge edge-main' : 'edge'}>
            <line x1={start.x} y1={start.y} x2={end.x} y2={end.y} markerEnd="url(#arrow)" />
            {graph.edges.length <= (main ? 20 : 8) && <text x={(start.x + end.x) / 2} y={(start.y + end.y) / 2 + 4}>{words(e.type).toLowerCase()}</text>}
          </g>
        })}
        {graph.nodes.map((n) => {
          const p = place.get(n.id)!
          return <g key={n.id} className={`node node-${familyOf(n.label)}${n.id === centre ? ' node-centre' : ''}`}
            transform={`translate(${p.x} ${p.y})`} role="button" tabIndex={0} aria-label={`${n.label} ${n.id}`} onClick={() => onSelect(n.id)}
            onKeyDown={(e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); onSelect(n.id) } }}>
            <title>{n.id}</title>
            <rect className="box" x={-BOX.w / 2} y={-BOX.h / 2} width={BOX.w} height={BOX.h} rx={8} />
            <rect className="mark" x={-BOX.w / 2 + 8} y={-13} width={5} height={26} rx={2.5} />
            <text className="node-kind" x={-BOX.w / 2 + 22} y={-5}>{n.label}</text>
            <text x={-BOX.w / 2 + 22} y={12}>{short(n.id.slice(n.id.indexOf(':') + 1))}</text>
          </g>
        })}
      </svg>
    </div>
  )
}

function Legend({ graph }: { graph: Graph }) {
  const counts = new Map<string, number>()
  for (const n of graph.nodes) counts.set(familyOf(n.label), (counts.get(familyOf(n.label)) ?? 0) + 1)
  return (
    <ul className="plain graph-legend">
      {FAMILIES.filter((f) => counts.has(f.id)).map((f) => (
        <li key={f.id}><i className={`swatch node-${f.id}`} />{f.name}<span className="count">{counts.get(f.id)}</span></li>))}
      <li><i className="swatch swatch-centre" />Chosen node, in the middle</li>
      <li className="muted">The table below names every relation.</li>
    </ul>
  )
}

export function GraphExplorer() {
  const [params, setParams] = useSearchParams()
  const node = params.get('node') ?? ''
  const [depth, setDepth] = useState(1)
  const alerts = useLoad<{ items: AlertSummary[] }>('/alerts').data?.items.filter((a) => a.investigation) ?? []
  const select = (id: string) => setParams({ node: id })

  function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    select(String(new FormData(event.currentTarget).get('node')).trim())
  }
  return (
    <Page title="Knowledge graph" intro="How an alert, its hosts and accounts, and the security knowledge are connected.">
      <form className="filters panel" onSubmit={submit} key={node}>
        <label className="grow">Node<input name="node" defaultValue={node} list="nodes" required placeholder="alert:0001, host:WS-014, attack:T1110" /></label>
        <datalist id="nodes">{alerts.map((a) => <option key={a.id} value={a.id}>{a.title}</option>)}</datalist>
        <label>Depth<select value={depth} onChange={(e) => setDepth(Number(e.target.value))}>
          <option>1</option><option>2</option><option>3</option></select></label>
        <button className="primary"><Icon name="search" />Show</button>
      </form>
      {node ? <Neighbours node={node} depth={depth} onSelect={select} />
        : alerts.length === 0 ? <Empty icon="graph">The graph fills up as alerts are investigated. Start with an investigation.</Empty>
          : <Panel title="Investigated alerts" icon="graph"><p>Choose an investigated alert, or type the id of a node.</p>
            <p className="row">{alerts.map((a) => <button key={a.id} className="source" onClick={() => select(a.id)}>{a.id} {a.title}</button>)}</p></Panel>}
    </Page>
  )
}

function Neighbours({ node, depth, onSelect }: { node: string; depth: number; onSelect: (id: string) => void }) {
  const { data, error, loading, reload } = useLoad<Graph>(
    `/graph/neighbors?${new URLSearchParams({ node_id: node, depth: String(depth), limit: '40' })}`)
  if (loading) return <Loading what="the graph" />
  if (!data) return <Failure message={error ?? 'No graph'} retry={reload} />
  if (data.nodes.length === 0) {
    return <Empty icon="graph">“{node}” is not in the graph. An alert and its entities are added when the alert is investigated.</Empty>
  }
  const chosen = data.nodes.find((n) => n.id === node)
  return (
    <>
      <div className="graph-layout">
        <Drawing graph={data} centre={node} onSelect={onSelect} />
        <aside>
          <Panel title="Legend"><Legend graph={data} /></Panel>
          {chosen && <Panel title="Chosen node">
            <p className="row tight"><span className="tag">{chosen.label}</span> <code>{chosen.id}</code></p>
            <dl className="facts facts-column">{Object.entries(chosen.properties).filter(([, v]) => v !== null && v !== '').map(([k, v]) =>
              <div key={k}><dt>{words(k)}</dt><dd>{typeof v === 'object' ? JSON.stringify(v) : String(v)}</dd></div>)}</dl>
          </Panel>}
        </aside>
      </div>
      <details className="panel"><summary>Relations as a table ({data.edges.length})</summary>
        <table className="list"><thead><tr><th>From</th><th>Relation</th><th>To</th></tr></thead>
          <tbody>{data.edges.map((e) => <tr key={`${e.source}|${e.target}|${e.type}`}>
            <td>{e.source}</td><td>{e.type}</td><td>{e.target}</td></tr>)}</tbody></table>
      </details>
    </>
  )
}
