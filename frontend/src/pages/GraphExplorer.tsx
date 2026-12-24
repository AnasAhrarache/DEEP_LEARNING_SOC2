import { useState, type FormEvent } from 'react'
import { useSearchParams } from 'react-router-dom'
import { useLoad, type AlertSummary, type Graph } from '../api'
import { Empty, Failure, Loading, Page } from '../components/ui'

const W = 860, H = 560
const short = (text: string) => (text.length > 24 ? `${text.slice(0, 23)}…` : text)

function Drawing({ graph, centre, onSelect }: { graph: Graph; centre: string; onSelect: (id: string) => void }) {
  const others = graph.nodes.filter((n) => n.id !== centre)
  const rings = others.length > 14 ? 2 : 1
  const place = new Map([[centre, { x: W / 2, y: H / 2 }]])
  others.forEach((node, n) => {
    const angle = (2 * Math.PI * n) / others.length - Math.PI / 2
    const scale = rings === 2 && n % 2 ? 0.58 : 1
    place.set(node.id, { x: W / 2 + Math.cos(angle) * (W / 2 - 110) * scale, y: H / 2 + Math.sin(angle) * (H / 2 - 50) * scale })
  })
  return (
    <svg className="graph" viewBox={`0 0 ${W} ${H}`} role="group" aria-label={`Neighbours of ${centre}`}>
      {graph.edges.map((e) => {
        const a = place.get(e.source), b = place.get(e.target)
        if (!a || !b) return null
        return <g key={`${e.source}|${e.target}|${e.type}`}>
          <line x1={a.x} y1={a.y} x2={b.x} y2={b.y} />
          {graph.edges.length <= 20 && <text className="edge" x={(a.x + b.x) / 2} y={(a.y + b.y) / 2 - 4}>{e.type}</text>}
        </g>
      })}
      {graph.nodes.map((n) => {
        const p = place.get(n.id)!
        return <g key={n.id} className={n.id === centre ? 'node node-centre' : 'node'} transform={`translate(${p.x} ${p.y})`}
          role="button" tabIndex={0} aria-label={`${n.label} ${n.id}`} onClick={() => onSelect(n.id)}
          onKeyDown={(e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); onSelect(n.id) } }}>
          <title>{n.id}</title>
          <rect x={-94} y={-21} width={188} height={42} rx={4} />
          <text className="node-kind" y={-5}>{n.label}</text><text y={12}>{short(n.id.slice(n.id.indexOf(':') + 1))}</text>
        </g>
      })}
    </svg>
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
    <Page title="Knowledge graph">
      <form className="filters" onSubmit={submit} key={node}>
        <label>Node<input name="node" defaultValue={node} list="nodes" required placeholder="alert:0001, host:WS-014, attack:T1110" /></label>
        <datalist id="nodes">{alerts.map((a) => <option key={a.id} value={a.id}>{a.title}</option>)}</datalist>
        <label>Depth<select value={depth} onChange={(e) => setDepth(Number(e.target.value))}>
          <option>1</option><option>2</option><option>3</option></select></label>
        <button className="primary">Show</button>
      </form>
      {node ? <Neighbours node={node} depth={depth} onSelect={select} />
        : alerts.length === 0 ? <Empty>The graph fills up as alerts are investigated. Start with an investigation.</Empty>
          : <><p>Choose an investigated alert, or type the id of a node.</p>
            <p className="row">{alerts.map((a) => <button key={a.id} className="source" onClick={() => select(a.id)}>{a.id} {a.title}</button>)}</p></>}
    </Page>
  )
}

function Neighbours({ node, depth, onSelect }: { node: string; depth: number; onSelect: (id: string) => void }) {
  const { data, error, loading, reload } = useLoad<Graph>(
    `/graph/neighbors?${new URLSearchParams({ node_id: node, depth: String(depth), limit: '40' })}`)
  if (loading) return <Loading what="the graph" />
  if (!data) return <Failure message={error ?? 'No graph'} retry={reload} />
  if (data.nodes.length === 0) {
    return <Empty>“{node}” is not in the graph. An alert and its entities are added when the alert is investigated.</Empty>
  }
  return (
    <>
      <Drawing graph={data} centre={node} onSelect={onSelect} />
      <details><summary>Relations as a table ({data.edges.length})</summary>
        <table className="list"><thead><tr><th>From</th><th>Relation</th><th>To</th></tr></thead>
          <tbody>{data.edges.map((e) => <tr key={`${e.source}|${e.target}|${e.type}`}>
            <td>{e.source}</td><td>{e.type}</td><td>{e.target}</td></tr>)}</tbody></table>
      </details>
    </>
  )
}
