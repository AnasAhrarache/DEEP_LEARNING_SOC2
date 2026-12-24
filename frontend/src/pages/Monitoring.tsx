import { useState } from 'react'
import { useLoad, type Monitoring as Data, type Share } from '../api'
import { Failure, Loading, Page } from '../components/ui'

const seconds = (ms: number) => `${(ms / 1000).toLocaleString('en-GB', { maximumFractionDigits: 2 })} s`
const share = (s: Share | null) => s && `${s.count} of ${s.total}`

export function MonitoringTable({ data }: { data: Data }) {
  const { latency_ms: latency, tokens_per_second: speed } = data
  const rows: [string, string | null, string][] = [
    ['Investigation latency', latency && `${seconds(latency.median)} median, ${seconds(latency.max)} longest`,
      `Time reported by the engine${latency ? `, ${latency.n} investigations` : ''}`],
    ['Tokens per second', speed && speed.value.toLocaleString('en-GB', { maximumFractionDigits: 1 }),
      `Generated tokens divided by model time${speed ? `, ${speed.n} investigations` : ''}`],
    ['Failed investigations', share(data.failed_investigations), 'Of all finished investigations'],
    ['Tool-call failures', share(data.failed_tool_calls), 'Of all tool calls made by the agents'],
    ['Invalid citations', share(data.invalid_citations), 'Cited ids that are in neither the alert nor the evidence'],
    ['Blocked inputs', data.blocked_inputs === null ? null : String(data.blocked_inputs),
      'Questions refused by the security guard, from the audit log'],
  ]
  return (
    <div className="scroll"><table className="list">
      <thead><tr><th>Measure</th><th>Value</th><th>Meaning</th></tr></thead>
      <tbody>{rows.map(([name, value, meaning]) => (
        <tr key={name}><td>{name}</td><td>{value ?? <span className="muted">not available</span>}</td>
          <td className="muted">{meaning}</td></tr>))}</tbody>
    </table></div>
  )
}

export function Monitoring() {
  const [simulated, setSimulated] = useState(false)
  const { data, error, loading, reload } = useLoad<Data>(`/monitoring?include_simulated=${simulated}`, 5000)
  return (
    <Page title="Monitoring">
      <p>Recorded values only. A measure that nothing recorded is shown as not available, never estimated.</p>
      <label className="check"><input type="checkbox" checked={simulated} onChange={(e) => setSimulated(e.target.checked)} />
        Include simulated investigations</label>
      {error && <Failure message={error} retry={reload} />}
      {loading && <Loading what="the measures" />}
      {data && data.simulated > 0 && (data.include_simulated
        ? <div className="note note-sample"><strong>Includes mock data.</strong> {data.simulated} of these {data.finished} investigations
            used a simulated component, so these values are not measurements.</div>
        : <div className="note">{data.simulated} simulated investigations are left out.</div>)}
      {data && <MonitoringTable data={data} />}
    </Page>
  )
}
