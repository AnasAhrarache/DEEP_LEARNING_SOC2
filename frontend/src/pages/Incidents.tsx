import { useState } from 'react'
import { Link } from 'react-router-dom'
import { useLoad, type AlertSummary, type Metrics } from '../api'
import { Empty, Failure, formatTime, Loading, OutcomeLabel, Page, StatusBadge } from '../components/ui'

export function Incidents() {
  const [query, setQuery] = useState('')
  const [source, setSource] = useState('')
  const [status, setStatus] = useState('')
  const params = new URLSearchParams({ q: query, source, status })
  const { data, error, loading, reload } = useLoad<{ items: AlertSummary[]; sources: string[] }>(`/alerts?${params}`, 5000)
  const all = useLoad<{ sources: string[] }>('/alerts')
  const metrics = useLoad<Metrics>('/metrics', 5000).data
  return (
    <Page title="Incidents" aside={metrics && (
      <p className="muted">{metrics.alerts} alerts, {metrics.investigations.awaiting_approval ?? 0} awaiting approval,{' '}
        {metrics.out_of_scope} out of scope</p>)}>
      <div className="filters" role="search">
        <label>Search<input type="search" value={query} onChange={(e) => setQuery(e.target.value)}
          placeholder="Title, host, user, IP, log text" /></label>
        <label>Source<select value={source} onChange={(e) => setSource(e.target.value)}>
          <option value="">All</option>{all.data?.sources.map((s) => <option key={s}>{s}</option>)}
        </select></label>
        <label>Status<select value={status} onChange={(e) => setStatus(e.target.value)}>
          <option value="">All</option><option value="new">New</option><option value="running">Running</option>
          <option value="awaiting_approval">Awaiting approval</option><option value="completed">Completed</option>
          <option value="failed">Failed</option>
        </select></label>
      </div>
      {error && <Failure message={error} retry={reload} />}
      {loading && <Loading what="alerts" />}
      {data && data.items.length === 0 && <Empty>No alert matches these filters.</Empty>}
      {data && data.items.length > 0 && (
        <div className="scroll"><table className="list">
          <thead><tr><th>Alert</th><th>Source</th><th>Time</th><th>Status</th><th>Result</th></tr></thead>
          <tbody>
            {data.items.map((a) => (
              <tr key={a.id}>
                <td><Link to={`/incidents/${encodeURIComponent(a.id)}`}>{a.title}</Link><div className="muted">{a.id}</div></td>
                <td>{a.source}</td><td className="nowrap">{formatTime(a.timestamp)}</td>
                <td><StatusBadge status={a.investigation?.status ?? 'new'} /></td>
                <td><OutcomeLabel outcome={a.investigation?.outcome} /></td>
              </tr>
            ))}
          </tbody>
        </table></div>
      )}
    </Page>
  )
}
