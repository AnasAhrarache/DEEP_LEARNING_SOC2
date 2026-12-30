import { useState } from 'react'
import { Link } from 'react-router-dom'
import { useLoad, type AlertSummary, type Metrics } from '../api'
import { Empty, Failure, formatTime, Loading, OutcomeLabel, Page, SEVERITIES, StatusBadge, Tile, VERDICTS } from '../components/ui'

type Items = { items: AlertSummary[]; sources: string[] }

/** The server filters by text, source and status. The result is filtered here, on the list that it sent. */
function hasResult(alert: AlertSummary, result: string, severity: string) {
  const outcome = alert.investigation?.outcome
  if (severity && (outcome?.kind !== 'verdict' || outcome.severity !== severity)) return false
  if (!result) return true
  if (result === 'none') return !outcome
  return outcome?.kind === 'verdict' ? outcome.verdict === result : outcome?.kind === result
}

export function Incidents() {
  const [query, setQuery] = useState('')
  const [source, setSource] = useState('')
  const [status, setStatus] = useState('')
  const [result, setResult] = useState('')
  const [severity, setSeverity] = useState('')
  const params = new URLSearchParams({ q: query, source, status })
  const { data, previous, error, loading, reload } = useLoad<Items>(`/alerts?${params}`, 5000)
  const all = useLoad<{ sources: string[] }>('/alerts')
  const metrics = useLoad<Metrics>('/metrics', 5000).data
  const shown = data ?? (error ? null : previous)
  const items = shown?.items.filter((a) => hasResult(a, result, severity))
  const filtered = !!(query || source || status || result || severity)

  function clear() {
    setQuery('')
    for (const set of [setSource, setStatus, setResult, setSeverity]) set('')
  }
  return (
    <Page title="Incidents" intro="Alerts of the security tools, newest first.">
      {metrics && <div className="tiles">
        <Tile icon="inbox" label="Alerts" value={metrics.alerts} />
        <Tile icon="pulse" label="In progress" value={(metrics.investigations.queued ?? 0) + (metrics.investigations.running ?? 0)} />
        <Tile icon="approve" label="Awaiting approval" value={metrics.investigations.awaiting_approval ?? 0} />
        <Tile icon="question" label="Out of scope" value={metrics.out_of_scope} />
      </div>}
      <section className="panel panel-table" aria-label="List of alerts">
        <div className="filters" role="search">
          <label className="grow">Search<input type="search" value={query} onChange={(e) => setQuery(e.target.value)}
            placeholder="Title, host, user, IP, log text" /></label>
          <label>Source<select value={source} onChange={(e) => setSource(e.target.value)}>
            <option value="">All</option>{all.data?.sources.map((s) => <option key={s}>{s}</option>)}
          </select></label>
          <label>Status<select value={status} onChange={(e) => setStatus(e.target.value)}>
            <option value="">All</option><option value="new">New</option><option value="running">Running</option>
            <option value="awaiting_approval">Awaiting approval</option><option value="completed">Completed</option>
            <option value="failed">Failed</option>
          </select></label>
          <label>Result<select value={result} onChange={(e) => setResult(e.target.value)}>
            <option value="">All</option>{Object.entries(VERDICTS).map(([id, name]) => <option key={id} value={id}>{name}</option>)}
            <option value="out_of_scope">Out of scope</option><option value="none">None yet</option>
          </select></label>
          <label>Severity<select value={severity} onChange={(e) => setSeverity(e.target.value)}>
            <option value="">All</option>{SEVERITIES.map((s) => <option key={s} value={s}>{s}</option>)}
          </select></label>
          <button disabled={!filtered} onClick={clear}>Clear filters</button>
        </div>
        {error && <Failure message={error} retry={reload} />}
        {loading && !shown && <Loading what="alerts" />}
        {items?.length === 0 && <Empty icon="search">No alert matches these filters.</Empty>}
        {items && items.length > 0 && (
          <div className="scroll"><table className="list hover">
            <thead><tr><th>Alert</th><th>Source</th><th>Time</th><th>Status</th><th>Result</th></tr></thead>
            <tbody>
              {items.map((a) => (
                <tr key={a.id}>
                  <td><Link className="strong" to={`/incidents/${encodeURIComponent(a.id)}`}>{a.title}</Link><div className="muted">{a.id}</div></td>
                  <td>{a.source}</td><td className="nowrap">{formatTime(a.timestamp)}</td>
                  <td><StatusBadge status={a.investigation?.status ?? 'new'} /></td>
                  <td><OutcomeLabel outcome={a.investigation?.outcome} /></td>
                </tr>
              ))}
            </tbody>
          </table></div>
        )}
        {items && <p className="table-foot muted" role="status">{items.length} {items.length === 1 ? 'alert' : 'alerts'} shown</p>}
      </section>
    </Page>
  )
}
