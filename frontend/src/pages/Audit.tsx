import { useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import { get, messageOf, useLoad, type AuditEntry, type Verification } from '../api'
import { Empty, Failure, formatTime, Loading, Page } from '../components/ui'

const TYPES = ['login', 'investigation', 'input_blocked', 'prompt', 'retrieval', 'decision', 'tool_call', 'approval', 'execution']

export function Audit() {
  const [params, setParams] = useSearchParams()
  const investigation = params.get('investigation') ?? ''
  const [type, setType] = useState('')
  const [limit, setLimit] = useState(50)
  const [expected, setExpected] = useState('')
  const [result, setResult] = useState<Verification | null>(null)
  const [error, setError] = useState('')
  const query = new URLSearchParams({ limit: String(limit) })
  if (investigation) query.set('investigation_id', investigation)
  if (type) query.set('event_type', type)
  const entries = useLoad<AuditEntry[]>(`/audit?${query}`)

  async function verify() {
    setError('')
    setResult(null)
    try {
      setResult(await get<Verification>(`/audit/verify${expected.trim() ? `?expected_head=${encodeURIComponent(expected.trim())}` : ''}`))
      entries.reload()
    } catch (e) {
      setError(messageOf(e))
    }
  }
  return (
    <Page title="Audit log">
      <section className="panel">
        <h2>Chain verification</h2>
        <p>Each entry contains the hash of the previous one, so a changed, deleted or reordered entry is detected. To
          detect a complete rewrite too, keep the last hash somewhere else and give it here later.</p>
        <div className="filters">
          <label>Hash saved earlier (optional)<input value={expected} onChange={(e) => setExpected(e.target.value)} /></label>
          <button className="primary" onClick={() => void verify()}>Verify the chain</button>
        </div>
        {error && <div className="note note-bad" role="alert">{error}</div>}
        {result && <div role="status" className={`note ${result.valid ? 'note-good' : result.valid === false ? 'note-bad' : ''}`}>
          <strong>{result.valid ? 'The chain is intact.' : result.valid === false ? 'The log was changed.' : 'No verification.'}</strong>{' '}
          {result.entries} entries. {result.problems.join('. ')}
          {result.head && <div className="hash">Last hash {result.head}</div>}
        </div>}
      </section>
      <div className="filters">
        <label>Event<select value={type} onChange={(e) => setType(e.target.value)}>
          <option value="">All</option>{TYPES.map((t) => <option key={t} value={t}>{t.replace('_', ' ')}</option>)}
        </select></label>
        {investigation && <button onClick={() => setParams({})}>Show all investigations, not only {investigation}</button>}
      </div>
      {entries.loading && <Loading what="the audit log" />}
      {entries.error && <Failure message={entries.error} retry={entries.reload} />}
      {entries.data?.length === 0 && <Empty>No entry matches.</Empty>}
      {entries.data && entries.data.length > 0 && <div className="scroll"><table className="list">
        <thead><tr><th>No.</th><th>Time</th><th>Event</th><th>Actor</th><th>Content</th><th>Hash</th></tr></thead>
        <tbody>{entries.data.map((e) => (
          <tr key={e.seq}><td>{e.seq}</td><td className="nowrap">{formatTime(e.timestamp)}</td><td>{e.event_type.replace('_', ' ')}</td>
            <td>{e.actor}</td><td><pre>{JSON.stringify(e.payload)}</pre></td><td><code>{e.hash?.slice(0, 12)}</code></td></tr>))}
        </tbody></table></div>}
      {entries.data?.length === limit && limit < 500 && <button onClick={() => setLimit(Math.min(500, limit * 2))}>Show older entries</button>}
    </Page>
  )
}
