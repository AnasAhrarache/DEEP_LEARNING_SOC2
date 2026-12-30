import { useState } from 'react'
import { useSearchParams } from 'react-router-dom'
import { get, messageOf, useLoad, type AuditEntry, type Verification } from '../api'
import { Icon, type IconName } from '../components/icons'
import { Badge, Empty, Failure, formatTime, Loading, Page, Panel, words } from '../components/ui'

const ICONS: Record<string, IconName> = {
  login: 'user', investigation: 'search', input_blocked: 'block', prompt: 'question', retrieval: 'book', decision: 'graph',
  tool_call: 'link', approval: 'approve', execution: 'host',
}
const TONES: Record<string, string> = { input_blocked: 'bad', approval: 'wait', execution: 'live' }

/** The simple values of an entry, in a few words. The complete entry is always one click below. */
function summaryOf(payload: Record<string, unknown>): [string, string][] {
  const found: [string, string][] = []
  const add = (name: string, value: unknown, deeper: boolean) => {
    if (value === null || value === '') return
    if (Array.isArray(value)) found.push([name, value.length === 1 ? '1 item' : `${value.length} items`])
    else if (typeof value === 'object') {
      if (deeper) for (const [key, inner] of Object.entries(value)) if (typeof inner !== 'object') add(`${name} ${key}`, inner, false)
    } else found.push([name, String(value)])
  }
  const nested = (value: unknown) => Number(typeof value === 'object') // the direct values first, such as the status
  for (const [key, value] of Object.entries(payload).sort((a, b) => nested(a[1]) - nested(b[1]))) add(key, value, true)
  return found.map(([name, value]) => [words(name), value.length > 160 ? `${value.slice(0, 159)}…` : value])
}

function Content({ payload }: { payload: Record<string, unknown> }) {
  const pairs = summaryOf(payload)
  return (
    <>
      <dl className="facts">{pairs.slice(0, 5).map(([name, value], n) => <div key={n}><dt>{name}</dt><dd>{value}</dd></div>)}</dl>
      <details><summary>Complete entry</summary><pre>{JSON.stringify(payload)}</pre></details>
    </>
  )
}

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
    <Page title="Audit log" intro="Every login, prompt, answer, decision and execution, newest first.">
      <Panel title="Chain verification" icon="link">
        <p>Each entry contains the hash of the previous one, so a changed, deleted or reordered entry is detected. To
          detect a complete rewrite too, keep the last hash somewhere else and give it here later.</p>
        <div className="filters">
          <label className="grow">Hash saved earlier (optional)<input value={expected} onChange={(e) => setExpected(e.target.value)} /></label>
          <button className="primary" onClick={() => void verify()}>Verify the chain</button>
        </div>
        {error && <div className="note note-bad" role="alert">{error}</div>}
        {result && <div role="status" className={`note ${result.valid ? 'note-good' : result.valid === false ? 'note-bad' : ''}`}>
          <strong>{result.valid ? 'The chain is intact.' : result.valid === false ? 'The log was changed.' : 'No verification.'}</strong>{' '}
          {result.entries} entries. {result.problems.join('. ')}
          {result.head && <div className="hash">Last hash {result.head}</div>}
        </div>}
      </Panel>
      <section className="panel" aria-label="Entries">
      <div className="filters">
        <label>Event<select value={type} onChange={(e) => setType(e.target.value)}>
          <option value="">All</option>{TYPES.map((t) => <option key={t} value={t}>{t.replace('_', ' ')}</option>)}
        </select></label>
        {investigation && <button onClick={() => setParams({})}>Show all investigations, not only {investigation}</button>}
      </div>
      {entries.loading && <Loading what="the audit log" />}
      {entries.error && <Failure message={entries.error} retry={entries.reload} />}
      {entries.data?.length === 0 && <Empty>No entry matches.</Empty>}
      {entries.data && entries.data.length > 0 && <div className="scroll"><table className="list audit">
        <thead><tr><th>No.</th><th>Time</th><th>Event</th><th>Actor</th><th>Content</th><th>Hash</th></tr></thead>
        <tbody>{entries.data.map((e) => (
          <tr key={e.seq}><td className="muted">{e.seq}</td><td className="nowrap">{formatTime(e.timestamp)}</td><td><Badge tone={TONES[e.event_type]} icon={ICONS[e.event_type] ?? 'log'}>{e.event_type.replace('_', ' ')}</Badge></td>
            <td>{e.actor}</td><td><Content payload={e.payload} /></td><td className="nowrap muted"><Icon name="link" size={14} /> <code>{e.hash?.slice(0, 12)}</code></td></tr>))}
        </tbody></table></div>}
      {entries.data?.length === limit && limit < 500 && <button onClick={() => setLimit(Math.min(500, limit * 2))}>Show older entries</button>}
      </section>
    </Page>
  )
}
