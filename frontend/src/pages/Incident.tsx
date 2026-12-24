import { useEffect, useState } from 'react'
import { Link, useParams, useSearchParams } from 'react-router-dom'
import { messageOf, post, useLoad, type AgentStep, type AlertDetail, type Investigation, type User } from '../api'
import { ActionCard } from '../components/ActionCard'
import { AnalysisView } from '../components/AnalysisView'
import { kindLabel, sourceAnchor } from '../components/sources'
import { Badge, Empty, Failure, formatTime, Loading, Page, StatusBadge, words } from '../components/ui'

/** One line per agent, with its latest state. */
function Steps({ steps }: { steps: AgentStep[] }) {
  const latest = new Map<string, AgentStep>()
  for (const step of steps) latest.set(step.agent, step)
  return (
    <ol className="steps" aria-live="polite">
      {[...latest.values()].map((s) => (
        <li key={s.agent} className={`step step-${s.status}`}>
          <strong>{words(s.agent)}</strong> <span className="muted">{s.status}{s.status !== 'running' && `, ${Math.round(s.duration_ms)} ms`}</span>
          <div>{s.error ?? s.summary}</div>
          {s.tool_calls.map((t, n) => <div key={n} className="muted">Tool {t.name}: {t.ok ? 'ok' : t.error ?? 'failed'}</div>)}
        </li>
      ))}
    </ol>
  )
}

function LiveSteps({ id, onDone }: { id: string; onDone: () => void }) {
  const [steps, setSteps] = useState<AgentStep[]>([])
  const [lost, setLost] = useState(false)
  useEffect(() => {
    const stream = new EventSource(`/api/investigations/${encodeURIComponent(id)}/events`)
    stream.addEventListener('step', (e) => setSteps((old) => [...old, JSON.parse((e as MessageEvent<string>).data) as AgentStep]))
    stream.addEventListener('done', () => { stream.close(); onDone() })
    stream.onopen = () => setLost(false)
    stream.onerror = () => setLost(true) // the browser reconnects and continues after the last step
    return () => stream.close()
  }, [id, onDone])
  return (
    <>
      <p role="status">{lost ? 'Connection lost. Trying again…' : steps.length ? 'The agents are working…' : 'Waiting for the first agent…'}</p>
      <Steps steps={steps} />
    </>
  )
}

export function Incident({ user }: { user: User }) {
  const alertId = useParams().alertId ?? ''
  const [params, setParams] = useSearchParams()
  const alert = useLoad<AlertDetail>(`/alerts/${encodeURIComponent(alertId)}`)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const [question, setQuestion] = useState('')
  if (alert.loading) return <Loading what="the alert" />
  if (!alert.data) return <Failure message={alert.error ?? 'Unknown alert'} retry={alert.reload} />
  const { data } = alert
  const selected = params.get('investigation') ?? data.history[0]?.id
  const active = data.history.some((i) => i.status === 'queued' || i.status === 'running')

  async function start() {
    setBusy(true)
    setError('')
    try {
      const { id } = await post<{ id: string }>('/investigations', {
        alert_id: alertId, config: question.trim() ? { question } : {},
      })
      setQuestion('')
      setParams({ investigation: id })
      alert.reload()
    } catch (e) {
      setError(messageOf(e))
    } finally {
      setBusy(false)
    }
  }
  return (
    <Page title={data.title} aside={
      <button className="primary" disabled={busy || active} onClick={() => void start()}>
        {active ? 'Investigation in progress' : data.history.length ? 'Investigate again' : 'Investigate'}
      </button>}>
      {error && <Failure message={error} />}
      <p className="muted">{data.id}, {data.source}, {formatTime(data.timestamp)}</p>
      <p>{data.description}</p>
      <p className="row">{data.entities.map((e) =>
        <Link key={e.id} className="source" to={`/graph?node=${encodeURIComponent(e.id)}`}>
          <span className="source-kind">{e.type}</span> {e.value}</Link>)}</p>
      <label className="question">Ask about this alert
        <textarea rows={2} maxLength={1000} value={question} disabled={busy || active}
          onChange={(e) => setQuestion(e.target.value)} aria-describedby="question-help" />
        <span id="question-help">Optional. It is sent when you start the investigation. Instructions to the assistant are
          refused.</span></label>
      <div className="columns">
        <div>
          {selected
            ? <InvestigationView key={selected} id={selected} user={user} onDone={alert.reload} />
            : <Empty>This alert has not been investigated yet.</Empty>}
        </div>
        <aside>
          <section className="panel">
            <h2>Events</h2>
            {data.events.map((e) => (
              <div key={e.id} id={sourceAnchor(e.id)} tabIndex={-1} className="event">
                <div className="muted">{e.id}, {formatTime(e.timestamp)}</div>
                <pre>{e.message}</pre>
                <div className="muted">{Object.entries(e.fields).map(([k, v]) => `${k}=${v}`).join('  ')}</div>
              </div>
            ))}
            {data.events.length === 0 && <Empty>No event is attached.</Empty>}
          </section>
          {data.history.length > 1 && <section className="panel">
            <h2>History</h2>
            <ul className="plain">{data.history.map((i) => (
              <li key={i.id}><button className="link" aria-current={i.id === selected}
                onClick={() => setParams({ investigation: i.id })}>{formatTime(i.created_at)}</button>{' '}
                <StatusBadge status={i.status} /></li>))}</ul>
          </section>}
        </aside>
      </div>
    </Page>
  )
}

function InvestigationView({ id, user, onDone }: { id: string; user: User; onDone: () => void }) {
  const { data, error, loading, reload } = useLoad<Investigation>(`/investigations/${encodeURIComponent(id)}`)
  if (loading) return <Loading what="the investigation" />
  if (!data) return <Failure message={error ?? 'Unknown investigation'} retry={reload} />
  if (data.status === 'queued' || data.status === 'running') {
    return <section className="panel"><h2>Agent steps</h2><LiveSteps id={id} onDone={onDoneAndReload(reload, onDone)} /></section>
  }
  return (
    <>
      {data.is_mock && <p><Badge>Mock data</Badge> At least one component of this investigation was simulated.</p>}
      {data.status === 'failed' && <Failure message={`The investigation failed. ${data.error ?? ''}`} />}
      {data.config.question && <section className="panel"><h2>Question asked</h2><p>{data.config.question}</p></section>}
      <AnalysisView investigation={data} />
      {data.actions.length > 0 && <section>
        <h2>Proposed action</h2>
        {data.actions.map((a) => <ActionCard key={a.uid} action={a} user={user} onChange={() => { reload(); onDone() }} />)}
      </section>}
      {data.retrieved.length > 0 && <section className="panel">
        <h2>Retrieved documents</h2>
        {data.retrieved.map((r) => (
          <details key={r.id} id={sourceAnchor(r.id)} className="document">
            <summary><span className="source-kind">{kindLabel(r.kind)}</span> {r.title} <span className="muted">{r.id}</span></summary>
            <pre>{r.text}</pre>
            <p className="muted">Published by {r.source}. {r.flags.length > 0 && `Security flags: ${r.flags.map(words).join(', ')}`}</p>
          </details>
        ))}
      </section>}
      <section className="panel"><h2>Agent steps</h2>
        {data.steps.length ? <Steps steps={data.steps} /> : <Empty>No step was recorded.</Empty>}
      </section>
      <p><Link to={`/audit?investigation=${encodeURIComponent(id)}`}>Audit entries of this investigation</Link></p>
    </>
  )
}
const onDoneAndReload = (reload: () => void, onDone: () => void) => () => { reload(); onDone() }
