import { useEffect, useState } from 'react'
import { Link, useParams, useSearchParams } from 'react-router-dom'
import { messageOf, post, useLoad, type AgentStep, type AlertDetail, type Investigation, type User } from '../api'
import { ActionCard } from '../components/ActionCard'
import { AnalysisView } from '../components/AnalysisView'
import { Icon, type IconName } from '../components/icons'
import { kindLabel, sourceAnchor } from '../components/sources'
import { Badge, Empty, Failure, formatDuration, formatTime, Loading, Page, Panel, StatusBadge, useNow, words } from '../components/ui'

const AGENTS: Record<string, { name: string; role: string }> = {
  triage: { name: 'Triage', role: 'Reads and sorts the alert' }, rag: { name: 'RAG', role: 'Searches the documents' },
  knowledge_graph: { name: 'Knowledge graph', role: 'Follows the relations' },
  threat_intel: { name: 'Threat intel', role: 'Looks for known indicators' },
  investigation: { name: 'Investigation', role: 'Weighs the evidence' }, response: { name: 'Response', role: 'Proposes an action' },
}
const STEP_ICONS: Record<AgentStep['status'], IconName | null> = { running: null, completed: 'check', failed: 'cross', skipped: 'minus' }

/** One line per agent, with its latest state. While it runs, the agents that have not started are listed too. */
function Steps({ steps, live = false }: { steps: AgentStep[]; live?: boolean }) {
  const latest = new Map<string, AgentStep>()
  for (const step of steps) latest.set(step.agent, step)
  // Another mode has other agents: then nothing is announced in advance.
  const usual = [...latest.keys()].every((agent) => agent in AGENTS)
  const waiting = live && usual ? Object.keys(AGENTS).filter((agent) => !latest.has(agent)) : []
  return (
    <ol className="steps" aria-live="polite">
      {[...latest.values()].map((s) => {
        const icon = STEP_ICONS[s.status]
        return (
          <li key={s.agent} className={`step step-${s.status}`}>
            <span className="mark">{icon ? <Icon name={icon} size={14} /> : <span className="spinner" />}</span>
            <div className="step-head"><strong>{AGENTS[s.agent]?.name ?? words(s.agent)}</strong>
              <span className="muted">{s.status}{s.status !== 'running' && `, ${formatDuration(s.duration_ms)}`}</span></div>
            <div>{s.error ?? (s.summary || (s.status === 'running' && <span className="muted">{AGENTS[s.agent]?.role}…</span>))}</div>
            {s.tool_calls.length > 0 && <div className="row tools">{s.tool_calls.map((t, n) =>
              <span key={n} className={t.ok ? 'tag' : 'tag tag-bad'}>Tool {t.name}: {t.ok ? 'ok' : t.error ?? 'failed'}</span>)}</div>}
          </li>
        )
      })}
      {waiting.map((agent) => (
        <li key={agent} className="upcoming"><span className="mark" />
          <div className="step-head"><strong>{AGENTS[agent]?.name}</strong><span className="muted">not started</span></div>
          <div className="muted">{AGENTS[agent]?.role}</div></li>
      ))}
    </ol>
  )
}

function Elapsed({ since }: { since: string }) {
  const now = useNow(true)
  return <span className="muted row tight"><Icon name="clock" size={16} />{formatDuration(Math.max(0, Math.round((now - Date.parse(since)) / 1000) * 1000))}</span>
}

function LiveSteps({ id, since, onDone }: { id: string; since: string; onDone: () => void }) {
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
      <div className={lost ? 'live live-lost' : 'live'}>
        <p role="status"><i className="dot" />{lost ? 'Connection lost. Trying again…' : steps.length ? 'The agents are working…' : 'Waiting for the first agent…'}</p>
        <Elapsed since={since} />
      </div>
      <Steps steps={steps} live />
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
    <Page title={data.title} back={<Link className="back" to="/incidents"><Icon name="back" size={16} />All alerts</Link>}
      intro={<span className="row"><code className="tag">{data.id}</code><span>{data.source}</span><span>{formatTime(data.timestamp)}</span>
        <StatusBadge status={data.history[0]?.status ?? 'new'} /></span>} aside={
      <button className="primary" disabled={busy || active} onClick={() => void start()}>
        <Icon name="search" />{active ? 'Investigation in progress' : data.history.length ? 'Investigate again' : 'Investigate'}
      </button>}>
      {error && <Failure message={error} />}
      <section className="panel overview" aria-label="Overview">
        <div>
          <p className="lead">{data.description}</p>
          <p className="row">{data.entities.map((e) =>
            <Link key={e.id} className="source" to={`/graph?node=${encodeURIComponent(e.id)}`}>
              <span className="source-kind">{e.type}</span> {e.value}</Link>)}</p>
        </div>
        <label className="question">Ask about this alert
          <textarea rows={2} maxLength={1000} value={question} disabled={busy || active}
            onChange={(e) => setQuestion(e.target.value)} aria-describedby="question-help" />
          <span id="question-help">Optional. It is sent when you start the investigation. Instructions to the assistant are
            refused.</span></label>
      </section>
      <div className="columns">
        <div>
          {selected
            ? <InvestigationView key={selected} id={selected} user={user} onDone={alert.reload} />
            : <Empty icon="search">This alert has not been investigated yet.</Empty>}
        </div>
        <aside>
          <Panel title="Events" icon="log" aside={<span className="count">{data.events.length}</span>}>
            {data.events.map((e) => (
              <div key={e.id} id={sourceAnchor(e.id)} tabIndex={-1} className="event">
                <div className="muted row between"><code>{e.id}</code><span>{formatTime(e.timestamp)}</span></div>
                <pre>{e.message}</pre>
                <div className="row">{Object.entries(e.fields).map(([k, v]) => <span key={k} className="tag">{k}={v}</span>)}</div>
              </div>
            ))}
            {data.events.length === 0 && <Empty>No event is attached.</Empty>}
          </Panel>
          {data.history.length > 1 && <Panel title="History" icon="clock">
            <ul className="plain">{data.history.map((i) => (
              <li key={i.id}><button className="link" aria-current={i.id === selected}
                onClick={() => setParams({ investigation: i.id })}>{formatTime(i.created_at)}</button>{' '}
                <StatusBadge status={i.status} /></li>))}</ul>
          </Panel>}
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
    return <Panel title="Agent steps" icon="pulse">
      <LiveSteps id={id} since={data.started_at ?? data.created_at} onDone={onDoneAndReload(reload, onDone)} /></Panel>
  }
  return (
    <>
      {data.is_mock && <p><Badge>Mock data</Badge> At least one component of this investigation was simulated.</p>}
      {data.status === 'failed' && <Failure message={`The investigation failed. ${data.error ?? ''}`} />}
      {data.config.question && <Panel title="Question asked" icon="question"><p>{data.config.question}</p></Panel>}
      <AnalysisView investigation={data} />
      {data.actions.length > 0 && <section>
        <h2 className="section-title"><Icon name="approve" />Proposed action</h2>
        {data.actions.map((a) => <ActionCard key={a.uid} action={a} user={user} onChange={() => { reload(); onDone() }} />)}
      </section>}
      {data.retrieved.length > 0 && <Panel title="Retrieved documents" icon="book" aside={<span className="count">{data.retrieved.length}</span>}>
        {data.retrieved.map((r) => (
          <details key={r.id} id={sourceAnchor(r.id)} className="document">
            <summary><span className="tag">{kindLabel(r.kind)}</span> {r.title} <span className="muted">{r.id}</span></summary>
            <pre>{r.text}</pre>
            <p className="muted">Published by {r.source}. {r.flags.length > 0 && `Security flags: ${r.flags.map(words).join(', ')}`}</p>
          </details>
        ))}
      </Panel>}
      <Panel title="Agent steps" icon="pulse" 
        aside={data.latency_ms > 0 && <span className="muted">{formatDuration(data.latency_ms)} in total</span>}>
        {data.steps.length ? <Steps steps={data.steps} /> : <Empty>No step was recorded.</Empty>}
      </Panel>
      <p><Link className="row tight" to={`/audit?investigation=${encodeURIComponent(id)}`}><Icon name="log" size={16} />Audit entries of this investigation</Link></p>
    </>
  )
}
const onDoneAndReload = (reload: () => void, onDone: () => void) => () => { reload(); onDone() }
