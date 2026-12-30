import { useState } from 'react'
import { Link } from 'react-router-dom'
import { messageOf, post, type Action, type User } from '../api'
import { Icon, type IconName } from './icons'
import { Badge, formatTime, useNow } from './ui'

const TYPES: Record<string, string> = {
  block_ip: 'Block IP address', isolate_host: 'Isolate host', disable_user: 'Disable user account',
  create_ticket: 'Create ticket', no_action: 'No action',
}
const ICONS: Record<string, IconName> = {
  block_ip: 'block', isolate_host: 'host', disable_user: 'user', create_ticket: 'ticket', no_action: 'minus',
}
const OBJECTS: Record<string, string> = {
  hosts: 'Host', users: 'User account', firewall_rules: 'Firewall rule', tickets: 'Ticket',
}
const STATES: Record<string, string> = {
  proposed: 'Proposed', approved: 'Approved', rejected: 'Rejected', executing: 'Executing', executed: 'Executed',
  failed: 'Failed',
}

/** Where the action is: it cannot run without a decision. */
function Progress({ action, expired }: { action: Action; expired: boolean }) {
  const { state } = action
  const decision = state === 'proposed' ? 'now' : state === 'rejected' || expired ? 'stopped' : 'done'
  const execution = state === 'executed' ? 'done' : state === 'failed' ? 'stopped'
    : state === 'executing' || (state === 'approved' && !expired) ? 'now' : 'later'
  const steps = [['Proposal', 'done'], ['Decision', decision], ['Execution', execution]] as const
  const said = { done: 'done', now: 'current step', stopped: 'stopped', later: 'not reached' }
  return (
    <ol className="progress">
      {steps.map(([name, look]) => (
        <li key={name} className={`progress-${look}`} aria-label={`${name}: ${said[look]}`}>
          <span className="mark">{look === 'done' ? <Icon name="check" size={12} /> : look === 'stopped' && <Icon name="cross" size={12} />}</span>{name}
        </li>
      ))}
    </ol>
  )
}

export function ActionCard({ action, user, onChange, showAlert = false }: {
  action: Action; user: User; onChange: () => void; showAlert?: boolean
}) {
  const [comment, setComment] = useState('')
  const [busy, setBusy] = useState('')
  const [error, setError] = useState('')
  const now = useNow(action.state === 'approved')
  const seconds = action.expires_at ? Math.ceil((Date.parse(action.expires_at) - now) / 1000) : 0
  const expired = action.expired || (action.state === 'approved' && seconds <= 0)
  const approver = user.role === 'approver'

  async function send(step: 'approve' | 'reject' | 'execute', body: unknown = {}) {
    setBusy(step)
    setError('')
    try {
      await post(`/actions/${action.uid}/${step}`, body)
    } catch (e) {
      setError(messageOf(e))
    } finally {
      setBusy('')
      onChange()
    }
  }

  const tone = { failed: 'bad', proposed: 'wait', approved: 'wait', executed: 'good', executing: 'live' }[action.state as string] ?? 'plain'
  return (
    <article className="action" aria-label={`${TYPES[action.type] ?? action.type} ${action.target_id ?? ''}`}>
      <header className="action-head">
        <span className="action-icon"><Icon name={ICONS[action.type] ?? 'ticket'} size={20} /></span>
        <h3>{TYPES[action.type] ?? action.type} {action.target_id && <code>{action.target_id}</code>}</h3>
        <Badge tone={expired ? 'bad' : tone}>{expired ? 'Approval expired' : STATES[action.state]}</Badge>
      </header>
      {action.type !== 'no_action' && <Progress action={action} expired={expired} />}
      {showAlert && <p className="for">For <Link to={`/incidents/${encodeURIComponent(action.alert_id)}`}>{action.alert_title}</Link>
        {action.out_of_scope && <> <Badge tone="scope" icon="question">Out of scope</Badge></>}
        {action.is_mock && <> <Badge>Mock data</Badge></>}</p>}
      <p className="reason"><span className="muted">Reason given by the assistant:</span> {action.reason}</p>

      <div className="scroll"><table className="changes">
        <caption>{action.state === 'executed' ? 'What changed' : 'What will change'} in the simulated environment</caption>
        <thead><tr><th>Object</th><th>Name</th><th>Before</th><th>After</th></tr></thead>
        <tbody>
          {action.changes.map((c) => (
            <tr key={c.object + c.name}>
              <td>{OBJECTS[c.object] ?? c.object}</td><td><code>{c.name}</code></td>
              <td className="before"><span>{c.before ?? 'none'}</span></td><td className="after"><strong>{c.after ?? 'none'}</strong></td>
            </tr>
          ))}
          {action.changes.length === 0 && <tr><td colSpan={4}>Nothing changes.</td></tr>}
        </tbody>
      </table></div>

      {!action.policy_valid && action.state !== 'executed' && (
        <div className="note note-bad"><strong>Forbidden by the security policy.</strong> {action.policy_reasons.join('. ')}.</div>
      )}
      {action.decided_by && <p className="muted">
        {action.state === 'rejected' ? 'Rejected' : 'Approved'} by {action.decided_by}, {formatTime(action.decided_at)}:
        “{action.comment}”</p>}
      {action.state === 'executed' && <p className="muted">Executed in the sandbox by {action.executed_by},{' '}
        {formatTime(action.finished_at)}.</p>}
      {action.error && <div className="note note-bad" role="alert">{action.error}</div>}
      {error && <div className="note note-bad" role="alert">{error}</div>}

      {action.state === 'proposed' && action.type === 'no_action' && <p className="muted">There is nothing to approve.</p>}
      {action.state === 'proposed' && action.type !== 'no_action' && (approver ? (
        <form className="decision" onSubmit={(e) => e.preventDefault()}>
          <label>Comment (required)
            <input value={comment} maxLength={1000} onChange={(e) => setComment(e.target.value)} />
          </label>
          <button className="primary" disabled={!comment.trim() || !!busy || !action.policy_valid}
            onClick={() => void send('approve', { comment, action_hash: action.action_hash })}>
            {busy === 'approve' ? 'Approving…' : 'Approve'}
          </button>
          <button className="danger" disabled={!comment.trim() || !!busy} onClick={() => void send('reject', { comment })}>
            {busy === 'reject' ? 'Rejecting…' : 'Reject'}
          </button>
        </form>
      ) : <p className="muted">An approver must decide.</p>)}
      {action.state === 'approved' && !expired && (
        <div className="row">
          {approver && <button className="primary" disabled={!!busy} onClick={() => void send('execute')}>
            {busy === 'execute' ? 'Executing…' : 'Execute in sandbox'}
          </button>}
          <span className="muted row tight"><Icon name="clock" size={16} />The approval expires in {Math.floor(seconds / 60)} min {seconds % 60} s.</span>
        </div>
      )}
      {expired && <p>The approval was not used in time. Run the investigation again to get a new proposal.</p>}
      <p className="hash">Action hash {action.action_hash.slice(0, 16)}</p>
    </article>
  )
}
