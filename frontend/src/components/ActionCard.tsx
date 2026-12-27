import { useEffect, useState } from 'react'
import { Link } from 'react-router-dom'
import { messageOf, post, type Action, type User } from '../api'
import { Badge, formatTime } from './ui'

const TYPES: Record<string, string> = {
  block_ip: 'Block IP address', isolate_host: 'Isolate host', disable_user: 'Disable user account',
  create_ticket: 'Create ticket', no_action: 'No action',
}
const OBJECTS: Record<string, string> = {
  hosts: 'Host', users: 'User account', firewall_rules: 'Firewall rule', tickets: 'Ticket',
}
const STATES: Record<string, string> = {
  proposed: 'Proposed', approved: 'Approved', rejected: 'Rejected', executing: 'Executing', executed: 'Executed',
  failed: 'Failed',
}

function useNow(active: boolean) {
  const [now, setNow] = useState(() => Date.now())
  useEffect(() => {
    if (!active) return
    const timer = window.setInterval(() => setNow(Date.now()), 1000)
    return () => window.clearInterval(timer)
  }, [active])
  return now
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

  const tone = { failed: 'bad', proposed: 'wait', approved: 'wait', executed: 'good' }[action.state as string] ?? 'plain'
  return (
    <article className="action" aria-label={`${TYPES[action.type] ?? action.type} ${action.target_id ?? ''}`}>
      <header className="row between">
        <h3>{TYPES[action.type] ?? action.type} {action.target_id && <code>{action.target_id}</code>}</h3>
        <Badge tone={expired ? 'bad' : tone}>{expired ? 'Approval expired' : STATES[action.state]}</Badge>
      </header>
      {showAlert && <p>For <Link to={`/incidents/${encodeURIComponent(action.alert_id)}`}>{action.alert_title}</Link>
        {action.out_of_scope && <> <Badge tone="scope">Out of scope</Badge></>}
        {action.is_mock && <> <Badge>Mock data</Badge></>}</p>}
      <p>Reason given by the assistant: {action.reason}</p>

      <table className="changes">
        <caption>{action.state === 'executed' ? 'What changed' : 'What will change'} in the simulated environment</caption>
        <thead><tr><th>Object</th><th>Name</th><th>Before</th><th>After</th></tr></thead>
        <tbody>
          {action.changes.map((c) => (
            <tr key={c.object + c.name}>
              <td>{OBJECTS[c.object] ?? c.object}</td><td><code>{c.name}</code></td>
              <td>{c.before ?? 'none'}</td><td><strong>{c.after ?? 'none'}</strong></td>
            </tr>
          ))}
          {action.changes.length === 0 && <tr><td colSpan={4}>Nothing changes.</td></tr>}
        </tbody>
      </table>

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
          <button disabled={!comment.trim() || !!busy} onClick={() => void send('reject', { comment })}>
            {busy === 'reject' ? 'Rejecting…' : 'Reject'}
          </button>
        </form>
      ) : <p className="muted">An approver must decide.</p>)}
      {action.state === 'approved' && !expired && (
        <div className="row">
          {approver && <button className="primary" disabled={!!busy} onClick={() => void send('execute')}>
            {busy === 'execute' ? 'Executing…' : 'Execute in sandbox'}
          </button>}
          <span className="muted">The approval expires in {Math.floor(seconds / 60)} min {seconds % 60} s.</span>
        </div>
      )}
      {expired && <p>The approval was not used in time. Run the investigation again to get a new proposal.</p>}
      <p className="hash">Action hash {action.action_hash.slice(0, 16)}</p>
    </article>
  )
}
