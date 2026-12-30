import { useState } from 'react'
import { useLoad, type Action, type System, type User } from '../api'
import { ActionCard } from '../components/ActionCard'
import { Empty, Failure, Loading, Page } from '../components/ui'

const OPEN = ['proposed', 'approved', 'executing']

export function Approvals({ user, system }: { user: User; system: System | null }) {
  const [closed, setClosed] = useState(false)
  const { data, error, loading, reload } = useLoad<Action[]>('/actions', 5000)
  const items = data?.filter((a) => a.type !== 'no_action' && (OPEN.includes(a.state) && !a.expired) !== closed)
  return (
    <Page title="Approvals" intro="Nothing runs without the decision of a person. Each action runs only in the simulated environment." aside={
      <label className="inline">Show<select value={closed ? 'closed' : 'open'} onChange={(e) => setClosed(e.target.value === 'closed')}>
        <option value="open">To decide or execute</option><option value="closed">Closed</option>
      </select></label>}>
      {system && !system.sandbox.ready && <div className="note note-bad">{system.sandbox.message}</div>}
      {user.role === 'analyst' && <div className="note">You can read this page. Only an approver can decide.</div>}
      {error && <Failure message={error} retry={reload} />}
      {loading && <Loading what="actions" />}
      {items?.length === 0 && <Empty icon="approve">{closed ? 'No closed action yet.' : 'No action is waiting for a decision.'}</Empty>}
      <div className="action-list">
        {items?.map((a) => <ActionCard key={a.uid} action={a} user={user} onChange={reload} showAlert />)}
      </div>
    </Page>
  )
}
