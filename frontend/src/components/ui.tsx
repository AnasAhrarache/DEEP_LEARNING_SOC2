import type { ReactNode } from 'react'
import type { InvestigationStatus, Outcome, Severity, Verdict } from '../api'

export const formatTime = (iso: string | null) =>
  iso ? new Date(iso).toLocaleString('en-GB', { dateStyle: 'medium', timeStyle: 'medium' }) : ''
export const words = (text: string) => text.replaceAll('_', ' ')
export const VERDICTS: Record<Verdict, string> = {
  true_positive: 'True positive', false_positive: 'False positive', benign: 'Benign',
}
const STATUS: Record<InvestigationStatus | 'new', string> = {
  new: 'New', queued: 'Waiting', running: 'Running', awaiting_approval: 'Awaiting approval',
  completed: 'Completed', failed: 'Failed',
}

export function Badge({ tone = 'plain', children }: { tone?: string; children: ReactNode }) {
  return <span className={`badge badge-${tone}`}>{children}</span>
}
export const StatusBadge = ({ status }: { status: InvestigationStatus | 'new' }) =>
  <Badge tone={status === 'failed' ? 'bad' : status === 'awaiting_approval' ? 'wait' : 'plain'}>{STATUS[status]}</Badge>
export const SeverityBadge = ({ severity }: { severity: Severity }) =>
  <Badge tone={`severity-${severity}`}>{severity}</Badge>

export function OutcomeLabel({ outcome }: { outcome: Outcome | null | undefined }) {
  if (!outcome) return <span className="muted">None yet</span>
  if (outcome.kind === 'out_of_scope') return <Badge tone="scope">Out of scope</Badge>
  return <span className="row tight">{VERDICTS[outcome.verdict]} <SeverityBadge severity={outcome.severity} /></span>
}

export const Loading = ({ what }: { what: string }) => <p className="state" role="status">Loading {what}…</p>
export const Empty = ({ children }: { children: ReactNode }) => <p className="state">{children}</p>
export function Failure({ message, retry }: { message: string; retry?: () => void }) {
  return (
    <div className="state state-bad" role="alert">
      <p>{message}</p>
      {retry && <button onClick={retry}>Try again</button>}
    </div>
  )
}
export function Page({ title, aside, children }: { title: string; aside?: ReactNode; children: ReactNode }) {
  return (
    <>
      <header className="page-head"><h1>{title}</h1>{aside}</header>
      {children}
    </>
  )
}
