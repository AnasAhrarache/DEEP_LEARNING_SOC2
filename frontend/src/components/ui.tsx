import { useEffect, useState, type ReactNode } from 'react'
import type { InvestigationStatus, Outcome, Severity, Verdict } from '../api'
import { Icon, type IconName } from './icons'

export const formatTime = (iso: string | null) =>
  iso ? new Date(iso).toLocaleString('en-GB', { dateStyle: 'medium', timeStyle: 'medium' }) : ''
export const formatDuration = (ms: number) => {
  if (ms < 1000) return `${Math.round(ms)} ms`
  if (ms < 60_000) return `${(ms / 1000).toFixed(1)} s`
  const seconds = Math.round(ms / 1000)
  return `${Math.floor(seconds / 60)} min ${seconds % 60} s`
}
export const words = (text: string) => text.replaceAll('_', ' ')
export const VERDICTS: Record<Verdict, string> = {
  true_positive: 'True positive', false_positive: 'False positive', benign: 'Benign',
}
const VERDICT_LOOK: Record<Verdict, { tone: string; icon: IconName }> = {
  true_positive: { tone: 'threat', icon: 'alert' }, false_positive: { tone: 'plain', icon: 'cross' },
  benign: { tone: 'good', icon: 'check' },
}
const STATUS: Record<InvestigationStatus | 'new', { text: string; tone: string }> = {
  new: { text: 'New', tone: 'info' }, queued: { text: 'Waiting', tone: 'plain' }, running: { text: 'Running', tone: 'live' },
  awaiting_approval: { text: 'Awaiting approval', tone: 'wait' }, completed: { text: 'Completed', tone: 'good' },
  failed: { text: 'Failed', tone: 'bad' },
}
export const SEVERITIES: Severity[] = ['low', 'medium', 'high', 'critical']

/** The current time, refreshed every second while `active`. */
export function useNow(active: boolean) {
  const [now, setNow] = useState(() => Date.now())
  useEffect(() => {
    if (!active) return
    const timer = window.setInterval(() => setNow(Date.now()), 1000)
    return () => window.clearInterval(timer)
  }, [active])
  return now
}

export function Badge({ tone = 'plain', icon, children }: { tone?: string; icon?: IconName; children: ReactNode }) {
  return <span className={`badge badge-${tone}`}>{icon && <Icon name={icon} size={14} />}{children}</span>
}
export const StatusBadge = ({ status }: { status: InvestigationStatus | 'new' }) =>
  <span className={`badge badge-${STATUS[status].tone}`}><i className="dot" />{STATUS[status].text}</span>

/** The number of filled bars repeats the level, so that it never depends on the colour alone. */
export function SeverityBadge({ severity }: { severity: Severity }) {
  const level = SEVERITIES.indexOf(severity)
  return (
    <span className={`badge badge-severity badge-severity-${severity}`}>
      <svg viewBox="0 0 16 12" width="16" height="12" aria-hidden>
        {SEVERITIES.map((s, n) => <rect key={s} x={n * 4} y={9 - n * 3} width="3" height={3 + n * 3} rx=".5" opacity={n <= level ? 1 : 0.28} />)}
      </svg>{severity}
    </span>
  )
}
export const VerdictBadge = ({ verdict }: { verdict: Verdict }) =>
  <Badge tone={VERDICT_LOOK[verdict].tone} icon={VERDICT_LOOK[verdict].icon}>{VERDICTS[verdict]}</Badge>

export function OutcomeLabel({ outcome }: { outcome: Outcome | null | undefined }) {
  if (!outcome) return <span className="muted">None yet</span>
  if (outcome.kind === 'out_of_scope') return <Badge tone="scope" icon="question">Out of scope</Badge>
  return <span className="row tight"><VerdictBadge verdict={outcome.verdict} /><SeverityBadge severity={outcome.severity} /></span>
}

/** A half circle from 0 to 100. The level gives the colour, and is also written below. */
export function RiskGauge({ score, level }: { score: number; level: Severity }) {
  const arc = 'M12 62 A50 50 0 0 1 112 62'
  return (
    <div className={`gauge gauge-${level}`} role="meter" aria-label="Risk score" aria-valuemin={0} aria-valuemax={100} aria-valuenow={score}>
      <svg viewBox="0 0 124 70" aria-hidden>
        <path className="gauge-track" d={arc} pathLength={100} />
        {score > 0 && <path className="gauge-value" d={arc} pathLength={100} strokeDasharray={`${score} 100`} />}
        <text x="62" y="58">{score}</text>
      </svg>
      <span className="muted">out of 100</span>
      <SeverityBadge severity={level} />
    </div>
  )
}

export function Tile({ label, value, note, icon }: { label: string; value: ReactNode; note?: string; icon: IconName }) {
  return (
    <div className="tile">
      <span className="tile-icon"><Icon name={icon} /></span>
      <div><div className="tile-label">{label}</div><div className="tile-value">{value}</div>
        {note && <div className="muted">{note}</div>}</div>
    </div>
  )
}
export function Panel({ title, icon, aside, className = '', children }: {
  title: string; icon?: IconName; aside?: ReactNode; className?: string; children: ReactNode
}) {
  return (
    <section className={`panel ${className}`}>
      <header className="panel-head"><h2>{icon && <Icon name={icon} />}{title}</h2>{aside}</header>
      {children}
    </section>
  )
}

export const Loading = ({ what }: { what: string }) => (
  <div className="state loading" role="status">
    <p><span className="spinner" />Loading {what}…</p>
    <div className="skeleton" aria-hidden><i /><i /><i /></div>
  </div>
)
export const Empty = ({ icon = 'inbox', children }: { icon?: IconName; children: ReactNode }) =>
  <div className="state"><Icon name={icon} size={28} /><p>{children}</p></div>
export function Failure({ message, retry }: { message: string; retry?: () => void }) {
  return (
    <div className="state state-bad" role="alert">
      <Icon name="alert" size={24} />
      <p>{message}</p>
      {retry && <button onClick={retry}>Try again</button>}
    </div>
  )
}
export function Page({ title, intro, back, aside, children }: {
  title: string; intro?: ReactNode; back?: ReactNode; aside?: ReactNode; children: ReactNode
}) {
  useEffect(() => { document.title = `${title} · CyberSOC AI` }, [title])
  return (
    <>
      <header className="page-head">
        <div>{back}<h1>{title}</h1>{intro && <div className="intro">{intro}</div>}</div>
        {aside}
      </header>
      {children}
    </>
  )
}
