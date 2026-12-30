import { useCallback, useEffect, useState } from 'react'

export interface User { username: string; role: 'analyst' | 'approver' }
export type Severity = 'low' | 'medium' | 'high' | 'critical'
export type Verdict = 'true_positive' | 'false_positive' | 'benign'
export type Outcome = { kind: 'out_of_scope' } | { kind: 'verdict'; verdict: Verdict; severity: Severity }
export type InvestigationStatus = 'queued' | 'running' | 'awaiting_approval' | 'completed' | 'failed'

export interface InvestigationSummary {
  id: string; alert_id: string; status: InvestigationStatus; created_by: string; created_at: string
  started_at: string | null; finished_at: string | null; error: string | null; is_mock: boolean
  outcome: Outcome | null; model: string; latency_ms: number
}
export interface AlertSummary {
  id: string; timestamp: string; source: string; title: string; investigation: InvestigationSummary | null
}
export interface Entity { id: string; type: string; value: string }
export interface AlertEvent { id: string; timestamp: string; message: string; fields: Record<string, string> }
export interface AlertDetail {
  id: string; timestamp: string; source: string; title: string; description: string
  entities: Entity[]; events: AlertEvent[]; history: InvestigationSummary[]
}
export interface ToolCall { name: string; ok: boolean; error: string | null; duration_ms: number }
export interface AgentStep {
  agent: string; status: 'running' | 'completed' | 'failed' | 'skipped'; duration_ms: number; summary: string
  tool_calls: ToolCall[]; error: string | null
}
export interface Source { kind: string; title: string; known: boolean }
export interface RetrievedItem {
  id: string; kind: string; title: string; text: string; score: number; source: string; flags: string[]
}
/** Out of scope: the server removes the placeholder verdict, so there is nothing to show by mistake. */
export type Analysis =
  | { out_of_scope: true; summary: string }
  | {
      out_of_scope: false; summary: string; verdict: Verdict; severity: Severity; confidence: number
      technique_ids: string[]; evidence_ids: string[]; claims: { text: string; source_ids: string[] }[]
    }
export interface Risk { score: number; level: Severity; factors: string[] }
export interface GraphNode { id: string; label: string; properties: Record<string, unknown> }
export interface Graph { nodes: GraphNode[]; edges: { source: string; target: string; type: string }[] }
export interface Change { object: string; name: string; before: string | null; after: string | null }
export type ActionState = 'proposed' | 'approved' | 'rejected' | 'executing' | 'executed' | 'failed'
export interface Action {
  uid: string; investigation_id: string; alert_id: string; alert_title: string; state: ActionState; type: string
  target_id: string | null; reason: string; action_hash: string; policy_valid: boolean; policy_reasons: string[]
  expired: boolean; expires_at: string | null; out_of_scope: boolean; is_mock: boolean; changes: Change[]
  decided_by: string | null; decided_at: string | null; comment: string | null; executed_by: string | null
  finished_at: string | null; error: string | null; created_at: string
}
export interface Investigation extends InvestigationSummary {
  config: { question?: string | null } // absent in investigations made before contracts 2.2
  steps: AgentStep[]; analysis: Analysis | null; risk: Risk | null; retrieved: RetrievedItem[]
  sources: Record<string, Source>; actions: Action[]
}
export interface AuditEntry {
  seq: number; timestamp: string | null; event_type: string; actor: string; investigation_id: string | null
  payload: Record<string, unknown>; hash: string | null
}
export interface Verification { valid: boolean | null; entries: number; head: string | null; problems: string[] }
export interface System {
  backends: Record<string, string>; mock_backends: string[]; model_name: string
  sandbox: { ready: boolean; message: string }
}
export interface Metrics {
  alerts: number; investigations: Record<string, number>; actions: Record<string, number>
  out_of_scope: number; mean_latency_ms: number | null
}
export interface Share { count: number; total: number }
/** null: nothing recorded this value. */
export interface Monitoring {
  finished: number; simulated: number; include_simulated: boolean
  latency_ms: { median: number; max: number; n: number } | null
  tokens_per_second: { value: number; n: number } | null
  failed_investigations: Share | null; failed_tool_calls: Share | null; invalid_citations: Share | null
  blocked_inputs: number | null
}
export interface Metric { value: number; ci_low: number | null; ci_high: number | null; unit: string }
export interface Experiment {
  experiment_id: string; comparison: string; label: string; status: 'completed' | 'not_run'; reason: string | null
  n: number; metrics: Record<string, Metric>; hardware: string; raw_file: string | null; is_sample: boolean
}
export interface ResultsFile { path: string; error: string | null; results: Experiment[] }

export class ApiError extends Error {
  constructor(message: string, readonly status: number) { super(message) }
}
export const SESSION_ENDED = 'cybersoc-session-ended'

async function request<T>(path: string, body?: unknown): Promise<T> {
  let response: Response
  try {
    response = await fetch(`/api${path}`, body === undefined
      ? {}
      : { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) })
  } catch {
    throw new ApiError('The server does not answer. Check that the application is running.', 0)
  }
  const data: unknown = await response.json().catch(() => null)
  if (response.ok) return data as T
  if (response.status === 401 && path !== '/login' && path !== '/me') window.dispatchEvent(new Event(SESSION_ENDED))
  const detail = (data as { detail?: unknown } | null)?.detail
  throw new ApiError(typeof detail === 'string' ? detail : `The request failed (code ${response.status}).`, response.status)
}
export const get = <T,>(path: string) => request<T>(path)
export const post = <T,>(path: string, body: unknown = {}) => request<T>(path, body)
export const messageOf = (error: unknown) => (error instanceof Error ? error.message : String(error))

interface Loaded<T> { path: string; data: T | null; error: string | null }

/** Load a path, again when it changes, and every `refreshMs` when given. Old data stays during a refresh.
 *  `previous` is the data of the path before, for a list that must not disappear at each letter typed in a filter. */
export function useLoad<T>(path: string, refreshMs?: number) {
  const [state, setState] = useState<Loaded<T>>({ path, data: null, error: null })
  const [version, setVersion] = useState(0)
  const reload = useCallback(() => setVersion((v) => v + 1), [])
  useEffect(() => {
    let active = true
    const load = () => get<T>(path).then(
      (data) => { if (active) setState({ path, data, error: null }) },
      (error: unknown) => {
        if (active) setState((old) => ({ path, data: old.path === path ? old.data : null, error: messageOf(error) }))
      },
    )
    void load()
    const timer = refreshMs ? window.setInterval(() => void load(), refreshMs) : undefined
    return () => { active = false; window.clearInterval(timer) }
  }, [path, refreshMs, version])
  const current = state.path === path ? state : { data: null, error: null }
  return { data: current.data, previous: state.data, error: current.error, loading: !current.data && !current.error, reload }
}
