import { cleanup, render, screen } from '@testing-library/react'
import { MemoryRouter } from 'react-router-dom'
import { afterEach, describe, expect, it } from 'vitest'
import type { Action, Experiment, Investigation, Monitoring, User } from '../api'
import { MockBanner } from '../App'
import { ActionCard } from '../components/ActionCard'
import { AnalysisView } from '../components/AnalysisView'
import { RiskGauge, SeverityBadge } from '../components/ui'
import { Results } from '../pages/Experiments'
import { MonitoringTable } from '../pages/Monitoring'

afterEach(cleanup)
const approver: User = { username: 'approver', role: 'approver' }
const base = {
  id: 'inv:0001-a', alert_id: 'alert:0001', status: 'awaiting_approval', steps: [], retrieved: [], actions: [],
  risk: null, sources: {},
} as unknown as Investigation
const action = {
  uid: 'u', alert_id: 'alert:0001', alert_title: 'T', state: 'proposed', type: 'block_ip', target_id: 'ip:192.0.2.1',
  reason: 'r', action_hash: 'a'.repeat(64), policy_valid: true, policy_reasons: [], expired: false, changes: [
    { object: 'firewall_rules', name: '192.0.2.1', before: null, after: 'deny' }],
} as unknown as Action
const show = (a: Partial<Action>, user = approver) => render(
  <MemoryRouter><ActionCard action={{ ...action, ...a }} user={user} onChange={() => undefined} /></MemoryRouter>)

describe('analysis', () => {
  it('shows an out-of-scope analysis differently and never a verdict', () => {
    // Even if a placeholder verdict arrived by mistake, it must not be displayed.
    const analysis = { out_of_scope: true, summary: 'Out of scope: one event.', verdict: 'benign', severity: 'low', confidence: 0.1 }
    const { container } = render(<AnalysisView investigation={{ ...base, analysis } as unknown as Investigation} />)
    expect(screen.getByRole('heading').textContent).toBe('Out of scope: not enough evidence')
    expect(container.textContent).toContain('An analyst must investigate it')
    expect(container.textContent?.toLowerCase()).not.toContain('benign')
    expect(container.textContent?.toLowerCase()).not.toContain('confidence')
  })
  it('names the kind of each source, marks invented ones and renders text as text', () => {
    const analysis = {
      out_of_scope: false, verdict: 'true_positive', severity: 'high', summary: '<img src=x onerror=alert(1)>', confidence: 0.9,
      technique_ids: [], evidence_ids: [], claims: [{ text: 'c', source_ids: ['evt:1', 'playbook:phishing', 'attack:T1', 'cve:C', 'evt:9'] }],
    }
    const known = (kind: string) => ({ kind, title: '', known: true })
    const sources = { 'evt:1': known('event'), 'playbook:phishing': known('playbook'), 'attack:T1': known('attack'), 'cve:C': known('cve'), 'evt:9': { kind: 'evt', title: '', known: false } }
    const { container } = render(<AnalysisView investigation={{ ...base, analysis, sources } as unknown as Investigation} />)
    expect(screen.getAllByRole('button').map((b) => b.textContent)).toEqual(
      ['Event evt:1', 'Playbook playbook:phishing', 'ATT&CK technique attack:T1', 'CVE cve:C'])
    expect(container.textContent).toContain('evt:9: not found in the evidence')
    expect(container.querySelector('img')).toBeNull()
  })
})

describe('action', () => {
  it('shows exactly what will change', () => {
    show({})
    expect(screen.getByRole('table').textContent).toContain('Firewall rule192.0.2.1nonedeny')
    expect((screen.getByText('Approve') as HTMLButtonElement).disabled).toBe(true) // no comment yet
  })
  it('gives an analyst no button', () => {
    show({}, { username: 'a', role: 'analyst' })
    expect(screen.queryByRole('button')).toBeNull()
  })
  it('explains a forbidden and an expired action', () => {
    show({ policy_valid: false, policy_reasons: ['Protected host'] })
    expect(screen.getByText(/Protected host/)).toBeTruthy()
    cleanup()
    show({ state: 'approved', expired: true, expires_at: '2020-01-01T00:00:00Z' })
    expect(screen.getByText('Approval expired')).toBeTruthy()
    expect(screen.queryByText('Execute in sandbox')).toBeNull()
  })
})

it('says "not available" for what was not recorded, and keeps a real zero', () => {
  const data: Monitoring = {
    finished: 4, simulated: 0, include_simulated: false, latency_ms: { median: 1500, max: 20000, n: 3 }, tokens_per_second: null,
    failed_investigations: { count: 1, total: 4 }, failed_tool_calls: null, invalid_citations: { count: 0, total: 9 }, blocked_inputs: 0,
  }
  render(<MonitoringTable data={data} />)
  const values = screen.getAllByRole('row').slice(1).map((r) => r.children[1]?.textContent)
  expect(values).toEqual(['1.5 s median, 20 s longest', 'not available', '1 of 4', 'not available', '0 of 9', '0'])
})

it('gives the risk as a number and a word, not only as a colour', () => {
  render(<RiskGauge score={74} level="high" />)
  const gauge = screen.getByRole('meter', { name: 'Risk score' })
  expect(gauge.getAttribute('aria-valuenow')).toBe('74')
  expect(gauge.textContent).toContain('high')
  cleanup()
  const { container } = render(<SeverityBadge severity="medium" />)
  expect([...container.querySelectorAll('rect')].map((r) => r.getAttribute('opacity'))).toEqual(['1', '1', '0.28', '0.28'])
})

it('shows the mock banner only when something is a mock', () => {
  render(<MockBanner backends={[]} />)
  expect(screen.queryByText('Mock data')).toBeNull()
  render(<MockBanner backends={['engine']} />)
  expect(screen.getByText('Mock data')).toBeTruthy()
})

it('draws a score without a unit on a scale from 0 to 1, and a speed on its own scale', () => {
  const metric = (value: number, unit = '') => ({ value, ci_low: null, ci_high: null, unit })
  const result = {
    experiment_id: 'M1', comparison: 'model', label: 'Base', status: 'completed', reason: null, hardware: '', n: 55, is_sample: false,
    metrics: { macro_f1: metric(0.36), tokens_per_s: metric(24, 'tokens/s') },
  } as unknown as Experiment
  const { container } = render(<Results title="t" file={{ path: 'p', error: null, results: [result] }} />)
  expect([...container.querySelectorAll<HTMLElement>('.bar')].map((b) => b.style.width)).toEqual(['36%', '100%'])
})
