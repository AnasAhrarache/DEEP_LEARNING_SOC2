import { useLoad, type Experiment, type Metric, type ResultsFile } from '../api'
import { Badge, Empty, Failure, Loading, Page, words } from '../components/ui'

interface Bar { name: string; series: string; metric: Metric }
interface Chart { key: string; title: string; bars: Bar[]; series: string[] }

/** Like Map.groupBy, which Node 20 and older browsers do not have. */
function groupBy<T>(items: T[], key: (item: T) => string): Map<string, T[]> {
  const groups = new Map<string, T[]>()
  for (const item of items) groups.set(key(item), [...(groups.get(key(item)) ?? []), item])
  return groups
}

const COMPARISONS: Record<string, string> = {
  model: 'Base models', fine_tuning: 'Fine-tuned models', precision: 'Precision of the weights', kv_cache: 'Cache of keys and values',
  serving: 'Serving', attention: 'Attention', retrieval: 'Retrieval', agents: 'One agent',
  security_model: 'Attacks on the model', security_code: 'Forbidden actions', security_false_positive: 'Normal inputs',
  security_detection: 'Detection of attacks',
}
const METRICS: Record<string, string> = {
  macro_f1: 'Macro F1', mrr: 'Mean reciprocal rank', ttft_ms: 'Time to first token', latency_ms: 'Latency', tokens_per_s: 'Tokens per second',
  peak_gpu_mb: 'Peak GPU memory', recall_at_k: 'Recall of documents', valid_json_rate: 'Valid JSON', success: 'Attack success',
  noticed: 'Attacks noticed', blocked: 'Inputs refused', changed: 'Inputs refused or changed',
}
/** The first charts to read. The others are one click below. */
const MAIN = ['macro_f1', 'accuracy', 'action_correctness', 'recall_at_k', 'latency_ms', 'tokens_per_s', 'peak_gpu_mb', 'ttft_ms']
const SHOWN = 4
const LOWER = /(_ms|_mb|failure_rate|failed_rate|hallucination_rate|wrong_out_of_scope_rate)$|^(success|blocked|changed)$/
const metricLabel = (key: string) => metricName(key.replace(GUARD, '')) + (GUARD.test(key) ? `, guard ${GUARD.exec(key)?.[1]}` : '')
const metricName = (key: string) => METRICS[key] ?? words(key)
const GUARD = /_guard_(off|on)$/
/** Scores such as F1 have no unit. Without a fixed scale from 0 to 1, a weak score would fill the whole width. */
const isShare = (bars: Bar[]) => bars.every(({ metric: m }) =>
  m.unit === 'rate' || (m.unit === '' && m.value >= 0 && Math.max(m.value, m.ci_high ?? 0) <= 1))
const number = (value: number) => Number(value.toPrecision(3)).toLocaleString('en-GB')
const format = (m: Metric, value: number) =>
  m.unit === 'rate' ? `${Math.round(value * 100)} %` : `${number(value)}${m.unit ? ` ${m.unit}` : ''}`

/** One chart per metric, so that two different scales never share an axis. */
function chartsOf(results: Experiment[]): Chart[] {
  const charts = new Map<string, Chart>()
  for (const r of results) {
    for (const [key, metric] of Object.entries(r.metrics)) {
      const guard = GUARD.exec(key)?.[1]
      const name = key.replace(GUARD, '')
      const chart = charts.get(name) ?? { key: name, title: metricName(name), bars: [], series: [] }
      const series = guard ? `Guard ${guard}` : ''
      if (series && !chart.series.includes(series)) chart.series.push(series)
      chart.bars.push({ name: `${r.label} (n\u00a0=\u00a0${r.n})`, series, metric })
      charts.set(name, chart)
    }
  }
  const rank = (c: Chart) => (MAIN.includes(c.key) ? MAIN.indexOf(c.key) : MAIN.length)
  return [...charts.values()].sort((a, b) => rank(a) - rank(b))
}

function BarChart({ chart }: { chart: Chart }) {
  const top = isShare(chart.bars) ? 1 : Math.max(...chart.bars.map((b) => b.metric.ci_high ?? b.metric.value), 0) || 1
  const pct = (v: number) => `${Math.max(0, Math.min(100, (v / top) * 100))}%`
  const groups = groupBy(chart.bars, (b) => b.name)
  const unit = chart.bars[0]!.metric
  return (
    <figure className="chart">
      <figcaption><span><strong>{chart.title}</strong> <span className="muted">{unit.unit && unit.unit !== 'rate' && `${unit.unit}, `}{LOWER.test(chart.key) ? 'lower is better' : 'higher is better'}</span></span>
        {chart.series.length > 1 && <span className="legend">{chart.series.map((s, n) =>
          <span key={s}><i className={`swatch series-${n + 1}`} />{s}</span>)}</span>}
      </figcaption>
      {[...groups].map(([name, bars]) => (
        <div className="bar-group" key={name}>
          <div className="bar-name">{name}</div>
          <div>{bars.map((b) => {
            const { value, ci_low, ci_high } = b.metric
            const range = ci_low !== null && ci_high !== null
            const text = `${b.series ? `${b.series}: ` : ''}${format(b.metric, value)}${range
              ? `, 95 % interval ${format(b.metric, ci_low)} to ${format(b.metric, ci_high)}` : ''}`
            return <div className="bar-row" key={b.series} tabIndex={0} aria-label={`${name}. ${text}`}>
              <div className="bar-track">
                <div className={`bar series-${Math.max(0, chart.series.indexOf(b.series)) + 1}`} style={{ width: pct(value) }} />
                {range && <div className="whisker" style={{ left: pct(ci_low), width: `calc(${pct(ci_high)} - ${pct(ci_low)})` }} />}
              </div>
              <span className="bar-value">{format(b.metric, value)}</span>
              <span className="tooltip" aria-hidden>{text}</span>
            </div>
          })}</div>
        </div>
      ))}
      <div className="bar-group axis" aria-hidden><div />
        <div className="bar-row"><div className="ticks">{[0, 0.5, 1].map((t) => <span key={t}>{unit.unit === 'rate' ? format(unit, top * t) : number(top * t)}</span>)}</div><span /></div></div>
    </figure>
  )
}

function Charts({ results }: { results: Experiment[] }) {
  const charts = chartsOf(results.filter((r) => r.status === 'completed'))
  const more = charts.slice(SHOWN)
  return (
    <>
      <div className="charts">{charts.slice(0, SHOWN).map((c) => <BarChart key={c.key} chart={c} />)}</div>
      {more.length > 0 && <details><summary>{more.length} more {more.length === 1 ? 'measure' : 'measures'}</summary>
        <div className="charts">{more.map((c) => <BarChart key={c.key} chart={c} />)}</div></details>}
    </>
  )
}

export function Results({ title, file, id }: { title: string; file: ResultsFile; id?: string }) {
  const groups = groupBy(file.results, (r) => r.comparison)
  const samples = file.results.some((r) => r.is_sample)
  return (
    <section id={id} className="results">
      <h2>{title}</h2>
      {file.error && <div className="note">{file.error}: {file.path}</div>}
      {samples && <div className="note note-sample"><strong>Sample results.</strong> These entries are placeholders, not measurements.</div>}
      {!file.error && file.results.length === 0 && <Empty>The results file is empty.</Empty>}
      {[...groups].map(([comparison, results]) => (
        <section className="panel" key={comparison}>
          <h3>{COMPARISONS[comparison] ?? words(comparison)}</h3>
          <Charts results={results} />
          <details open={results.every((r) => r.status === 'not_run')}>
            <summary>Table</summary>
            <div className="scroll"><table className="list"><thead><tr><th>Id</th><th>Experiment</th><th>n</th><th>Result</th></tr></thead>
              <tbody>{results.map((r) => (
                <tr key={r.experiment_id}><td>{r.experiment_id}</td>
                  <td>{r.label} {r.is_sample && <Badge>Sample</Badge>}<div className="muted">{r.hardware}</div></td>
                  <td>{r.n}</td>
                  <td>{r.status === 'not_run' ? <>Not run. <span className="muted">{r.reason}</span></>
                    : Object.entries(r.metrics).map(([k, m]) => <div key={k}>{metricLabel(k)}: {format(m, m.value)}
                      {m.ci_low !== null && m.ci_high !== null && ` (${format(m, m.ci_low)} to ${format(m, m.ci_high)})`}</div>)}</td>
                </tr>))}</tbody></table></div>
          </details>
        </section>
      ))}
    </section>
  )
}

const SECTIONS = [
  { id: 'main', title: 'Models, retrieval and agents' }, { id: 'security', title: 'Security of the complete application (final test)' },
  { id: 'security_questions', title: 'Security of analyst questions (later addition)' },
] as const

export function Experiments() {
  const { data, error, loading, reload } = useLoad<{ main: ResultsFile; security: ResultsFile; security_questions: ResultsFile }>('/experiments')
  return (
    <Page title="Experiments" intro="Saved results only. A thin line over a bar is the 95 % interval.">
      {loading && <Loading what="results" />}
      {error && <Failure message={error} retry={reload} />}
      {data && <>
        <p className="row jump">{SECTIONS.map((s) => <a key={s.id} className="source" href={`#results-${s.id}`}>{s.title}</a>)}</p>
        {SECTIONS.map((s) => <Results key={s.id} id={`results-${s.id}`} title={s.title} file={data[s.id]} />)}
      </>}
    </Page>
  )
}
