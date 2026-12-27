import { useLoad, type Experiment, type Metric, type ResultsFile } from '../api'
import { Badge, Empty, Failure, Loading, Page, words } from '../components/ui'

interface Bar { name: string; series: string; metric: Metric }
interface Chart { title: string; bars: Bar[]; series: string[] }

/** Like Map.groupBy, which Node 20 and older browsers do not have. */
function groupBy<T>(items: T[], key: (item: T) => string): Map<string, T[]> {
  const groups = new Map<string, T[]>()
  for (const item of items) groups.set(key(item), [...(groups.get(key(item)) ?? []), item])
  return groups
}

const GUARD = /_guard_(off|on)$/
/** Scores such as F1 have no unit. Without a fixed scale from 0 to 1, a weak score would fill the whole width. */
const isShare = (bars: Bar[]) => bars.every(({ metric: m }) =>
  m.unit === 'rate' || (m.unit === '' && m.value >= 0 && Math.max(m.value, m.ci_high ?? 0) <= 1))
const format = (m: Metric, value: number) =>
  m.unit === 'rate' ? `${Math.round(value * 100)} %` : `${Number(value.toPrecision(3))}${m.unit ? ` ${m.unit}` : ''}`

/** One chart per metric, so that two different scales never share an axis. */
function chartsOf(results: Experiment[]): Chart[] {
  const charts = new Map<string, Chart>()
  for (const r of results) {
    for (const [key, metric] of Object.entries(r.metrics)) {
      const guard = GUARD.exec(key)?.[1]
      const name = key.replace(GUARD, '')
      const chart = charts.get(name) ?? { title: words(name), bars: [], series: [] }
      const series = guard ? `Guard ${guard}` : ''
      if (series && !chart.series.includes(series)) chart.series.push(series)
      chart.bars.push({ name: `${r.label} (n = ${r.n})`, series, metric })
      charts.set(name, chart)
    }
  }
  return [...charts.values()]
}

function BarChart({ chart }: { chart: Chart }) {
  const top = isShare(chart.bars) ? 1 : Math.max(...chart.bars.map((b) => b.metric.ci_high ?? b.metric.value), 0) || 1
  const pct = (v: number) => `${Math.max(0, Math.min(100, (v / top) * 100))}%`
  const groups = groupBy(chart.bars, (b) => b.name)
  return (
    <figure className="chart">
      <figcaption><strong>{chart.title}</strong>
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
    </figure>
  )
}

export function Results({ title, file }: { title: string; file: ResultsFile }) {
  const groups = groupBy(file.results, (r) => r.comparison)
  const samples = file.results.some((r) => r.is_sample)
  return (
    <section>
      <h2>{title}</h2>
      {file.error && <div className="note">{file.error}: {file.path}</div>}
      {samples && <div className="note note-sample"><strong>Sample results.</strong> These entries are placeholders, not measurements.</div>}
      {!file.error && file.results.length === 0 && <Empty>The results file is empty.</Empty>}
      {[...groups].map(([comparison, results]) => (
        <section className="panel" key={comparison}>
          <h3>{words(comparison)}</h3>
          {chartsOf(results.filter((r) => r.status === 'completed')).map((c) => <BarChart key={c.title} chart={c} />)}
          <details open={results.every((r) => r.status === 'not_run')}>
            <summary>Table</summary>
            <table className="list"><thead><tr><th>Id</th><th>Experiment</th><th>n</th><th>Result</th></tr></thead>
              <tbody>{results.map((r) => (
                <tr key={r.experiment_id}><td>{r.experiment_id}</td>
                  <td>{r.label} {r.is_sample && <Badge>Sample</Badge>}<div className="muted">{r.hardware}</div></td>
                  <td>{r.n}</td>
                  <td>{r.status === 'not_run' ? <>Not run. <span className="muted">{r.reason}</span></>
                    : Object.entries(r.metrics).map(([k, m]) => <div key={k}>{words(k)}: {format(m, m.value)}
                      {m.ci_low !== null && m.ci_high !== null && ` (${format(m, m.ci_low)} to ${format(m, m.ci_high)})`}</div>)}</td>
                </tr>))}</tbody></table>
          </details>
        </section>
      ))}
    </section>
  )
}

export function Experiments() {
  const { data, error, loading, reload } = useLoad<{ main: ResultsFile; security: ResultsFile; security_questions: ResultsFile }>('/experiments')
  return (
    <Page title="Experiments">
      {loading && <Loading what="results" />}
      {error && <Failure message={error} retry={reload} />}
      {data && <>
        <Results title="Models, retrieval and agents" file={data.main} />
        <Results title="Security of the platform section" file={data.security} />
        <Results title="Security of analyst questions (later addition)" file={data.security_questions} />
      </>}
    </Page>
  )
}
