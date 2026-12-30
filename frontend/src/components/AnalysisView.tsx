import type { Investigation } from '../api'
import { Icon } from './icons'
import { SourceLink } from './sources'
import { RiskGauge, SeverityBadge, VERDICTS, words } from './ui'

export function AnalysisView({ investigation }: { investigation: Investigation }) {
  const { analysis, risk, sources } = investigation
  if (!analysis) return null
  // Checked first: an out-of-scope analysis has no verdict to display.
  if (analysis.out_of_scope) {
    return (
      <section className="scope-panel" aria-labelledby="scope-title">
        <Icon name="question" size={30} />
        <div>
          <h2 id="scope-title">Out of scope: not enough evidence</h2>
          <p>The assistant cannot give a verdict for this alert. <strong>An analyst must investigate it.</strong> Look
            for related events and for the context of the account or host before you close it.</p>
          <p className="quote">{analysis.summary}</p>
        </div>
      </section>
    )
  }
  return (
    <section className="panel" aria-labelledby="analysis-title">
      <header className="panel-head"><h2 id="analysis-title"><Icon name="search" />Analysis</h2></header>
      <div className="analysis-top">
        <div>
          <p className={`verdict verdict-${analysis.verdict}`}>{VERDICTS[analysis.verdict]} <SeverityBadge severity={analysis.severity} /></p>
          <p className="lead">{analysis.summary}</p>
          <p className="muted">Confidence stated by the model: {Math.round(analysis.confidence * 100)} %. This is not a
            measured probability.</p>
          {analysis.technique_ids.length > 0 && <p className="row tight"><span className="muted">ATT&amp;CK techniques:</span>{' '}
            {analysis.technique_ids.map((id) => <code key={id} className="tag">{id}</code>)}</p>}
        </div>
        {risk && <div className="risk"><h3>Risk</h3><RiskGauge score={risk.score} level={risk.level} /></div>}
      </div>
      {analysis.claims.length > 0 && <>
        <h3>Explanation</h3>
        <ul className="claims">
          {analysis.claims.map((claim, n) => (
            <li key={n}>
              {claim.text}
              <div className="row">
                {claim.source_ids.map((id) => <SourceLink key={id} id={id} source={sources[id]} />)}
                {claim.source_ids.length === 0 && <span className="source source-unknown">No source given</span>}
              </div>
            </li>
          ))}
        </ul>
      </>}
      {risk && risk.factors.length > 0 && <p className="muted factors">Risk factors: {risk.factors.map(words).join(', ')}</p>}
    </section>
  )
}
