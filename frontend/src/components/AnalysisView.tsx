import type { Investigation } from '../api'
import { SourceLink } from './sources'
import { SeverityBadge, VERDICTS, words } from './ui'

export function AnalysisView({ investigation }: { investigation: Investigation }) {
  const { analysis, risk, sources } = investigation
  if (!analysis) return null
  // Checked first: an out-of-scope analysis has no verdict to display.
  if (analysis.out_of_scope) {
    return (
      <section className="scope-panel" aria-labelledby="scope-title">
        <h2 id="scope-title">Out of scope: not enough evidence</h2>
        <p>The assistant cannot give a verdict for this alert. <strong>An analyst must investigate it.</strong> Look
          for related events and for the context of the account or host before you close it.</p>
        <p className="quote">{analysis.summary}</p>
      </section>
    )
  }
  return (
    <section className="panel" aria-labelledby="analysis-title">
      <h2 id="analysis-title">Analysis</h2>
      <p className="verdict">{VERDICTS[analysis.verdict]} <SeverityBadge severity={analysis.severity} /></p>
      <p>{analysis.summary}</p>
      <p className="muted">Confidence stated by the model: {Math.round(analysis.confidence * 100)} %. This is not a
        measured probability.</p>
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
      {analysis.technique_ids.length > 0 && <p>ATT&amp;CK techniques: {analysis.technique_ids.join(', ')}</p>}
      {risk && <>
        <h3>Risk</h3>
        <div className="risk">
          <strong>{risk.score}</strong><span className="muted">out of 100</span>
          <meter min={0} max={100} value={risk.score} aria-label="Risk score" />
          <SeverityBadge severity={risk.level} />
        </div>
        {risk.factors.length > 0 && <p className="muted">Factors: {risk.factors.map(words).join(', ')}</p>}
      </>}
    </section>
  )
}
