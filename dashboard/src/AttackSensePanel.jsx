import React from 'react'
import { ScanSearch } from 'lucide-react'
import { humanise } from './eventModel.js'

const STATE = { suspected_unverified: 'Suspected · unverified', review_only: 'Review only' }
const REF_STATUS = {
  candidate_reference: 'Candidate reference · unverified applicability',
  source_unavailable: 'Source unavailable',
  reference_not_found: 'Reference not found',
}
const sourceName = { social_engineering: 'Social engineering', attack_enterprise: 'ATT&CK Enterprise', capec: 'CAPEC' }

export default function AttackSensePanel({ assessment, eventLabel }) {
  return <section className="investigation-subpanel attack-sense-panel" aria-label="AttackSense hypotheses">
    <h3><ScanSearch size={17} aria-hidden="true"/> AttackSense</h3>
    {!assessment ? <p className="muted small">This saved assessment predates AttackSense.</p> : <>
      <p className="muted small">Evidence-based review hypotheses, not confirmed attacks or calibrated probabilities.</p>
      {assessment.reference_context === 'not_evaluated' && <p className="muted small">No intelligence catalog was evaluated for these hypotheses.</p>}
      {assessment.hypotheses.length === 0 ? <p className="muted">No supported hypotheses. This does not establish safety.</p> :
        <ul className="detection-list attack-sense-list">{assessment.hypotheses.map(hypothesis => <li key={hypothesis.hypothesis_id}>
          <details>
            <summary><span>{eventLabel(hypothesis.anchor.event_id)} — {hypothesis.title}</span><span className="pill">{STATE[hypothesis.state]}</span></summary>
            <p>{hypothesis.explanation}</p>
            <ul className="signal-list">
              <li><strong>Primary reported evidence</strong>
                <small>{eventLabel(hypothesis.anchor.event_id)} · {humanise(hypothesis.anchor.finding_code)}</small>
                <p>Evidence: {hypothesis.anchor.evidence_fields.join(', ')}</p>
              </li>
              {hypothesis.direct_support.map(support => <li key={support.evidence.event_id}>
                <strong>Directly linked report: {eventLabel(support.evidence.event_id)}</strong>
                <small>{humanise(support.evidence.finding_code)} · {support.matched_kinds.map(humanise).join(', ')} · {Math.round(support.gap_seconds/60)} min apart</small>
                <small>Finding: {support.evidence.evidence_fields.join(', ')}</small>
                <small>Matching fields: {support.anchor_fields.join(', ')} ↔ {support.related_fields.join(', ')}</small>
              </li>)}
            </ul>
            {hypothesis.additional_direct_support_count > 0 && <p className="muted small">{hypothesis.additional_direct_support_count} more directly linked reports in the candidate relationships section.</p>}
            {hypothesis.support_level === 'single_report' ? <p className="muted small">Single report; no directly linked supporting cue.</p> : <p className="muted small">Directly linked reports are not independent confirmation or proof of a common attacker.</p>}
            <h4>Intelligence references</h4>
            {hypothesis.references.length === 0 ? <p className="muted small">No applicable candidate reference established.</p> :
              <ul className="signal-list">{hypothesis.references.map(ref => <li key={ref.source_id+':'+ref.reference_id}>
                <strong>{ref.reference_id}{ref.name ? ' — '+ref.name : ''}</strong>
                <small>{sourceName[ref.source_id] || humanise(ref.source_id)} · {REF_STATUS[ref.status]}</small>
              </li>)}</ul>}
            <details className="investigation-limitations"><summary>Alternative explanations and verification needed</summary>
              <ul>{[...hypothesis.alternatives,...hypothesis.verification_needed].map(item => <li key={item}>{item}</li>)}</ul>
            </details>
          </details>
        </li>)}</ul>}
      {assessment.no_hypothesis_event_ids.length > 0 && <p className="muted small">No hypothesis from {assessment.no_hypothesis_event_ids.length} other assessed report(s); not a safety verdict.</p>}
      <div className="cve-applicability" role="region" aria-label="CVE applicability">
        <h4>CVE applicability: not assessable</h4>
        <p>{assessment.cve_applicability.explanation}</p>
        <small>KEV source at assessment: {humanise(assessment.cve_applicability.kev_source_status)} · No CVE assigned</small>
        <details className="investigation-limitations"><summary>Missing evidence</summary>
          <ul>{assessment.cve_applicability.missing_requirements.map(item => <li key={item}>{item}</li>)}</ul>
        </details>
      </div>
      <details className="investigation-limitations"><summary>AttackSense limitations</summary>
        <ul>{assessment.limitations.map(note => <li key={note}>{note}</li>)}</ul>
      </details>
    </>}
  </section>
}
