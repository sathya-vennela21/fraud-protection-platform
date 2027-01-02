import React, { useState } from 'react'
import { ChevronRight, ShieldAlert, Link2, Clock3 } from 'lucide-react'
import snapshots from './data/investigation.json'
import IntelligencePanel from './IntelligencePanel.jsx'
import AttackSensePanel from './AttackSensePanel.jsx'
import FraudGraphPanel from './FraudGraphPanel.jsx'
import { CHANNELS, formatTime, humanise } from './eventModel.js'

const PRIORITIES = {
  verify_first: 'Verify before sharing',
  protect_now: 'Protect the affected account now',
  review: 'Review the evidence',
  insufficient_evidence: 'Insufficient evidence',
}

const DETECTION_PRIORITIES = {
  insufficient_evidence: 'Insufficient evidence',
  review: 'Review cues',
  verify_first: 'Verify request',
  protect_now: 'Protective attention needed',
}

export default function Investigation({ events, live=false, liveResult=null }) {
  const [window, setWindow] = useState('before_disclosure')
  const result = live ? liveResult : snapshots[window]
  if (!result) return <section className="panel investigation-panel" id="investigation"><div className="panel-head"><div><h2>Fraud investigation</h2><p>Submit a fictional report to start assessment.</p></div></div></section>
  const byId = new Map(events.map(event => [event.event_id, event]))
  const eventLabel = id => {
    const e = byId.get(id)
    return e ? `${CHANNELS[e.event_type].label} · ${formatTime(e.occurred_at)} IST` : 'Unknown event'
  }
  return <section className="panel investigation-panel" id="investigation" aria-label="Fraud investigation demo">
    <div className="panel-head"><div><h2>Fraud investigation</h2><p>{live?'Automatically assessed by local backend.':'Replay the evidence before and after the reported disclosure.'}</p></div><span className="pill">Rules v{result.rules_version}</span></div>
    <div className="investigation-body">
      {!live && <div className="investigation-toggle" role="group" aria-label="Investigation window">
        <button aria-pressed={window==='before_disclosure'} onClick={()=>setWindow('before_disclosure')}>Before disclosure</button>
        <button aria-pressed={window==='full_window'} onClick={()=>setWindow('full_window')}>After reported disclosure</button>
      </div>}
      <div className={`investigation-status ${result.priority}`} aria-live="polite">
        <ShieldAlert size={23} aria-hidden="true"/>
        <div><strong>{PRIORITIES[result.priority]}</strong><p>Unverified observation · Protective attention, not a fraud probability.</p></div>
      </div>
      <div className="investigation-metrics">
        <div><strong>{result.event_ids.length}</strong><span>Events assessed</span></div>
        <div><strong>{result.candidate_links.length}</strong><span>Direct candidate links</span></div>
        <div><strong>{result.unlinked_event_ids.length}</strong><span>Unlinked events</span></div>
      </div>
      <section className="investigation-subpanel detection-panel" aria-label="Event detection findings">
        <h3><ShieldAlert size={17}/> Event detection findings</h3>
        <p className="muted small">Offline, evidence-linked report analysis. Review cues alone do not create links, alerts or fraud verdicts.</p>
        {!result.detection_results?.length ? <p className="muted">This saved assessment has no event detection results yet.</p> :
          <ul className="detection-list">{result.detection_results.map(detection => <li key={detection.event_id}>
            <details>
              <summary><span>{eventLabel(detection.event_id)}</span><span className="pill">{DETECTION_PRIORITIES[detection.priority]}</span></summary>
              <p className="muted small">Detector v{detection.detector_version} · Unverified</p>
              {detection.findings.length === 0 ? <p className="muted">No matching rules; this is not a safety verdict.</p> :
                <ul className="signal-list">{detection.findings.map(finding => <li key={finding.code+':'+finding.evidence_fields.join('|')}>
                  <small>{humanise(finding.code)} · {humanise(finding.level)} · {humanise(finding.basis)}</small>
                  <p>{finding.observation}</p>
                  <small>Evidence: {finding.evidence_fields.join(', ')}</small>
                </li>)}</ul>}
              <details className="investigation-limitations"><summary>Not assessed / unknown</summary>
                <ul>{detection.not_assessed.map(item => <li key={item}>{item}</li>)}</ul>
              </details>
            </details>
          </li>)}</ul>}
      </section>
      <IntelligencePanel enrichment={result.intelligence_enrichment} eventLabel={eventLabel}/>
      <AttackSensePanel assessment={result.attack_sense} eventLabel={eventLabel}/>
      <FraudGraphPanel graph={result.fraud_graph} eventLabel={eventLabel}/>
      <div className="investigation-grid">
        <section className="investigation-subpanel" aria-label="Evidence and candidate links">
          <h3><Link2 size={17}/> Candidate relationships</h3>
          <p className="muted small">Exact shared identifiers within {result.link_window_seconds/60} minutes. Matches may be benign.</p>
          <ul className="link-list">{result.candidate_links.map(link => <li key={link.left_event_id+link.right_event_id}>
            <div className="link-title"><strong>{eventLabel(link.left_event_id)}</strong><ChevronRight size={14} aria-hidden="true"/><strong>{eventLabel(link.right_event_id)}</strong></div>
            {link.matches.map(m=><div className="match-evidence" key={m.kind+m.left.value}>
              <span className="pill">{humanise(m.kind)}</span><code>{m.left.value}</code>
              <small>{m.left.field_path} ↔ {m.right.field_path}</small>
            </div>)}
            <small className="muted"><Clock3 size={12} aria-hidden="true"/> {Math.round(link.gap_seconds/60)} min apart</small>
          </li>)}</ul>
          {result.unlinked_event_ids.length>0 && <div className="unlinked-notice"><strong>Separate observations</strong>
            {result.unlinked_event_ids.map(id=><p key={id}>{eventLabel(id)} — no direct matching evidence.</p>)}
            <p>These are not attributed to the candidate chain.</p>
          </div>}
        </section>
        <section className="investigation-subpanel" aria-label="Protective guidance">
          <h3><ShieldAlert size={17}/> Protective guidance</h3><p className="muted small">Attention applies to the selected workspace observations, not necessarily a linked incident.</p>
          <ul className="signal-list">{result.signals.map(signal=><li key={signal.event_id+signal.code}>
            <small>{eventLabel(signal.event_id)}</small><p>{signal.observation}</p>
          </li>)}</ul>
          <ol className="action-list">{result.actions.map(action=><li key={action.code}>
            <p>{action.instruction}</p><small>Based on: {action.evidence_event_ids.map(eventLabel).join(' · ')}</small>
          </li>)}</ol>
        </section>
      </div>
      <details className="investigation-limitations">
        <summary>Assessment limitations</summary><ul>{result.limitations.map(note=><li key={note}>{note}</li>)}</ul>
      </details>
      <p className="muted small">{live?'Local backend result. Guidance only; no automated external actions.':'Offline replay of backend-generated synthetic snapshots. No live API requests or automated actions.'}</p>
    </div>
  </section>
}
