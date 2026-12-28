import React from 'react'
import { BookOpen } from 'lucide-react'
import { formatTime, humanise } from './eventModel.js'

const SOURCE_NAMES = {
  cisa_kev: 'CISA KEV', attack_enterprise: 'ATT&CK Enterprise',
  attack_mobile: 'ATT&CK Mobile', capec: 'CAPEC',
  social_engineering: 'Social engineering cues', demo_indicators: 'Synthetic indicators',
  demo_incidents: 'Synthetic scenarios',
}
const CATALOG_LABELS = {
  ready: 'Catalog available', partial: 'Partial catalog coverage',
  unavailable: 'Catalog unavailable', not_provisioned: 'Catalog not provisioned',
}
const REFERENCE_LABELS = {
  reference_found: 'Reference available', reference_not_found: 'Reference not found',
  source_unavailable: 'Source unavailable',
}
const INDICATOR_LABELS = {
  not_applicable: 'No eligible domain evidence',
  source_unavailable: 'Synthetic indicator catalog unavailable',
  no_exact_match: 'No exact synthetic domain match',
  synthetic_match: 'Exact synthetic domain match',
}

export default function IntelligencePanel({ enrichment, eventLabel }) {
  return <section className="investigation-subpanel intelligence-panel" aria-label="Event intelligence enrichment">
    <h3><BookOpen size={17} aria-hidden="true"/> Event intelligence enrichment</h3>
    {!enrichment ? <p className="muted small">No intelligence catalog was used in this saved assessment or offline replay.</p> : <>
      <div className="intelligence-state">
        <strong>{CATALOG_LABELS[enrichment.catalog_state]}</strong>
        {enrichment.assessed_at && <small>Catalog checked for this assessment: {formatTime(enrichment.assessed_at, true)} IST</small>}
      </div>
      <p className="muted small">Reference context only. Freshness is recorded at assessment time, not live. CVE applicability is not assessed.</p>
      <details className="intelligence-sources">
        <summary>Source provenance and freshness</summary>
        <ul className="signal-list">{enrichment.sources.map(source => <li key={source.source_id}>
          <strong>{SOURCE_NAMES[source.source_id] || source.publisher}</strong>
          <small>{humanise(source.mode)} · {humanise(source.status)} at assessment</small>
          {source.snapshot && <>
            <p>Version {source.snapshot.version} · {source.snapshot.record_count.toLocaleString()} records</p>
            <small>Publisher release: {source.snapshot.upstream_released_at}</small>
            <small>Last checked: {formatTime(source.snapshot.checked_at, true)} IST</small>
            <details className="intelligence-source-meta"><summary>Source details and licence</summary>
              {source.source_url && <p>Publisher data: {source.source_url}</p>}
              {source.terms_url && <p>Terms: {source.terms_url}</p>}
              <p>Payload SHA-256: <code>{source.snapshot.payload_sha256}</code></p>
              <p>Projection SHA-256: <code>{source.snapshot.projection_sha256}</code></p>
              <pre>{source.snapshot.license}</pre>
            </details>
          </>}
          {source.last_attempted_at && <small>Last refresh attempt: {formatTime(source.last_attempted_at, true)} IST</small>}
        </li>)}</ul>
      </details>
      <ul className="detection-list intelligence-list">{enrichment.events.map(event => <li key={event.event_id}>
        <details>
          <summary><span>{eventLabel(event.event_id)}</span><span className="pill">{event.references.filter(ref => ref.status === 'reference_found').length} available references</span></summary>
          {event.references.length ? <ul className="signal-list">{event.references.map(ref => <li key={ref.source_id+':'+ref.reference_id}>
            <strong>{ref.reference_id}{ref.name ? ' — '+ref.name : ''}</strong>
            <small>{SOURCE_NAMES[ref.source_id]} · {REFERENCE_LABELS[ref.status]}</small>
            <small>{humanise(ref.kind)} · {humanise(ref.basis)}</small>
            <p>{ref.rationale}</p><small>Evidence: {ref.evidence_fields.join(', ')}</small>
            {ref.finding_codes.length > 0 && <small>Detection: {ref.finding_codes.map(humanise).join(', ')}</small>}
          </li>)}</ul> : <p className="muted small">No evidence-linked reference candidates. This is not a safety verdict.</p>}
          <p className="muted small">{INDICATOR_LABELS[event.indicator_check]}. No live reputation query.</p>
          <p className="muted small">CVE applicability: not assessed (no product, version and exploit evidence).</p>
        </details>
      </li>)}</ul>
      <details className="investigation-limitations"><summary>Intelligence limitations</summary>
        <ul>{enrichment.limitations.map(note => <li key={note}>{note}</li>)}</ul>
      </details>
    </>}
  </section>
}
