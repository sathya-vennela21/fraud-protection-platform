import React from 'react'
import { GitBranch, ChevronRight } from 'lucide-react'
import { humanise } from './eventModel.js'

const STAGES = {
  website_report: 'Website reported', channel_report: 'Report received',
  link_reported: 'Link reported', mail_auth_anomaly: 'Mail authentication cue',
  sensitive_request: 'Sensitive request reported', reported_disclosure: 'Sensitive disclosure reported',
  payment_request: 'Payment requested', installation_request: 'Installation requested',
  transaction_status: 'Transaction status reported',
}
const duration = seconds => seconds < 60 ? `${Math.round(seconds)} sec` : `${Math.round(seconds / 60)} min`

export default function FraudGraphPanel({ graph, eventLabel }) {
  const nodes = new Map((graph?.nodes || []).map(node => [node.event_id, node]))
  return <section className="investigation-subpanel fraudgraph-panel" aria-label="FraudGraph correlation">
    <h3><GitBranch size={17} aria-hidden="true"/> FraudGraph — evidence reconstruction</h3>
    {!graph ? <p className="muted small">This saved assessment predates advanced FraudGraph.</p> : <>
      <p className="muted small">Reported-time review paths use direct evidence at every hop. They are not confirmed attack sequences or causal links.</p>
      <div className="fraudgraph-overview">
        <div><strong>{graph.components.length}</strong><small>Candidate groups</small></div>
        <div><strong>{graph.components.reduce((count, c) => count + c.review_paths.length, 0)}</strong><small>Review paths</small></div>
        <div><strong>{graph.separate_observations.length}</strong><small>Outside groups</small></div>
      </div>
      {graph.components.length === 0 && <p className="muted small">No direct candidate groups. This does not establish safety.</p>}
      {graph.components.map((component, index) => <article className="fraudgraph-component" key={component.component_key}>
        <h4>Candidate group {index + 1}</h4>
        <p className="muted small">{component.event_ids.length} reports · {component.direct_edge_count} direct edges · {component.non_direct_pair_count} non-direct pairs · {duration(component.span_seconds)} reported span</p>
        {component.spans_path_window && <p className="graph-caution">Long-span group — paths are limited to {graph.path_window_seconds/60} minutes.</p>}
        {component.equal_time_edge_count > 0 && <p className="graph-caution">{component.equal_time_edge_count} equal-time direct match(es) do not establish order.</p>}
        <ol className="graph-timeline" aria-label="Candidate group reported timeline">
          {component.event_ids.map(id => <li key={id}>
            <strong>{eventLabel(id)}</strong>
            <div className="graph-stage-chips">{nodes.get(id)?.stages.map(stage => <span className="graph-stage" key={stage.code}>{STAGES[stage.code] || humanise(stage.code)}</span>)}
              {component.bridge_event_ids.includes(id) && <span className="graph-bridge">Bridge report · review</span>}
            </div>
          </li>)}
        </ol>
        <h4>Chronological review paths</h4>
        {component.review_paths.length === 0 ? <p className="muted small">No strictly ordered direct path with an eligible reported attention cue.</p> : <ul className="graph-path-list">
          {component.review_paths.map((path, i) => <li key={path.path_id}>
            <div className="graph-path-head"><strong>Path {i+1} · {path.event_ids.length} reports</strong><small>{duration(path.span_seconds)} · {path.channel_count} channels</small></div>
            <div className="graph-path-strip" aria-label="Reported order">
              {path.event_ids.map((id, j) => <React.Fragment key={id}>{j>0 && <ChevronRight size={14} aria-hidden="true"/>}<span className="graph-path-node">{eventLabel(id)}</span></React.Fragment>)}
            </div>
            <details><summary>Evidence for each hop</summary><ol className="graph-hop-list">
              {path.hops.map(hop => <li key={hop.from_event_id+':'+hop.to_event_id}>
                <strong>{eventLabel(hop.from_event_id)} → {eventLabel(hop.to_event_id)}</strong>
                <small>{duration(hop.gap_seconds)} reported gap</small>
                {hop.matches.map((match,k) => <small key={match.kind+':'+k}>{humanise(match.kind)}: {match.from_field} ↔ {match.to_field}</small>)}
              </li>)}
            </ol></details>
          </li>)}
        </ul>}
        {component.omitted_representative_count > 0 && <p className="muted small">{component.omitted_representative_count} redundant or undisplayed representative paths. See all direct candidate relationships below.</p>}
        {component.bridge_event_ids.length > 0 && <p className="graph-caution">Bridge reports connect otherwise separated portions of the group. Review their shared evidence before treating the group as related.</p>}
      </article>)}
      {graph.separate_observations.length > 0 && <section className="graph-separate" aria-label="Outside candidate groups">
        <h4>Outside candidate groups</h4>
        {graph.separate_observations.map(item => <div key={item.event_id} className="graph-separate-item">
          <strong>{eventLabel(item.event_id)}</strong><p>No direct matching evidence. Not part of a candidate group.</p>
          {item.preceding_attention_reports.length > 0 && <details><summary>Nearby preceding reports — time context only</summary><ul>
            {item.preceding_attention_reports.map(prior => <li key={prior.event_id}>{eventLabel(prior.event_id)} · {duration(prior.gap_seconds)} earlier</li>)}
          </ul>{item.omitted_preceding_count > 0 && <small>{item.omitted_preceding_count} additional nearby reports.</small>}<p>No link, authorization or loss is inferred.</p></details>}
        </div>)}
      </section>}
      <details className="investigation-limitations"><summary>FraudGraph limitations</summary><ul>{graph.limitations.map(note => <li key={note}>{note}</li>)}</ul></details>
    </>}
  </section>
}
