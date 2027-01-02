import React, { useState } from 'react'
import { CHANNELS, humanise } from './eventModel.js'
import { requestHeaders } from './access.js'

function reportedTime(record) {
  // Restore the fixture's supplied offset after the old offline UEM normalized to UTC.
  const match = /^([+-])(\d{2})(\d{2})$/.exec(record.occurrence_offset)
  if (!match) return record.occurred_at
  const minutes = (Number(match[2])*60+Number(match[3]))*(match[1]==='-'?-1:1)
  return new Date(Date.parse(record.occurred_at)+minutes*60000).toISOString().replace('Z',match[1]+match[2]+':'+match[3])
}

export function fixtureDraft(record, id) {
  const {sanitised_summary, intake, ...context} = record.context
  return {submission_id:id, fictional_only:true, client:'dashboard', source_method:'built_in_fixture',
    source:record.source, occurred_at:reportedTime(record), captured_at:record.captured_at, network:record.network, context}
}

export default function ReviewedIntake({workspaceId,token,fixtures,onRefresh,disabled}) {
  const [channel,setChannel] = useState('web')
  const [consent,setConsent] = useState(false)
  const [review,setReview] = useState(null)
  const [pendingId,setPendingId] = useState(null)
  const [busy,setBusy] = useState(false)
  const [status,setStatus] = useState('')
  const request = async (path, body) => {
    const response=await fetch('/api/v1/demo/workspaces/'+workspaceId+'/intake/'+path,{
      method:'POST', cache:'no-store', signal:AbortSignal.timeout(10000),
      headers:requestHeaders(token,true),body:JSON.stringify(body),
    })
    if(!response.ok) throw new Error(response.status===409?'Review expired or changed. Preview the same report again before confirming.':'Local intake request failed. Verify the workspace and token.')
    return response.json()
  }
  const reset = () => {setReview(null);setPendingId(null);setStatus('')}
  const preview = async () => {
    setBusy(true);setStatus('');setReview(null)
    try {
      const id=pendingId||crypto.randomUUID()
      setPendingId(id)
      const next=await request('preview',fixtureDraft(fixtures.find(e=>e.event_type===channel),id))
      if(next.draft?.submission_id!==id||next.draft?.source?.channel!==channel||next.verification_status!=='unverified'||typeof next.preview_token!=='string'||!Array.isArray(next.indicators)) throw new Error('Unexpected preview response.')
      setReview(next)
      setStatus('Preview ready. Nothing has been stored or assessed.')
    } catch(e) {setStatus(e.message||'Preview failed.')}
    finally {setBusy(false)}
  }
  const confirm = async () => {
    setBusy(true);setStatus('')
    try {
      const next=await request('confirm',{draft:review.draft,preview_token:review.preview_token,consent_to_store_and_assess:true})
      if(next.workspace_id!==workspaceId||next.mode!=='synthetic_demo'||!Array.isArray(next.events)||!Number.isInteger(next.revision)) throw new Error('Unexpected workspace response.')
      onRefresh(next);setReview(null);setConsent(false);setPendingId(null)
      setStatus('Report accepted. Investigation and alerts updated.')
    } catch(e) {setStatus(e.message||'Confirmation failed. Retry with the same review.')}
    finally {setBusy(false)}
  }
  return <section className="workspace-case" aria-label="Reviewed source intake">
    <h3>Review one fictional source report</h3>
    <p className="muted small">Inspect the exact metadata before storing and assessing it. Built-in data only; no inbox or device access.</p>
    <div className="workspace-buttons">
      <label className="select-box">Source channel <select aria-label="Intake source channel" value={channel} disabled={busy||disabled} onChange={e=>{setChannel(e.target.value);reset();setConsent(false)}}>{Object.entries(CHANNELS).map(([key,meta])=><option key={key} value={key}>{meta.label}</option>)}</select></label>
      <label><input type="checkbox" checked={consent} disabled={busy||disabled} onChange={e=>{setConsent(e.target.checked);setReview(null);setStatus('')}}/> Fictional metadata only</label>
      <button className="primary-button" disabled={!consent||busy||disabled} onClick={preview}>Preview source report</button>
    </div>
    {review&&<div className="intake-review">
      <p><strong>{CHANNELS[review.draft.source.channel].label}</strong> · {humanise(review.draft.source.entry_point)} · Unverified</p>
      <p className="muted small">Reported: {review.draft.occurred_at} · UTC: {review.occurred_at_utc}</p>
      <details open><summary>Metadata to store</summary><pre>{JSON.stringify({source:review.draft.source,captured_at:review.draft.captured_at,network:review.draft.network,context:review.draft.context,source_method:review.draft.source_method,client:review.draft.client},null,2)}</pre></details>
      <p className="muted small">{review.indicators.length} extracted indicators. No source identity or attacker attribution is verified. Preview expires after 10 minutes.</p>
      <div className="workspace-buttons"><button className="primary-button" disabled={!consent||busy||disabled} onClick={confirm}>Confirm storage and assessment</button><button className="text-button" disabled={busy} onClick={()=>{setReview(null);setConsent(false);setStatus('Preview discarded.')}}>Discard preview</button></div>
    </div>}
    {status&&<p className="muted small" role="status">{status}</p>}
  </section>
}
