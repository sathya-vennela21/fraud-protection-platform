import React, { useEffect, useRef, useState } from 'react'
import {requestHeaders} from './access.js'
import EncryptedRecovery from './EncryptedRecovery.jsx'
import { ClipboardList, Download, FileText } from 'lucide-react'
import { CHANNELS, formatTime, humanise, primarySource } from './eventModel.js'

const MATERIAL = {not_reviewed:'Not reviewed', retained_privately:'Retained privately', unavailable:'Unavailable'}
const PROGRESS = {not_started:'Not started', in_progress:'In progress', reported_done:'Reported done'}
const URGENCY = {immediate:'Immediate', next:'Next', follow_up:'Follow-up'}

function download(state) {
  // Local browser download only. No remote service or file upload.
  const blob = new Blob([JSON.stringify(state,null,2)+'\n'],{type:'application/json'})
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href=url; a.download='synthetic-recovery-'+state.anchor_event_id+'.json'
  document.body.appendChild(a); a.click(); a.remove()
  setTimeout(()=>URL.revokeObjectURL(url),1000)
}

export default function RecoveryPanel({workspaceId,event,workspaceRevision,assistanceRefresh,token}) {
  const [state,setState] = useState(null)
  const [busy,setBusy] = useState(true)
  const [error,setError] = useState('')
  const sequence = useRef(0)
  const retry = useRef(null)
  const base = '/api/v1/demo/workspaces/'+workspaceId+'/recovery/'+event.event_id
  const request = async (body) => {
    const seq = ++sequence.current
    setBusy(true);setError('')
    try {
      const response = await fetch(base+(body?'/updates':''),{
        method:body?'POST':'GET', cache:'no-store', signal:AbortSignal.timeout(10000),
        headers:requestHeaders(token,!!body),
        ...(body?{body:JSON.stringify(body)}:{})
      })
      if (!response.ok) throw new Error(response.status===409?'Recovery context changed. Refresh to review the latest guidance.':'Local recovery workspace unavailable. Please retry.')
      const data = await response.json()
      if (data.mode!=='synthetic_demo'||data.workspace_id!==workspaceId||data.anchor_event_id!==event.event_id||!Number.isInteger(data.revision)) throw new Error('Unexpected recovery response.')
      if (seq===sequence.current) {setState(data);retry.current=null}
    } catch(e) {
      if (seq===sequence.current) setError(e.message||'Unable to load recovery.')
    } finally {if(seq===sequence.current)setBusy(false)}
  }
  useEffect(()=>{request();return()=>{sequence.current++}},[base,workspaceRevision,assistanceRefresh])
  const update = change => {
    if (busy||!state||error) return
    const previous=retry.current
    const body=previous&&JSON.stringify(previous.change)===JSON.stringify(change)?previous:{
      update_id:crypto.randomUUID(), expected_revision:state.revision,
      expected_workspace_revision:state.workspace_revision,
      expected_assistance_revision:state.assistance_revision, change
    }
    retry.current=body;request(body)
  }
  const retained=state?.evidence.filter(e=>e.status==='retained_privately').length ?? 0
  const done=state?.steps.filter(s=>s.status==='reported_done').length ?? 0
  const disabled=busy||!!error
  return <section className="panel recovery-panel" id="recovery" aria-label="RecoveryBridge">
    <div className="panel-head"><div><h2><ClipboardList size={18}/> RecoveryBridge</h2><p>{CHANNELS[event.event_type].label} report · {formatTime(event.occurred_at,true)} IST</p></div><span className="pill">Synthetic only</span></div>
    <div className="workspace-body">
      <p className="muted">Review the selected report and any reports in its candidate group. Keep actual evidence and reference numbers privately; no uploads or real data here.</p>
      {error&&<p className="workspace-error" role="alert">{error}</p>}
      {!state&&<button className="text-button" disabled={busy} onClick={()=>request()}>{busy?'Loading…':'Retry recovery'}</button>}
      {state&&<>
        <div className="recovery-summary"><div><strong>{retained} / {state.evidence.length}</strong><span>Material reportedly retained</span></div><div><strong>{done} / {state.steps.length}</strong><span>Steps reportedly done</span></div><div><strong>{state.candidate_incident_id?'Candidate group':'Single report'}</strong><span>Unverified scope</span></div></div>
        <div className="investigation-grid recovery-grid">
          <section className="investigation-subpanel" aria-label="Evidence register">
            <h3><FileText size={17}/> Evidence register &amp; timeline</h3>
            <p className="muted small">Reported occurrence time · IST. {state.candidate_links.length} direct candidate link(s); not proof of an attack chain.</p>
            <ol className="recovery-list">
              {state.evidence.map((e,i)=><li key={e.event_id}>
                <div className="recovery-item-head"><strong>{CHANNELS[e.channel].label} · {formatTime(e.occurred_at,true)}</strong><span className="pill">{e.relation==='selected_report'?'Selected report':'Candidate group'}</span></div>
                <p>{e.suggested_material}</p>
                <label className="recovery-select">Material status
                  <select aria-label={'Material status for '+CHANNELS[e.channel].label+' report '+(i+1)} disabled={disabled} value={e.status} onChange={ev=>update({kind:'evidence',event_id:e.event_id,status:ev.target.value})}>{Object.entries(MATERIAL).map(([k,v])=><option key={k} value={k}>{v}</option>)}</select>
                </label>
                <details className="investigation-limitations"><summary>Report metadata</summary>
                  <p className="muted small">Source: {primarySource({event_type:e.channel,source:e.source})??'Not reported'} · {humanise(e.source.entry_point)}</p>
                  <dl className="fields"><div className="field"><dt>Event ID</dt><dd>{e.event_id}</dd></div><div className="field"><dt>Captured</dt><dd>{formatTime(e.captured_at,true)}</dd></div><div className="field"><dt>Ingested</dt><dd>{formatTime(e.ingested_at,true)}</dd></div><div className="field"><dt>Provenance</dt><dd>{humanise(e.collection_method)} · Unverified</dd></div><div className="field"><dt>Requested action</dt><dd>{humanise(e.requested_action)}</dd></div><div className="field"><dt>Disclosure (type)</dt><dd>{humanise(e.disclosed_type)}</dd></div></dl>
                  <p className="muted small">{e.network.length} network observation(s), {e.indicators.length} extracted indicator(s). Full structured source metadata is in the local export.</p>
                  {e.network.map((n,i)=><p key={i} className="muted small">{n.ip}{n.port==null?' · port not reported':' · port '+n.port} · {humanise(n.role)} · {humanise(n.origin)}</p>)}
                </details>
              </li>)}
            </ol>
          </section>
          <section className="investigation-subpanel" aria-label="Recovery checklist">
            <h3>Recovery checklist</h3>
            <p className="muted small">Actions apply only to the selected report. Marking done does not verify an outcome.</p>
            <ol className="recovery-list">{state.steps.map(s=><li key={s.step_id}>
              <div className="recovery-item-head"><strong>{s.title}</strong><span className={'pill '+(s.urgency==='immediate'?'recovery-urgent':'')}>{URGENCY[s.urgency]}</span></div>
              <p>{s.instruction}</p>
              <label className="recovery-select">Progress<select aria-label={'Progress for '+s.title} disabled={disabled} value={s.status} onChange={ev=>update({kind:'step',step_id:s.step_id,status:ev.target.value})}>{Object.entries(PROGRESS).map(([k,v])=><option key={k} value={k}>{v}</option>)}</select></label>
              <small className="muted">Basis: {s.basis.map(humanise).join(' · ')}</small>
            </li>)}</ol>
          </section>
        </div>
        <details className="investigation-limitations recovery-draft"><summary>Review working incident summary</summary><pre>{state.review_draft}</pre></details>
        <details className="investigation-limitations"><summary>Evidence and recovery limitations</summary><ul>{state.limitations.map(n=><li key={n}>{n}</li>)}</ul></details>
        <div className="workspace-buttons"><button className="primary-button" disabled={disabled} onClick={()=>download(state)}><Download size={16}/> Export synthetic recovery packet</button><button className="text-button" disabled={busy} onClick={()=>request()}>Refresh recovery</button></div>
        <p className="muted small">The plain JSON export is not encrypted. Review packets are not filed complaints or forensic evidence archives.</p>
        <EncryptedRecovery packet={state} disabled={disabled}/>
      </>}
    </div>
  </section>
}
