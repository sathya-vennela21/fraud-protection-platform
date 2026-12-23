import React, {useEffect, useRef, useState} from 'react'
import {BellRing, ShieldAlert} from 'lucide-react'
import {requestHeaders} from './access.js'
import {formatTime} from './eventModel.js'

const PRIORITY={protect_now:'Protect now',verify_first:'Verify first',review:'Review'}
const RANK={protect_now:0,verify_first:1,review:2}
const pending=a=>!a.acknowledged_at&&!a.withdrawn_at

export default function AlertsPanel({workspaceId,token,workspaceRevision,assistanceRefresh,onReview}) {
  const [feed,setFeed]=useState(null)
  const [error,setError]=useState('')
  const [busy,setBusy]=useState(false)
  const sequence=useRef(0)
  const inFlight=useRef(false)
  const base='/api/v1/demo/workspaces/'+workspaceId+'/alerts'
  const request=async (alertId,revision) => {
    if(inFlight.current&&!alertId)return
    const id=++sequence.current
    inFlight.current=true
    if(alertId)setBusy(true)
    setError('')
    try{
      const response=await fetch(base+(alertId?'/'+alertId+'/acknowledge':''),{
        method:alertId?'POST':'GET',cache:'no-store',signal:AbortSignal.timeout(10000),
        headers:requestHeaders(token,!!alertId),...(alertId?{body:JSON.stringify({expected_revision:revision})}:{})
      })
      if(!response.ok)throw new Error(response.status===409?'Alert feed changed. Refresh and review again.':'Local alert feed unavailable.')
      const next=await response.json()
      if(next.mode!=='synthetic_demo'||next.workspace_id!==workspaceId||!Number.isInteger(next.revision)||!Array.isArray(next.alerts))throw new Error('Unexpected alert response.')
      if(id===sequence.current)setFeed(previous=>!previous||next.revision>=previous.revision?next:previous)
    }catch(e){if(id===sequence.current)setError(e.message||'Local alert feed unavailable.')}
    finally{if(id===sequence.current){inFlight.current=false;setBusy(false)}}
  }
  useEffect(()=>{
    inFlight.current=false
    request()
    const timer=setInterval(()=>request(),2500)
    return()=>{clearInterval(timer);sequence.current++;inFlight.current=false}
  },[base,workspaceRevision,assistanceRefresh,token])
  const alerts=feed?.alerts??[]
  const active=alerts.filter(pending).sort((a,b)=>RANK[a.priority]-RANK[b.priority]||Date.parse(b.created_at)-Date.parse(a.created_at))
  const history=alerts.filter(a=>!pending(a)).sort((a,b)=>Date.parse(b.created_at)-Date.parse(a.created_at))
  function renderAlert(a){
    const status=a.withdrawn_at?'Withdrawn after answer correction':a.acknowledged_at?'Acknowledged':'Awaiting acknowledgement'
    return <li key={a.alert_id} className="threat-alert">
      <div className="recovery-item-head"><strong>{a.title}</strong><span className={'pill '+(a.priority==='protect_now'?'recovery-urgent':'')}>{PRIORITY[a.priority]}</span></div>
      <p>{a.withdrawn_at?'Historical alert only. The answer on which it was based was corrected.':a.instruction}</p>
      <p className="muted small">{status} · {formatTime(a.created_at,true)} IST · Unverified · {a.evidence_event_ids.length} evidence report(s){a.answer_id?' · CyberCopilot answer':''}</p>
      <details className="investigation-limitations"><summary>Evidence references</summary>
        <p className="muted small">Selected report: {a.anchor_event_id}</p>
        {a.direct_related_event_ids.length>0&&<p className="muted small">Direct candidate matches: {a.direct_related_event_ids.join(', ')}</p>}
        {a.answer_id&&<p className="muted small">Answer ID: {a.answer_id}</p>}
      </details>
      <div className="workspace-buttons"><button className="text-button" onClick={()=>onReview(a.anchor_event_id)}>Review report</button>{pending(a)&&<button aria-label={'Acknowledge '+a.title} className="primary-button" disabled={busy||!!error} onClick={()=>request(a.alert_id,feed.revision)}>Acknowledge</button>}</div>
    </li>
  }
  return <section className="panel threat-alerts-panel" id="alerts" aria-label="ThreatGuard alerts">
    <div className="panel-head"><div><h2><BellRing size={18}/> ThreatGuard alerts</h2><p>Evidence-linked protective notifications · synthetic demo</p></div><span className="pill">{active.length} pending</span></div>
    <div className="workspace-body">
      {error&&<p className="workspace-error" role="alert">{error}</p>}
      {!feed?<p className="muted">Loading alert feed…</p>:<>
        {active.length?<ol className="recovery-list threat-alert-list">{active.map(renderAlert)}</ol>:<p className="muted"><ShieldAlert size={16}/> No pending alerts. This is not a safety verdict.</p>}
        {history.length>0&&<details className="investigation-limitations"><summary>Alert history ({history.length})</summary><ol className="recovery-list threat-alert-list">{history.map(renderAlert)}</ol></details>}
        <p className="muted small">Acknowledgement means you reviewed an alert, not that a threat was resolved. No automatic blocking or external action.</p>
      </>}
      <button className="text-button" disabled={busy} onClick={()=>request()}>Refresh alerts</button>
    </div>
  </section>
}
