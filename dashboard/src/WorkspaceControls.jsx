import React, { useEffect, useRef, useState } from 'react'
import { Database, Play, RefreshCw } from 'lucide-react'
import { CHANNELS, formatTime, humanise } from './eventModel.js'
import { requestHeaders, validAccessToken } from './access.js'
import ReviewedIntake from './ReviewedIntake.jsx'
import PrivacyControls from './PrivacyControls.jsx'

const BASE = '/api/v1/demo/workspaces'
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i

async function request(token, path = '', method = 'GET', body) {
  const response = await fetch(BASE + path, {
    method, cache: 'no-store', signal: AbortSignal.timeout(10000),
    headers: requestHeaders(token, !!body),
    ...(body ? {body: JSON.stringify(body)} : {}),
  })
  if (!response.ok) {
    const error=new Error(response.status===410?'Workspace retention expired.':response.status===401?'Protected workspace requires a valid access token.':response.status===409?'Workspace changed or submission conflicts. Refresh and retry.':'Local backend request failed.')
    error.status=response.status;throw error
  }
  const data = await response.json()
  if (data.mode !== 'synthetic_demo' || !UUID.test(data.workspace_id) || !Number.isInteger(data.revision)
      || !Array.isArray(data.events) || !Array.isArray(data.incidents)) throw new Error('Unexpected backend response.')
  return data
}

function submission(record) {
  const { source, occurred_at, captured_at, network, context, collection_method, consent_to_store } = record
  return {submission_id:record.event_id, event:{ source, occurred_at, captured_at, network, context, collection_method, consent_to_store }}
}

export default function WorkspaceControls({ snapshot, onConnect, onRefresh, fixtures, token, onTokenChange }) {
  const [id,setId] = useState('')
  const [busy,setBusy] = useState(false)
  const [error,setError] = useState('')
  const [receipt,setReceipt] = useState('')
  const retired=useRef(null)
  const [connected,setConnected] = useState(true)
  const [config,setConfig] = useState(null)
  const [configError,setConfigError] = useState(false)
  const loadConfig = async () => {
    try {
      const response = await fetch('/api/v1/demo/config',{cache:'no-store',signal:AbortSignal.timeout(5000)})
      if (!response.ok) throw new Error()
      const data=await response.json()
      if (!['local','protected'].includes(data.mode) || data.token_required !== (data.mode==='protected')) throw new Error()
      setConfig(data);setConfigError(false)
    } catch {setConfig(null);setConfigError(true)}
  }
  useEffect(()=>{loadConfig()},[])
  const protectedMode=config?.mode==='protected'
  const canConnect=!!config && (!protectedMode || validAccessToken(token))
  const workspaceId = snapshot?.workspace_id
  const expiry=snapshot?.privacy?.expires_at
  useEffect(() => {
    if (!workspaceId) return
    let canceled = false, pending = false
    const refresh = async () => {
      if (pending||retired.current===workspaceId) return
      if(expiry&&Date.parse(expiry)<=Date.now()){
        retired.current=workspaceId;onConnect(null);onTokenChange('');setId('');setError('Workspace retention expired. Its local view has been cleared.');return
      }
      pending = true
      try {
        const next = await request(token,'/'+workspaceId)
        if (!canceled&&retired.current!==workspaceId) { onRefresh(next); setConnected(true) }
      } catch (e) {
        if (!canceled&&retired.current!==workspaceId) {
          if ([401,404,410].includes(e.status)) {retired.current=workspaceId;onConnect(null);onTokenChange('');setId('');setReceipt('');setError('Connected workspace is no longer available. Its local view has been cleared.')}
          else setConnected(false)
        }
      } finally { pending = false }
    }
    const timer = setInterval(refresh, 2500)
    return () => { canceled=true; clearInterval(timer) }
  },[workspaceId,expiry,onRefresh,token,onConnect,onTokenChange])
  const run = async (work) => {
    setBusy(true);setError('')
    try { await work(); setConnected(true) }
    catch (e) { setError(e.message || 'Local backend unavailable. Check setup.'); }
    finally { setBusy(false) }
  }
  const connect = next => { retired.current=null;setId(next.workspace_id);setReceipt('');onConnect(next) }
  const intakeDisabled=busy||!!snapshot?.privacy?.intake_withdrawn_at
  return <section className="panel workspace-panel" aria-label="Local integration controls">
    <div className="panel-head"><div><h2>Connected demo workspace</h2><p>Use the same workspace ID on Android and this dashboard.</p></div><span className="pill">{snapshot ? (connected?'Local backend':'Connection interrupted') : 'Offline replay'}</span></div>
    <div className="workspace-body">
      {config&&<p className="muted small">{protectedMode?'Protected mode · PostgreSQL · access token required':'Local mode · SQLite · synthetic reports only'}</p>}
      {configError&&<p className="muted small">Backend configuration unavailable. <button className="text-button" type="button" onClick={loadConfig}>Retry backend connection</button></p>}
      {protectedMode&&<label className="workspace-id"><span>Demo access token</span><input type="password" autoComplete="off" aria-label="Demo access token" value={token} onChange={e=>onTokenChange(e.target.value.trim())} disabled={busy||!!snapshot} maxLength={128} placeholder="Operator-issued token"/></label>}
      <div className="workspace-buttons">
        <button className="primary-button" disabled={busy||!canConnect} onClick={()=>run(async()=>connect(await request(token,'', 'POST')))}><Database size={15}/> New workspace</button>
        <label className="workspace-id"><span>Workspace ID</span><input aria-label="Workspace ID" value={id} onChange={e=>setId(e.target.value.trim())} disabled={busy} maxLength={36} placeholder="Paste workspace UUID"/></label>
        <button className="primary-button" disabled={busy || !canConnect || !UUID.test(id)} onClick={()=>run(async()=>connect(await request(token,'/'+id)))}>Connect</button>
        {snapshot && <button className="text-button" disabled={busy} onClick={()=>{onConnect(null);onTokenChange('');setError('')}}>Return to offline replay</button>}
      </div>
      {error && <p className="workspace-error" role="alert">{error}</p>}
      {receipt&&<p role="status">{receipt}</p>}
      {snapshot && <>
        <p className="muted small">Workspace: <code>{workspaceId}</code> · Revision {snapshot.revision}. Fictional data only. {protectedMode?'Access is scoped to the token owner.':'Workspace IDs are not authentication.'}</p>
        <div className="workspace-buttons">
          <button className="primary-button" disabled={intakeDisabled} onClick={()=>run(async()=>{
            for (const event of fixtures) {
              onRefresh(await request(token,'/'+workspaceId+'/events','POST',submission(event)))
            }
          })}><Play size={15}/> Replay six synthetic reports</button>
          <button className="text-button" disabled={busy} onClick={()=>run(async()=>onRefresh(await request(token,'/'+workspaceId)))}><RefreshCw size={15}/> Refresh</button>
        </div>
        <ReviewedIntake key={workspaceId} workspaceId={workspaceId} token={token} fixtures={fixtures} onRefresh={onRefresh} disabled={intakeDisabled}/>
        <PrivacyControls key={"privacy-"+workspaceId} snapshot={snapshot} token={token} disabled={busy} onPrivacyChange={privacy=>onRefresh({...snapshot,privacy})} onDeleted={r=>{retired.current=workspaceId;onConnect(null);onTokenChange('');setId('');setError('');setReceipt('Workspace deleted · '+r.report_count+' fictional reports removed from active storage.')}}/>
        <div className="workspace-incidents">
          <h3>Candidate incidents ({snapshot.incidents.length})</h3>
          {snapshot.incidents.length===0 && <p className="muted">A candidate incident appears only when direct cross-channel evidence supports a relationship.</p>}
          {snapshot.incidents.map(incident=><article className="workspace-case" key={incident.incident_id}>
            <div className="link-title"><strong>Candidate {incident.incident_id.slice(0,8)}</strong><span className="pill">{humanise(incident.status)}</span><span className="pill">{humanise(incident.priority)}</span></div>
            <p className="muted">{incident.event_ids.length} associated observations · Unverified · Updated {formatTime(incident.updated_at,true)} IST</p>
            <p>{incident.event_ids.map(eventId=>CHANNELS[snapshot.events.find(e=>e.event_id===eventId)?.event_type]?.label || 'Unknown').join(' · ')}</p>
            {incident.superseded_ids.length>0 && <p className="muted">Prior candidate groups consolidated: {incident.superseded_ids.length}</p>}
            <div className="workspace-buttons">{['reviewed','closed','candidate'].filter(status=>status!==incident.status).map(status=><button key={status} className="text-button" disabled={busy} onClick={()=>run(async()=>onRefresh(await request(token,'/'+workspaceId+'/incidents/'+incident.incident_id,'PATCH',{status,expected_revision:snapshot.revision})))}>{status==='candidate'?'Reopen':status==='reviewed'?'Mark reviewed':'Close candidate'}</button>)}</div>
          </article>)}
        </div>
      </>}
    </div>
  </section>
}
