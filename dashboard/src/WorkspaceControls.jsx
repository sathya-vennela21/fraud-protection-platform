import React, { useEffect, useState } from 'react'
import { Database, Play, RefreshCw } from 'lucide-react'
import { CHANNELS, formatTime, humanise } from './eventModel.js'

const BASE = '/api/v1/demo/workspaces'
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i

async function request(path = '', method = 'GET', body) {
  const response = await fetch(BASE + path, {
    method, cache: 'no-store', signal: AbortSignal.timeout(10000),
    ...(body ? { headers: {'Content-Type':'application/json'}, body: JSON.stringify(body) } : {}),
  })
  if (!response.ok) throw new Error(response.status === 409 ? 'Workspace changed or submission conflicts. Refresh and retry.' : 'Local backend request failed.')
  const data = await response.json()
  if (data.mode !== 'synthetic_demo' || !UUID.test(data.workspace_id) || !Number.isInteger(data.revision)
      || !Array.isArray(data.events) || !Array.isArray(data.incidents)) throw new Error('Unexpected backend response.')
  return data
}

function submission(record) {
  const { source, occurred_at, captured_at, network, context, collection_method, consent_to_store } = record
  return {submission_id:record.event_id, event:{ source, occurred_at, captured_at, network, context, collection_method, consent_to_store }}
}

export default function WorkspaceControls({ snapshot, onConnect, onRefresh, fixtures }) {
  const [id,setId] = useState('')
  const [busy,setBusy] = useState(false)
  const [error,setError] = useState('')
  const [connected,setConnected] = useState(true)
  const workspaceId = snapshot?.workspace_id
  useEffect(() => {
    if (!workspaceId) return
    let canceled = false, pending = false
    const refresh = async () => {
      if (pending) return
      pending = true
      try {
        const next = await request('/'+workspaceId)
        if (!canceled) { onRefresh(next); setConnected(true) }
      } catch {
        if (!canceled) setConnected(false)
      } finally { pending = false }
    }
    const timer = setInterval(refresh, 2500)
    return () => { canceled=true; clearInterval(timer) }
  },[workspaceId,onRefresh])
  const run = async (work) => {
    setBusy(true);setError('')
    try { await work(); setConnected(true) }
    catch (e) { setError(e.message || 'Local backend unavailable. Check setup.'); }
    finally { setBusy(false) }
  }
  const connect = next => { setId(next.workspace_id); onConnect(next) }
  return <section className="panel workspace-panel" aria-label="Local integration controls">
    <div className="panel-head"><div><h2>Connected demo workspace</h2><p>Use the same workspace ID on Android and this dashboard.</p></div><span className="pill">{snapshot ? (connected?'Local backend':'Connection interrupted') : 'Offline replay'}</span></div>
    <div className="workspace-body">
      <div className="workspace-buttons">
        <button className="primary-button" disabled={busy} onClick={()=>run(async()=>connect(await request('', 'POST')))}><Database size={15}/> New workspace</button>
        <label className="workspace-id"><span>Workspace ID</span><input aria-label="Workspace ID" value={id} onChange={e=>setId(e.target.value.trim())} disabled={busy} maxLength={36} placeholder="Paste workspace UUID"/></label>
        <button className="primary-button" disabled={busy || !UUID.test(id)} onClick={()=>run(async()=>connect(await request('/'+id)))}>Connect</button>
        {snapshot && <button className="text-button" disabled={busy} onClick={()=>{onConnect(null);setError('')}}>Return to offline replay</button>}
      </div>
      {error && <p className="workspace-error" role="alert">{error}</p>}
      {snapshot && <>
        <p className="muted small">Workspace: <code>{workspaceId}</code> · Revision {snapshot.revision}. Fictional data only. Workspace IDs are not production authentication.</p>
        <div className="workspace-buttons">
          <button className="primary-button" disabled={busy} onClick={()=>run(async()=>{
            for (const event of fixtures) {
              onRefresh(await request('/'+workspaceId+'/events','POST',submission(event)))
            }
          })}><Play size={15}/> Replay six synthetic reports</button>
          <button className="text-button" disabled={busy} onClick={()=>run(async()=>onRefresh(await request('/'+workspaceId)))}><RefreshCw size={15}/> Refresh</button>
        </div>
        <div className="workspace-incidents">
          <h3>Candidate incidents ({snapshot.incidents.length})</h3>
          {snapshot.incidents.length===0 && <p className="muted">A candidate incident appears only when direct cross-channel evidence supports a relationship.</p>}
          {snapshot.incidents.map(incident=><article className="workspace-case" key={incident.incident_id}>
            <div className="link-title"><strong>Candidate {incident.incident_id.slice(0,8)}</strong><span className="pill">{humanise(incident.status)}</span><span className="pill">{humanise(incident.priority)}</span></div>
            <p className="muted">{incident.event_ids.length} associated observations · Unverified · Updated {formatTime(incident.updated_at,true)} IST</p>
            <p>{incident.event_ids.map(eventId=>CHANNELS[snapshot.events.find(e=>e.event_id===eventId)?.event_type]?.label || 'Unknown').join(' · ')}</p>
            {incident.superseded_ids.length>0 && <p className="muted">Prior candidate groups consolidated: {incident.superseded_ids.length}</p>}
            <div className="workspace-buttons">{['reviewed','closed','candidate'].filter(status=>status!==incident.status).map(status=><button key={status} className="text-button" disabled={busy} onClick={()=>run(async()=>onRefresh(await request('/'+workspaceId+'/incidents/'+incident.incident_id,'PATCH',{status,expected_revision:snapshot.revision})))}>{status==='candidate'?'Reopen':status==='reviewed'?'Mark reviewed':'Close candidate'}</button>)}</div>
          </article>)}
        </div>
      </>}
    </div>
  </section>
}
