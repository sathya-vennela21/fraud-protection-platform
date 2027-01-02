import React,{useEffect,useState} from 'react'
import {requestHeaders} from './access.js'
import {humanise} from './eventModel.js'

export default function PrivacyControls({snapshot,token,onPrivacyChange,onDeleted,disabled}) {
  const [view,setView]=useState(null)
  const [busy,setBusy]=useState(false)
  const [message,setMessage]=useState('')
  const [choice,setChoice]=useState('')
  const [confirm,setConfirm]=useState(false)
  const [deleteId,setDeleteId]=useState('')
  const [open,setOpen]=useState(false)
  const workspaceId=snapshot.workspace_id
  const policy=snapshot.privacy
  const request=async(path='',body)=>{
    const response=await fetch('/api/v1/demo/workspaces/'+workspaceId+'/privacy'+path,{
      method:body?'POST':'GET',cache:'no-store',signal:AbortSignal.timeout(10000),headers:requestHeaders(token,!!body),
      ...(body?{body:JSON.stringify(body)}:{})
    })
    if(!response.ok) throw new Error(response.status===409?'Workspace or privacy settings changed. Refresh and review again.':'Privacy request unavailable.')
    const data=await response.json()
    if(data.workspace_id!==workspaceId) throw new Error('Unexpected privacy response.')
    return data
  }
  useEffect(()=>{
    if(!open)return
    let current=true
    request().then(next=>{if(current)setView(next)}).catch(()=>{if(current){setView(null);setMessage('Privacy history unavailable. Refresh to retry.')}})
    return()=>{current=false}
  },[workspaceId,open,snapshot.revision,policy?.revision])
  const run=async(path,body)=>{
    setBusy(true);setMessage('')
    try {
      const next=await request(path,body)
      if(path==='/delete'){
        if(next.deletion!=='logical_workspace_purge')throw new Error('Unexpected deletion response.')
        onDeleted(next);return
      }
      setView(next);onPrivacyChange(next.privacy);setChoice('');setConfirm(false);setMessage('Privacy settings updated.')
    } catch(e) {setConfirm(false);setMessage(e.message||'Privacy action failed.')}
    finally{setBusy(false)}
  }
  if(!policy)return null
  const locked=busy||disabled
  return <details className="workspace-case privacy-controls" open={open} onToggle={e=>setOpen(e.currentTarget.open)}>
    <summary><strong>Workspace privacy &amp; retention</strong></summary>
    <p className="muted small">New report intake: <strong>{policy.intake_withdrawn_at?'Withdrawn':'Allowed for fictional reports'}</strong> · Retention ends <strong>{new Date(policy.expires_at).toLocaleString('en-IN',{timeZone:'Asia/Kolkata'})} IST</strong>. Expired reports are unavailable and queued for logical purge.</p>
    <div className="workspace-buttons">
      {!policy.intake_withdrawn_at&&<button className="text-button" disabled={locked} onClick={()=>{setChoice('withdraw');setConfirm(false)}}>Withdraw intake consent</button>}
      <button className="text-button" disabled={locked} onClick={()=>{setChoice('retention');setConfirm(false)}}>Shorten retention</button>
      <button className="text-button" disabled={locked} onClick={()=>{setChoice('delete');setConfirm(false);setDeleteId('')}}>Delete workspace</button>
    </div>
    {choice==='withdraw'&&<div className="investigation-subpanel">
      <p>Stop future report intake in this workspace, including pending previews. Existing fictional records remain available for review until expiry or deletion. This cannot be undone in this workspace.</p>
      <label><input type="checkbox" checked={confirm} disabled={locked} onChange={e=>setConfirm(e.target.checked)}/> Confirm withdrawal</label>
      <button className="primary-button" disabled={locked||!confirm} onClick={()=>run('/withdraw',{expected_privacy_revision:policy.revision,confirm_withdraw:true})}>Confirm intake withdrawal</button>
    </div>}
    {choice==='retention'&&<div className="investigation-subpanel">
      <p>Shorten the deadline. You cannot extend retention.</p>
      <label><input type="checkbox" checked={confirm} disabled={locked} onChange={e=>setConfirm(e.target.checked)}/> Confirm earlier deletion deadline</label>
      <div className="workspace-buttons">{[1,7].map(days=><button key={days} className="primary-button" disabled={locked||!confirm||Date.parse(policy.expires_at)<=Date.now()+days*86400000} onClick={()=>run('/retention',{expected_privacy_revision:policy.revision,days_from_now:days,confirm_shorten:true})}>{days} day{days===1?'':'s'} from now</button>)}</div>
    </div>}
    {choice==='delete'&&<div className="investigation-subpanel">
      <p><strong>Permanently delete this connected workspace?</strong> Removes {snapshot.events.length} fictional reports, investigation, alerts, recovery and audit rows from the active store. Does not erase downloads, notifications or backups.</p>
      <label className="workspace-id"><span>Type this workspace ID to confirm</span><input value={deleteId} onChange={e=>setDeleteId(e.target.value.trim())} disabled={locked} maxLength={36} placeholder={workspaceId}/></label>
      <button className="primary-button" disabled={locked||deleteId!==workspaceId} onClick={()=>run('/delete',{confirm_workspace_id:workspaceId,expected_workspace_revision:snapshot.revision,expected_privacy_revision:policy.revision,confirm_delete:true})}>Confirm permanent workspace deletion</button>
    </div>}
    {choice&&<button className="text-button" disabled={locked} onClick={()=>{setChoice('');setConfirm(false);setDeleteId('')}}>Cancel privacy action</button>}
    {message&&<p role="status">{message}</p>}
    {view&&<details><summary>Recent lifecycle audit ({view.recent_audit.length})</summary>
      <ul className="signal-list">{view.recent_audit.map((row,i)=><li key={i}><strong>{humanise(row.action)}</strong> · <small>{new Date(row.recorded_at).toLocaleString('en-IN',{timeZone:'Asia/Kolkata'})} IST</small></li>)}</ul>
    </details>}
  </details>
}
