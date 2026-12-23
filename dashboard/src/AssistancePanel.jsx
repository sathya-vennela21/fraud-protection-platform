import React, { useEffect, useRef, useState } from 'react'
import {requestHeaders} from './access.js'
import { MessageSquare, ShieldAlert } from 'lucide-react'
import { CHANNELS, formatTime, humanise } from './eventModel.js'

const CHOICES = {yes:'Yes', no:'No', unsure:'Not sure'}
const QUESTIONS = {sensitive_shared:'Sensitive details shared',unrecognized_payment:'Unrecognized payment',ongoing_contact:'Ongoing interaction',provider_contacted:'Provider contacted'}
const PRIORITIES = {protect_now:'Protect the affected account now',verify_first:'Verify before continuing',review:'Review the evidence',insufficient_evidence:'Insufficient evidence'}

export default function AssistancePanel({workspaceId,event,onChange,token}) {
  const [state,setState] = useState(null)
  const [busy,setBusy] = useState(false)
  const [error,setError] = useState('')
  const retry = useRef(null)
  const base = '/api/v1/demo/workspaces/'+workspaceId+'/assistance/'+event.event_id
  const sequence = useRef(0)
  const load = async (method='GET',body) => {
    const current = ++sequence.current
    setBusy(true);setError('')
    try {
      const response = await fetch(base+(body?'/answers':''), {
        method, cache:'no-store',signal:AbortSignal.timeout(10000),
        headers:requestHeaders(token,!!body),
        ...(body ? {body:JSON.stringify(body)} : {})
      })
      if (!response.ok) {
        throw new Error(response.status===409?'An answer changed. Refresh and try again.':'Local assistance unavailable. Please retry.')
      }
      const data = await response.json()
      if (data.mode!=='synthetic_demo'||data.event_id!==event.event_id||data.workspace_id!==workspaceId||!Number.isInteger(data.revision)) throw new Error('Unexpected response.')
      if (current===sequence.current) {
        setState(data);retry.current=null
        if (method==='POST') onChange?.()
      }
    } catch (e) {
      if (current===sequence.current) setError(e.message || 'Local assistance unavailable.')
    } finally { if (current===sequence.current) setBusy(false) }
  }
  useEffect(()=>{ load();return()=>{sequence.current++} },[base])
  const answer = (question_id,choice) => {
    if (!state || busy) return
    const previous = retry.current
    const body = previous?.question_id===question_id && previous.choice===choice && previous.expected_revision===state.revision
      ? previous : {answer_id:crypto.randomUUID(),question_id,choice,expected_revision:state.revision}
    retry.current=body
    load('POST',body)
  }
  return <section className="panel assistance-panel" id="assistance" aria-label="Interactive fraud assistance">
    <div className="panel-head"><div><h2><MessageSquare size={18}/> CyberCopilot assistance</h2><p>{CHANNELS[event.event_type].label} report · {formatTime(event.occurred_at,true)} IST</p></div><span className="pill">Rule-based · Demo</span></div>
    <div className="workspace-body">
      <p className="muted">Answer only about this fictional report. Do not enter OTPs, card numbers, passwords or actual personal information.</p>
      {error&&<p role="alert" className="workspace-error">{error}</p>}
      {!state&&<button className="text-button" disabled={busy} onClick={()=>load()}>{busy?'Loading…':'Retry assistance'}</button>}
      {state&&<>
        <div className={`investigation-status ${state.priority}`} aria-live="polite"><ShieldAlert size={23}/><div><strong>{PRIORITIES[state.priority]}</strong><p>{humanise(state.stage)} · Unverified</p></div></div>
        <div className="investigation-grid">
          <section className="investigation-subpanel" aria-label="Current assistance question">
            <h3>{state.question?'Question':'Questions completed'}</h3>
            {state.question ? <><p className="assistance-question">{state.question.prompt}</p><div className="workspace-buttons">{state.question.choices.map(choice=><button key={choice} className="primary-button" disabled={busy} onClick={()=>answer(state.question.question_id,choice)}>{CHOICES[choice]}</button>)}</div></> : <p className="muted">Review the guidance. You can correct an earlier answer below.</p>}
            {state.answers.length>0&&<details className="investigation-limitations"><summary>Review or correct earlier answers</summary>{state.answers.map(a=><div className="assistance-answer" key={a.question_id}><strong>{QUESTIONS[a.question_id]}: {CHOICES[a.choice]}</strong><div className="workspace-buttons">{Object.keys(CHOICES).filter(c=>c!==a.choice).map(c=><button key={c} className="text-button" disabled={busy} onClick={()=>answer(a.question_id,c)}>Change to {CHOICES[c]}</button>)}</div></div>)}</details>}
          </section>
          <section className="investigation-subpanel" aria-label="Adaptive protective recommendations">
            <h3><ShieldAlert size={17}/> ThreatGuard protective actions</h3>
            <ol className="action-list">{state.actions.map(action=><li key={action.code}><p>{action.instruction}</p><small>Basis: {action.basis.map(x=>x.replaceAll('_',' ')).join(' · ')}</small></li>)}</ol>
            {state.recovery_review_recommended&&<p className="unlinked-notice">Recovery review recommended — reported unfamiliar payment. No complaint has been submitted.</p>}
          </section>
        </div>
        <details className="investigation-limitations"><summary>Evidence and limitations</summary><ul>{state.observations.map(note=><li key={note}>{note}</li>)}</ul><p>Only the selected report is assessed. No bank contact, payment blocking or external action is performed.</p></details>
        <button className="text-button" disabled={busy} onClick={()=>load()}>Refresh answers</button>
      </>}
    </div>
  </section>
}
