import React, { useMemo, useState, useRef, useCallback } from 'react'
import { ShieldCheck, LayoutDashboard, ListFilter, Search, Clock3, Globe, Phone, MessageSquare,
  Mail, CreditCard, Bell, ChevronRight, Network, Fingerprint, X, Info, Database,
  Shield, Inbox, ArrowUpRight, ChevronDown, Eye, Check, CircleDot } from 'lucide-react'
import fixtures from './data/events.json'
import WorkspaceControls from './WorkspaceControls.jsx'
import AssistancePanel from './AssistancePanel.jsx'
import AlertsPanel from './AlertsPanel.jsx'
import RecoveryPanel from './RecoveryPanel.jsx'
import Investigation from './Investigation.jsx'
import { CHANNELS, primarySource, formatTime, formatAmount, getOverview, filterEvents,
  pickSelected, channelCounts, humanise } from './eventModel.js'

const CHANNEL_ICONS = { web: Globe, email: Mail, call: Phone, sms: MessageSquare, notification: Bell, transaction: CreditCard }

function ChannelIcon({ channel, size = 19 }) {
  const Icon = CHANNEL_ICONS[channel] || Inbox
  return <span className={`channel-icon ch-${channel}`} aria-hidden="true"><Icon size={size} strokeWidth={1.8} /></span>
}
function Pill({ children, tone = 'neutral' }) { return <span className={`pill ${tone}`}>{children}</span> }
function SectionTitle({ children, icon: Icon }) {
  return <h3 className="detail-heading">{Icon && <Icon size={16} strokeWidth={1.8} aria-hidden="true" />}{children}</h3>
}
function Field({ label, children }) { return <div className="field"><dt>{label}</dt><dd>{children ?? 'Not reported'}</dd></div> }

function Sidebar({ onPrivacy, connected }) {
  return <aside className="sidebar">
    <a href="#overview" className="brand" aria-label="Fraud Protection home"><span className="brand-mark"><ShieldCheck size={26} strokeWidth={2} /></span><span><strong>Fraud Protection</strong><small>Investigation workspace</small></span></a>
    <div className="sidebar-group">
      <span className="sidebar-label">Workspace</span>
      <a className="nav-link selected" href="#overview"><LayoutDashboard size={18} /> Overview</a>
      <a className="nav-link" href="#timeline"><Clock3 size={18} /> Event timeline</a>
      <a className="nav-link" href="#investigation"><Network size={18} /> Fraud investigation</a>
      {connected&&<a className="nav-link" href="#alerts"><Bell size={18}/> ThreatGuard alerts</a>}
      {connected&&<a className="nav-link" href="#recovery"><Shield size={18}/> RecoveryBridge</a>}
      <button className="nav-link" onClick={onPrivacy}><Shield size={18} /> Data &amp; privacy</button>
    </div>
    <div className="sidebar-bottom">
      <div className="environment"><span className="live-dot" /> Local demonstration</div>
      <div className="sidebar-note">UEM schema v1.0<br />Synthetic workspace only</div>
    </div>
  </aside>
}

function Stats({events, snapshot}) {
  const overview = getOverview(events)
  const stats = [
    { label: 'Events received', value: overview.total, sub: 'Synthetic event records', icon: Inbox, tone: 'teal' },
    { label: 'Source channels', value: `${overview.channels}/6`, sub: 'All supported channels', icon: Network, tone: 'blue' },
    { label: 'Unique indicators', value: overview.indicators, sub: 'Distinct type/value pairs', icon: Fingerprint, tone: 'violet' },
    { label: 'Candidate incidents', value: snapshot?.incidents.length ?? overview.incidents, sub: 'No confirmed incidents', icon: Shield, tone: 'neutral' },
  ]
  return <section className="stats" aria-label="Summary metrics">{stats.map(({ label, value, sub, icon: Icon, tone }) =>
    <article key={label} className="stat-card"><div className="stat-top"><span>{label}</span><span className={`stat-icon ${tone}`}><Icon size={19} strokeWidth={1.8} /></span></div><strong className="stat-value">{value}</strong><p>{sub}</p></article>
  )}</section>
}

function EventDetail({ event, incident }) {
  if (!event) return <section className="panel detail-panel empty-detail"><Eye size={25}/><h2>Event details</h2><p>Select an event or reset your filters.</p></section>
  const s = event.source
  return <section className="panel detail-panel" id="event-details" aria-label="Selected event details">
    <div className="panel-head detail-head"><div><h2>Event details</h2><p>Source record · UEM {event.schema_version}</p></div><Pill><span className="neutral-dot" /> Unverified</Pill></div>
    <div className="detail-body" tabIndex={0} role="region" aria-label="Scrollable event metadata">
      <div className="detail-identity"><ChannelIcon channel={event.event_type} size={23}/><div><h3>{CHANNELS[event.event_type].title}</h3><p className="source-text">{primarySource(event) ?? 'Not reported'}</p></div></div>
      <div className="detail-segment">
        <SectionTitle icon={Clock3}>Timing</SectionTitle>
        <dl className="fields">
          <Field label="Occurred (IST)">{formatTime(event.occurred_at, true)}</Field>
          <Field label="Ingested (IST)">{formatTime(event.ingested_at, true)}</Field>
          <Field label="Captured">{formatTime(event.captured_at, true)}</Field>
          <Field label="Reported offset">{event.occurrence_offset}</Field>
        </dl>
      </div>
      <div className="detail-segment">
        <SectionTitle icon={Database}>Source &amp; context</SectionTitle>
        <dl className="fields">
          <Field label="Channel">{CHANNELS[event.event_type].label}</Field>
          <Field label="Entry point">{humanise(s.entry_point)}</Field>
          <Field label="Originating app">{s.application ?? 'Not reported'}</Field>
          <Field label="Collection">{humanise(event.collection_method)}</Field>
          {event.context.intake && <><Field label="Intake method">{humanise(event.context.intake.method)}</Field><Field label="Reported source method">{humanise(event.context.intake.source_method)}</Field><Field label="Reported client">{humanise(event.context.intake.client)}</Field><Field label="Consent scope">{humanise(event.context.intake.consent_scope)}</Field></>}
          {event.event_type === 'call' && <><Field label="Direction">{humanise(s.direction)}</Field><Field label="Duration">{s.duration_seconds == null ? 'Not reported' : `${s.duration_seconds} sec`}</Field></>}
          {event.event_type === 'email' && <><Field label="Reply-to">{s.reply_to ?? 'Not reported'}</Field><Field label="SPF / DKIM / DMARC">{[s.spf,s.dkim,s.dmarc].map(v=>v ?? 'Not reported').join(' / ')}</Field></>}
          {event.event_type === 'transaction' && <><Field label="Reported amount">{formatAmount(s)}</Field><Field label="Masked reference">{s.masked_reference ?? 'Not reported'}</Field></>}
          <Field label="Claimed organisation">{event.context.claimed_organisation ?? 'Not reported'}</Field>
          <Field label="Requested action">{humanise(event.context.requested_action)}</Field>
          <Field label="Info shared (type)">{humanise(event.context.sensitive_info_shared)}</Field>
        </dl>
        {event.context.sanitised_summary && <p className="summary-text">{event.context.sanitised_summary}</p>}
      </div>
      <div className="detail-segment">
        <SectionTitle icon={Network}>Network observations</SectionTitle>
        {event.network.length === 0 ? <p className="muted">No IP or port observation supplied.</p> :
          event.network.map((obs, i) => <div className="network-record" key={i}><div className="network-title"><span className="mono">{obs.ip}</span><Pill>{obs.port == null ? 'Port unknown' : `Port ${obs.port}`}</Pill></div><dl className="fields network-fields"><Field label="Role">{humanise(obs.role)}</Field><Field label="Protocol">{humanise(obs.protocol)}</Field><Field label="Provenance">{humanise(obs.origin)}</Field><Field label="Observed">{formatTime(obs.observed_at, true)}</Field></dl></div>)}
        <p className="muted small">An observation is not a verified attacker address.</p>
      </div>
      <div className="detail-segment">
        <SectionTitle icon={Fingerprint}>Extracted indicators ({event.indicators.length})</SectionTitle>
        {event.indicators.length ? <ul className="indicators">{event.indicators.map((indicator,i)=><li key={i}><Pill>{humanise(indicator.kind)}</Pill><div><span className="indicator-value">{indicator.value}</span><small>{humanise(indicator.provenance)} · {indicator.field_path}{indicator.role ? ` · ${humanise(indicator.role)}` : ''}</small></div></li>)}</ul> : <p className="muted">No indicators extracted.</p>}
      </div>
      <div className="detail-segment assessment"><SectionTitle icon={ShieldCheck}>Assessment</SectionTitle><dl className="fields"><Field label="Risk score">{event.risk_score == null ? 'Not assessed' : event.risk_score}</Field><Field label="Incident">{incident ? 'Candidate '+incident.incident_id.slice(0,8) : 'Not linked'}</Field></dl><p className="muted small">Raw events are unchanged; candidate links and protective guidance appear in Fraud investigation.</p></div>
      <div className="record-id"><span>Event ID</span><code>{event.event_id}</code></div>
    </div>
  </section>
}

function PrivacyDialog({ dialogRef }) {
  return <dialog ref={dialogRef} className="privacy-dialog" onClick={e=>{if(e.target===e.currentTarget) dialogRef.current.close()}}>
    <div className="dialog-title"><span className="stat-icon teal"><ShieldCheck size={23}/></span><button className="icon-button" aria-label="Close privacy information" onClick={()=>dialogRef.current.close()}><X size={21}/></button></div>
    <h2>Data &amp; privacy</h2><p>This is a local synthetic demonstration. Offline replay is read-only; a connected demo workspace stores explicitly submitted fictional reports.</p>
    <ul className="privacy-list"><li><Check size={17}/> No real OTPs, credentials or account details.</li><li><Check size={17}/> Connected mode uses only the local backend. No external enrichment or analytics.</li><li><Check size={17}/> URL origins and identifiers are displayed as text, not links.</li><li><Info size={17}/> Protected mode supports operator-issued access tokens; connected workspace retention and deletion are local demo controls. Production identity, database encryption and secure evidence storage remain pending.</li></ul>
    <button className="primary-button" onClick={()=>dialogRef.current.close()}>Got it</button>
  </dialog>
}

export default function App() {
  const [snapshot,setSnapshot] = useState(null)
  const [token,setToken] = useState('')
  const [assistanceRefresh,setAssistanceRefresh] = useState(0)
  const onAssistanceChange = useCallback(()=>setAssistanceRefresh(v=>v+1),[])
  const events = snapshot?.events ?? fixtures
  const connect = useCallback(next => { setSnapshot(next); setChannel('all'); setSearch(''); setOrder('oldest'); setSelectedId(null) },[])
  const refresh = useCallback(next => setSnapshot(current=>current?.workspace_id===next.workspace_id && next.revision>=current.revision&&(next.privacy?.revision??0)>=(current.privacy?.revision??0)?next:current),[])
  const [channel, setChannel] = useState('all')
  const [search, setSearch] = useState('')
  const [order, setOrder] = useState('oldest')
  const [selectedId, setSelectedId] = useState(events[0]?.event_id)
  const privacyRef = useRef(null)
  const filtered = useMemo(() => filterEvents(events,channel,search,order),[events,channel,search,order])
  const selectedEvent = pickSelected(filtered,selectedId)
  const selectEvent = (id) => {
    setSelectedId(id)
    if (window.matchMedia('(max-width: 980px)').matches) document.getElementById('event-details')?.scrollIntoView({block: 'start', behavior: 'smooth'})
  }
  const reset = () => { setChannel('all');setSearch('');setOrder('oldest');setSelectedId(events[0]?.event_id) }
  return <div className="app-shell">
    <Sidebar connected={!!snapshot&&!!selectedEvent} onPrivacy={()=>privacyRef.current.showModal()} />
    <main className="main" id="overview">
      <header className="topbar"><div className="breadcrumb"><span>Workspace</span><ChevronRight size={15}/><strong>Event overview</strong></div><button className="top-info" onClick={()=>privacyRef.current.showModal()}><ShieldCheck size={17}/><span>Demo data only</span></button></header>
      <div className="content">
        <div className="page-title"><div><h1>Event overview</h1><p>Review reported signals across channels and replay the investigation.</p></div><div className="date-tag"><Clock3 size={15}/> {snapshot ? "Connected demo · IST" : "20 Dec 2026 · IST"}</div></div>
        <div className="demo-notice"><Info size={18}/><div><strong>Synthetic car-rental scenario</strong><span>All events are unverified observations. No fraud verdicts or attack attribution have been made.</span></div></div>
        <WorkspaceControls snapshot={snapshot} onConnect={connect} onRefresh={refresh} fixtures={fixtures} token={token} onTokenChange={setToken} />
        <Stats events={events} snapshot={snapshot} />
        {snapshot&&<AlertsPanel key={"alerts-"+snapshot.workspace_id} workspaceId={snapshot.workspace_id} token={token} workspaceRevision={snapshot.revision} assistanceRefresh={assistanceRefresh} onReview={id=>{setChannel('all');setSearch('');setSelectedId(id);document.getElementById('timeline')?.scrollIntoView({block:'start',behavior:'smooth'})}}/>}
        <section className="panel sources-panel" aria-label="Channel distribution">
          <div className="sources-title"><div><h2>Source distribution</h2><p>Events by reporting channel</p></div><button className="text-button" onClick={reset}>View all events <ArrowUpRight size={15}/></button></div>
          <div className="channel-distribution">{channelCounts(events).map(({channel:ch,count})=><button key={ch} className={`source-tile ${channel===ch?'active':''}`} aria-pressed={channel===ch} onClick={()=>{setChannel(channel===ch?'all':ch);document.getElementById('timeline').scrollIntoView({block:'start',behavior:'smooth'})}}><ChannelIcon channel={ch} size={17}/><div className="source-tile-text"><span>{CHANNELS[ch].label}</span><strong>{count} {count===1?'event':'events'}</strong></div></button>)}</div>
        </section>
        <div className="work-area" id="timeline">
          <section className="panel timeline-panel" aria-label="Event timeline">
            <div className="panel-head"><div><h2>Event timeline</h2><p>Occurrence time · Asia/Kolkata</p></div><Pill>{filtered.length} of {events.length} events</Pill></div>
            <div className="filters">
              <label className="search-box"><Search size={17} aria-hidden="true"/><input type="search" value={search} onChange={e=>setSearch(e.target.value)} placeholder="Search sources or indicators" aria-label="Search sources or indicators"/></label>
              <div className="filter-row">
                <label className="select-box"><ListFilter size={16} aria-hidden="true"/><select aria-label="Filter by channel" value={channel} onChange={e=>setChannel(e.target.value)}><option value="all">All channels</option>{Object.entries(CHANNELS).map(([key,meta])=><option key={key} value={key}>{meta.label}</option>)}</select><ChevronDown size={15}/></label>
                <label className="select-box sort-box"><Clock3 size={16}/><select aria-label="Sort by occurrence time" value={order} onChange={e=>setOrder(e.target.value)}><option value="oldest">Oldest first</option><option value="newest">Newest first</option></select><ChevronDown size={15}/></label>
                {(search || channel!=='all' || order!=='oldest') && <button className="text-button reset" onClick={reset}>Reset</button>}
              </div>
            </div>
            <div className="list-header"><span>Time (IST)</span><span>Reported event</span><span>Indicators</span></div>
            {filtered.length ? <ol className="timeline-list">{filtered.map(event=><li key={event.event_id}><button className={`event-row ${selectedEvent?.event_id===event.event_id?'active':''}`} aria-pressed={selectedEvent?.event_id===event.event_id} onClick={()=>selectEvent(event.event_id)}><span className="event-time">{formatTime(event.occurred_at)}<small>{new Intl.DateTimeFormat('en-IN',{timeZone:'Asia/Kolkata',day:'2-digit',month:'short'}).format(new Date(event.occurred_at))}</small></span><span className="event-description"><ChannelIcon channel={event.event_type}/><span className="event-name"><strong>{CHANNELS[event.event_type].title}</strong><small>{primarySource(event) ?? 'Not reported'}</small></span></span><span className="event-count">{event.indicators.length}<ChevronRight size={16}/></span></button></li>)}</ol> :
              <div className="empty-list"><Search size={27}/><h3>No matching events</h3><p>Try a different source or clear the search.</p><button className="primary-button" onClick={reset}>Reset filters</button></div>}
            <div className="timeline-foot"><CircleDot size={14}/> Event order is based on reported time, not verified attack progression.</div>
          </section>
          <EventDetail event={selectedEvent} incident={snapshot?.incidents.find(c=>c.event_ids.includes(selectedEvent?.event_id))}/>
        </div>
        {snapshot&&selectedEvent&&<AssistancePanel key={"assist-"+snapshot.workspace_id+selectedEvent.event_id} token={token} workspaceId={snapshot.workspace_id} event={selectedEvent} onChange={onAssistanceChange}/>}
        {snapshot&&selectedEvent&&<RecoveryPanel key={"recover-"+snapshot.workspace_id+selectedEvent.event_id} token={token} workspaceId={snapshot.workspace_id} event={selectedEvent} workspaceRevision={snapshot.revision} assistanceRefresh={assistanceRefresh}/>}
        <Investigation events={events} live={!!snapshot} liveResult={snapshot?.assessment} />
        <footer className="footer"><span>Fraud Protection Platform · Local MVP</span><span>Schema v1.0 • Synthetic only</span></footer>
      </div>
    </main>
    <PrivacyDialog dialogRef={privacyRef}/>
  </div>
}
