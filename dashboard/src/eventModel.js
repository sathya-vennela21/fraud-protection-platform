export const CHANNELS = {
  web: { label: 'Website', title: 'Website report' },
  email: { label: 'Email', title: 'Email report' },
  call: { label: 'Call', title: 'Call report' },
  sms: { label: 'SMS', title: 'SMS report' },
  notification: { label: 'Notification', title: 'Notification report' },
  transaction: { label: 'Transaction', title: 'Transaction report' },
}

export const humanise = (value) => value == null || value === '' ? 'Not reported' : String(value).replaceAll('_', ' ')

export function primarySource(event) {
  const source = event.source
  switch (event.event_type) {
    case 'web': return source.url
    case 'email': return source.sender_email
    case 'call': return source.caller_number
    case 'sms': return source.sender_id
    case 'notification': return source.package_name
    case 'transaction': return source.merchant
    default: return null
  }
}

export function formatTime(value, full = false) {
  if (!value) return 'Not reported'
  const date = new Date(value)
  if (Number.isNaN(date.valueOf())) return 'Unknown'
  return new Intl.DateTimeFormat('en-IN', {
    timeZone: 'Asia/Kolkata',
    ...(full ? { day: '2-digit', month: 'short', year: 'numeric', second: '2-digit' } : {}),
    hour: '2-digit', minute: '2-digit', hour12: false,
  }).format(date)
}

export function formatAmount(source) {
  if (!Number.isInteger(source.amount_minor) || !source.currency) return 'Not reported'
  try {
    const f = new Intl.NumberFormat('en-IN', { style: 'currency', currency: source.currency })
    const decimals = f.resolvedOptions().maximumFractionDigits
    return f.format(source.amount_minor / 10 ** decimals)
  } catch {
    return `${source.amount_minor} minor units (${source.currency})`
  }
}

export function getOverview(events) {
  const entities = new Set(events.flatMap(event => event.indicators.map(i => JSON.stringify([i.kind, i.value]))))
  const channels = new Set(events.map(event => event.event_type))
  const incidents = new Set(events.map(event => event.incident_id).filter(Boolean))
  return { total: events.length, channels: channels.size, indicators: entities.size, incidents: incidents.size }
}

export function filterEvents(events, channel = 'all', query = '', order = 'oldest') {
  const search = query.trim().toLowerCase()
  return events
    .filter(event => (channel === 'all' || event.event_type === channel)
      && (!search || [CHANNELS[event.event_type]?.label, primarySource(event), event.event_id,
        ...event.indicators.flatMap(i => [i.kind, i.value, i.role, i.provenance]),
        event.source.application, event.source.entry_point,
        event.context.claimed_organisation, event.context.requested_action,
        event.context.sanitised_summary].filter(Boolean).join(' ').toLowerCase().includes(search)))
    .sort((a, b) => (order === 'newest' ? -1 : 1) * (Date.parse(a.occurred_at) - Date.parse(b.occurred_at)))
}

export function pickSelected(events, id) {
  return events.find(event => event.event_id === id) ?? events[0] ?? null
}

export function channelCounts(events) {
  return Object.keys(CHANNELS).map(channel => ({ channel, count: events.filter(event => event.event_type === channel).length }))
}
