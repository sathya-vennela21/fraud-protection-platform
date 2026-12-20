import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { CHANNELS, filterEvents, getOverview, pickSelected, formatTime, formatAmount, primarySource } from '../src/eventModel.js'
const events = JSON.parse(readFileSync(new URL('../src/data/events.json',import.meta.url),'utf8'))

test('six fictional, unverified UEM records with no invented verdicts',()=>{
  assert.equal(events.length,6)
  assert.equal(new Set(events.map(e=>e.event_id)).size,6)
  for(const e of events) {
    assert.equal(e.schema_version,'1.0')
    assert.equal(e.collection_method,'synthetic_fixture')
    assert.equal(e.verification_status,'unverified')
    assert.equal(e.risk_score,null)
    assert.equal(e.incident_id,null)
    assert.deepEqual(e.related_event_ids,[])
    assert.equal(e.source.channel,e.event_type)
    assert.ok(CHANNELS[e.event_type])
    assert.ok(primarySource(e))
  }
})

test('overview counts only distinct type/value pairs and actual linked incident IDs',()=>{
  const metrics=getOverview(events)
  assert.equal(metrics.total,6)
  assert.equal(metrics.channels,6)
  assert.equal(metrics.incidents,0)
  assert.equal(metrics.indicators,new Set(events.flatMap(e=>e.indicators.map(i=>JSON.stringify([i.kind,i.value])))).size)
  assert.ok(metrics.indicators < events.flatMap(e=>e.indicators).length)
})

test('timeline sorted by reported occurrence, not ingestion order',()=>{
  const oldest=filterEvents([...events].reverse())
  assert.equal(oldest[0].event_type,'web')
  const newest=filterEvents(events,'all','','newest')
  assert.equal(newest[0].event_type,'transaction')
  assert.equal( oldest.at(-1).event_id, newest[0].event_id)
})

test('channel and indicator search combine correctly',()=>{
  assert.equal(filterEvents(events,'sms').length,1)
  assert.equal(filterEvents(events,'all','RENTAL.EXAMPLE').length,4)
  assert.equal(filterEvents(events,'call','rental.example').length,0)
  assert.equal(filterEvents(events,'sms','+12025550101').length,1)
  assert.equal(filterEvents(events,'all','impossible indicator').length,0)
})

test('selected event remains if visible or falls back safely',()=>{
  assert.equal(pickSelected(events,events[2].event_id).event_id,events[2].event_id)
  assert.equal(pickSelected(filterEvents(events,'sms'),events[0].event_id).event_type,'sms')
  assert.equal(pickSelected([],events[0].event_id),null)
})

test('reported time and masked financial context display without claiming a verdict',()=>{
  assert.equal(formatTime(events[0].occurred_at),'10:00')
  assert.equal(formatTime(null),'Not reported')
  const source=events.find(e=>e.event_type==='transaction').source
  assert.match(formatAmount(source),/1,500\.00/)
  assert.equal(source.masked_reference,'****1234')
  assert.equal(formatAmount({amount_minor:null,currency:null}),'Not reported')
})
