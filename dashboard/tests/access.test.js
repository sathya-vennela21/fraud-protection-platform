import test from 'node:test'
import assert from 'node:assert/strict'
import {requestHeaders,validAccessToken} from '../src/access.js'
test('token format and bearer headers; no credential in local request',()=>{
  const token='A'.repeat(43)
  assert.equal(validAccessToken(token),true)
  assert.equal(validAccessToken('bad'),false)
  assert.equal(validAccessToken(token+'\r\n'),false)
  assert.deepEqual(requestHeaders('',true),{'Content-Type':'application/json'})
  assert.deepEqual(requestHeaders(token),{'Authorization':'Bearer '+token})
  assert.deepEqual(requestHeaders(token,true),{'Content-Type':'application/json','Authorization':'Bearer '+token})
})
