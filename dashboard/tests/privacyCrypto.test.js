import test from 'node:test'
import assert from 'node:assert/strict'
import {encryptPacket,decryptPacket} from '../src/privacyCrypto.js'
const packet={mode:'synthetic_demo',anchor_event_id:'fictional-anchor',evidence:[{sender:'DEMO'}],steps:[]}
const password='fictional demo strong passphrase for tests'
test('encrypted export round trip, random salt/nonce, and no clear identifiers',async()=>{
  const first=await encryptPacket(packet,password),second=await encryptPacket(packet,password)
  assert.notEqual(first.salt,second.salt)
  assert.notEqual(first.iv,second.iv)
  assert.notEqual(first.ciphertext,second.ciphertext)
  assert.ok(!JSON.stringify(first).includes('fictional-anchor'))
  assert.ok(!JSON.stringify(first).includes(password))
  assert.deepEqual(await decryptPacket(first,password),packet)
  await assert.rejects(decryptPacket(first,'a different passphrase for tests'))
  const modified={...first,ciphertext:(first.ciphertext[0]==='A'?'B':'A')+first.ciphertext.slice(1)}
  await assert.rejects(decryptPacket(modified,password))
  await assert.rejects(decryptPacket({...first,iterations:1},password))
  await assert.rejects(encryptPacket(packet,'short'))
})
