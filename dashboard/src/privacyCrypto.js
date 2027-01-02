/** Local encrypted recovery export. No network, storage, or password logging. */
const VERSION = 'fraud-recovery-encrypted-v1'
const ITERATIONS = 600000
const MAX_BYTES = 1024 * 1024
const encoder = new TextEncoder()
const decoder = new TextDecoder('utf-8', {fatal:true})
const additionalData = encoder.encode(VERSION)

function encode64(bytes) {
  let text=''
  for(let i=0;i<bytes.length;i+=8192) text+=String.fromCharCode(...bytes.subarray(i,i+8192))
  return btoa(text)
}
function decode64(text,maxLength) {
  if(typeof text!=='string'||text.length>Math.ceil(maxLength/3)*4||!(/^[A-Za-z0-9+/]*={0,2}$/.test(text))) throw new Error('Invalid encrypted packet')
  const bytes=Uint8Array.from(atob(text),c=>c.charCodeAt(0))
  if(bytes.length>maxLength||encode64(bytes)!==text) throw new Error('Invalid encrypted packet')
  return bytes
}
function requirePassphrase(value) {
  if(typeof value!=='string'||value.length<16||value.length>256) throw new Error('Use a passphrase of 16–256 characters')
}
async function keyFor(passphrase,salt,usage) {
  requirePassphrase(passphrase)
  const material=await crypto.subtle.importKey('raw',encoder.encode(passphrase),'PBKDF2',false,['deriveKey'])
  return crypto.subtle.deriveKey({name:'PBKDF2',salt,iterations:ITERATIONS,hash:'SHA-256'},
    material,{name:'AES-GCM',length:256},false,[usage])
}
export async function encryptPacket(packet,passphrase) {
  if(packet?.mode!=='synthetic_demo') throw new Error('Only synthetic recovery packets')
  const clear=encoder.encode(JSON.stringify(packet))
  if(clear.length>MAX_BYTES-16) throw new Error('Packet exceeds local export limit')
  const salt=crypto.getRandomValues(new Uint8Array(16))
  const iv=crypto.getRandomValues(new Uint8Array(12))
  const key=await keyFor(passphrase,salt,'encrypt')
  const ciphertext=new Uint8Array(await crypto.subtle.encrypt({name:'AES-GCM',iv,additionalData,tagLength:128},key,clear))
  return {format:VERSION,kdf:'PBKDF2-SHA256',iterations:ITERATIONS,cipher:'AES-256-GCM',
    salt:encode64(salt),iv:encode64(iv),ciphertext:encode64(ciphertext)}
}
export async function decryptPacket(envelope,passphrase) {
  if(!envelope||typeof envelope!=='object'||Array.isArray(envelope)||
     Object.keys(envelope).sort().join(',')!=='cipher,ciphertext,format,iterations,iv,kdf,salt'||
     envelope.format!==VERSION||envelope.kdf!=='PBKDF2-SHA256'||envelope.iterations!==ITERATIONS||
     envelope.cipher!=='AES-256-GCM') throw new Error('Unsupported encrypted packet')
  const salt=decode64(envelope.salt,16),iv=decode64(envelope.iv,12),ciphertext=decode64(envelope.ciphertext,MAX_BYTES)
  if(salt.length!==16||iv.length!==12||ciphertext.length<16) throw new Error('Invalid encrypted packet')
  const key=await keyFor(passphrase,salt,'decrypt')
  const clear=await crypto.subtle.decrypt({name:'AES-GCM',iv,additionalData,tagLength:128},key,ciphertext)
  const packet=JSON.parse(decoder.decode(clear))
  if(packet?.mode!=='synthetic_demo'||!Array.isArray(packet.evidence)||!Array.isArray(packet.steps)) throw new Error('Unsupported recovery packet')
  return packet
}
