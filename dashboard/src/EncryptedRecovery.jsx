import React,{useRef,useState} from 'react'
import {encryptPacket,decryptPacket} from './privacyCrypto.js'

function download(value,name) {
  const url=URL.createObjectURL(new Blob([JSON.stringify(value,null,2)+'\n'],{type:'application/json'}))
  const link=document.createElement('a')
  link.href=url;link.download=name
  document.body.appendChild(link);link.click();link.remove()
  setTimeout(()=>URL.revokeObjectURL(url),1000)
}

export default function EncryptedRecovery({packet,disabled}) {
  const [password,setPassword]=useState('')
  const [repeat,setRepeat]=useState('')
  const [file,setFile]=useState(null)
  const [doing,setDoing]=useState(false)
  const [status,setStatus]=useState('')
  const input=useRef(null)
  const valid=password.length>=16&&password.length<=256
  const perform=async(decrypt)=>{
    setDoing(true);setStatus('')
    try {
      if(decrypt) {
        if(!file||file.size>1500000) throw new Error('Invalid file')
        const value=await decryptPacket(JSON.parse(await file.text()),password)
        download(value,'synthetic-recovery-decrypted.json')
        setStatus('Decrypted JSON downloaded. Keep it private.')
      } else {
        if(!valid||password!==repeat||disabled) throw new Error('Invalid passphrase')
        download(await encryptPacket(packet,password),'synthetic-recovery-encrypted.json')
        setStatus('Encrypted packet downloaded. Keep the passphrase separately.')
      }
    } catch {
      setStatus(decrypt?'Could not decrypt. Check the passphrase and file.':'Could not encrypt the packet. Check the passphrase and browser support.')
    } finally {
      setPassword('');setRepeat('');setFile(null);if(input.current)input.current.value=''
      setDoing(false)
    }
  }
  return <details className="investigation-limitations encrypted-recovery">
    <summary>Encrypted recovery export / local decrypt</summary>
    <p className="muted small">Encrypt a fictional packet with a unique, strong passphrase. Encryption and decryption happen in this browser; the passphrase and file are not sent to the server. Downloaded files are not erased by workspace deletion.</p>
    <label className="workspace-id"><span>Export passphrase (16+ characters)</span><input type="password" autoComplete="new-password" value={password} onChange={e=>setPassword(e.target.value)} maxLength={256} disabled={doing}/></label>
    {!file&&<label className="workspace-id"><span>Repeat passphrase</span><input type="password" autoComplete="new-password" value={repeat} onChange={e=>setRepeat(e.target.value)} maxLength={256} disabled={doing}/></label>}
    <div className="workspace-buttons"><button className="primary-button" disabled={doing||disabled||!valid||password!==repeat||!!file} onClick={()=>perform(false)}>Download encrypted packet</button></div>
    <label className="workspace-id"><span>Open encrypted packet locally</span><input ref={input} type="file" accept="application/json,.json" disabled={doing} onChange={e=>{setFile(e.target.files?.[0]||null);setRepeat('');setStatus('')}}/></label>
    <button className="text-button" disabled={doing||!valid||!file} onClick={()=>perform(true)}>Decrypt and download JSON</button>
    {status&&<p role="status" className="muted small">{status}</p>}
  </details>
}
