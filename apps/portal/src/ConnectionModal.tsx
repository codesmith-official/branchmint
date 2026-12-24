import {useState} from 'react';
import {api} from './api';
import {Button,Field,Modal,err} from './ui';

type Connection={channel:string;destination:string;role:string;reference?:string;connected:boolean};
export function ConnectionModal({projectId,connection,onClose,onSaved}:{projectId:string;connection:Connection;onClose:()=>void;onSaved:()=>void}){
 const email=connection.channel==='email',gmail=/@gmail\.com$/i.test(connection.destination);
 const [host,setHost]=useState(gmail?'smtp.gmail.com':''),[port,setPort]=useState(587),[user,setUser]=useState(email?connection.destination:''),[from,setFrom]=useState(email?connection.destination:''),[secret,setSecret]=useState(''),[consent,setConsent]=useState(false),[busy,setBusy]=useState(false),[error,setError]=useState('');
 const valid=!!connection.reference&&!!secret&&(!email||!!host&&!!user&&!!from)&&consent;
 async function save(){if(!valid||busy)return;setBusy(true);setError('');try{await api('connection_save',{project_id:projectId,reference:connection.reference,secret:email?JSON.stringify({host,port,user,password:secret,from}):secret,confirmation:'SAVE CONNECTION '+connection.reference});setSecret('');onSaved()}catch(e){setSecret('');setError(err(e))}finally{setBusy(false)}}
 return <Modal title={email?'Connect email':'Connect notification provider'} subtitle="Credentials stay in your computer’s credential vault." onClose={onClose} footer={<><Button onClick={onClose} disabled={busy}>Cancel</Button><Button kind="primary" icon="check" disabled={!valid||busy} onClick={save}>{busy?'Connecting…':'Save connection'}</Button></>}>
 <div className="form-stack"><div className="review-card"><b>Recipient</b><p>{connection.destination}</p></div>{error&&<div className="notice error" role="alert">{error}</div>}
 {email?<><Field label="SMTP server"><input value={host} onChange={e=>setHost(e.target.value)} placeholder="smtp.example.com"/></Field><Field label="Secure port"><select value={port} onChange={e=>setPort(Number(e.target.value))}><option value={587}>587 · STARTTLS</option><option value={465}>465 · TLS</option></select></Field><Field label="Sender email / username"><input value={user} onChange={e=>setUser(e.target.value)} autoComplete="off"/></Field><Field label="From address"><input value={from} type="email" onChange={e=>setFrom(e.target.value)}/></Field><Field label="SMTP password or app password" hint="Use your email provider’s SMTP credential, not your normal login if an app password is required."><input type="password" autoComplete="new-password" value={secret} onChange={e=>setSecret(e.target.value)}/></Field></>:<Field label="Provider token or webhook credential" hint="Use the provider's required secret format."><input type="password" autoComplete="new-password" value={secret} onChange={e=>setSecret(e.target.value)}/></Field>}
 <label className="checkbox-label"><input type="checkbox" checked={consent} onChange={e=>setConsent(e.target.checked)}/> Save this connection for the displayed recipient.</label><small className="subtle">Saving does not enable automatic delivery, test SMTP authentication, or send an email.</small></div>
 </Modal>
}
