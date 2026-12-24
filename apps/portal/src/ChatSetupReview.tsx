import {useEffect,useState} from 'react';
import {api} from './api';
import {Button,Modal,err,intervalLabel,shortPath} from './ui';
import {Icon} from './Icon';
import {channelLabel,type Draft} from './types';

export function ChatSetupReview({id,onClose,onSaved}:{id:string;onClose:()=>void;onSaved:(id:string)=>void}){
 const [draft,setDraft]=useState<Draft|null>(null),[reviewed,setReviewed]=useState(false),[busy,setBusy]=useState(false),[error,setError]=useState('');
 useEffect(()=>{let alive=true;api<Draft>('setup_review',{draft_id:id}).then(d=>{if(alive)setDraft(d)}).catch(e=>{if(alive)setError(err(e))});return()=>{alive=false}},[id]);
 async function save(){if(!draft||!reviewed||busy)return;setBusy(true);setError('');try{const r=await api<{project:{id:string}}>('setup_confirm',{draft_id:draft.draftId,confirmation:'CONFIGURE '+draft.draftId.slice(0,12)});onSaved(r.project.id)}catch(e){setError(err(e))}finally{setBusy(false)}}
 const d=draft?.draft;
 return <Modal title="Confirm BranchMint setup" subtitle="Your chat prepared this. Review it here, then save once." onClose={onClose} footer={<><Button onClick={onClose} disabled={busy}>Cancel</Button><Button kind="primary" icon="check" onClick={save} disabled={!d||!reviewed||busy}>{busy?'Saving…':'Confirm & continue'}</Button></>}>
 {error&&<div className="notice error" role="alert"><Icon name="alert"/>{error}</div>}
 {!d&&!error&&<p>Loading your configuration…</p>}
 {d&&<div className="form-stack"><div className="review-card"><Icon name="shield" size={28}/><h3>{d.input.name}</h3><dl><dt>Repository</dt><dd>{shortPath(d.input.repo)}</dd><dt>Branch</dt><dd>{d.inspection.selectedBranch}</dd><dt>Commit</dt><dd>{d.inspection.commit?.slice(0,12)}</dd><dt>Checks</dt><dd>{d.automaticCheck?intervalLabel(d.intervalHours):'Manual'}</dd><dt>Registry</dt><dd>{d.input.publicNpm?'Eligible public npm packages only':'Offline inspection'}</dd><dt>Notifications</dt><dd>{d.input.notifications?.settings.enabled?'Enabled preferences only':'Disabled'}</dd></dl></div>
 {!!d.input.allowedScopes.length&&d.input.publicNpm&&<div className="review-card"><h3>Explicit public lookup consent</h3><p>{d.input.allowedScopes.join(', ')}</p><small>Only confirm packages you know are public.</small></div>}
 {!!d.input.notifications?.settings.recipients?.length&&<div className="review-card"><h3>Notification recipients</h3>{d.input.notifications.settings.recipients.map((p,i)=><p key={i}>{channelLabel(p.channel)} · {p.destination} · {p.role}</p>)}</div>}
 {d.inspection.ecosystem!=='npm'&&<div className="notice warning">{d.inspection.ecosystem==='pnpm'?'pnpm v9 supports read-only update reports; automated package upgrades remain disabled.':'Detected '+d.inspection.ecosystem+'. Complete resolution is not guaranteed.'} Incomplete reports never trigger update emails.</div>}
 <label className="checkbox-label"><input type="checkbox" checked={reviewed} onChange={e=>setReviewed(e.target.checked)}/> I reviewed the exact repository, branch and recipient settings.</label>
 <small className="subtle">No packages are installed, no repository files are changed, and no message is sent when you save.</small></div>}
 </Modal>
}
