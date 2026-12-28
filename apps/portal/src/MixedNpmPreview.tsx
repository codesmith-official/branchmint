import {useEffect,useRef,useState} from 'react';
import {api} from './api';
import {Button} from './ui';

type Candidate={id:string;name:string;from:string;target:string};
type Draft={draftId:string;changes:Candidate[];note:string};
type Review={intentId:string;confirmation:string;changes:Candidate[];note:string};
type Diagnostic={path:string;reason:string};
type Scope={projectId:string;branch:string;scanId:string};
function valid(v:unknown):v is Candidate[]{
 return Array.isArray(v)&&v.length<=100&&v.every(r=>r&&typeof r.id==='string'&&typeof r.name==='string'&&typeof r.from==='string'&&typeof r.target==='string');
}
export function MixedNpmPreview({scope,enabled,reportRows}:{scope:Scope;enabled:boolean;reportRows:Candidate[]}){
 const [rows,setRows]=useState<Candidate[]|null>(null),[selected,setSelected]=useState<string[]>([]),[busy,setBusy]=useState(false),[diagnostic,setDiagnostic]=useState<{blocked:Diagnostic[];blockedTotal:number}|null>(null),[draft,setDraft]=useState<Draft|null>(null),[review,setReview]=useState<Review|null>(null),[error,setError]=useState(''),[exported,setExported]=useState('');
 const active=useRef(true),op=useRef(0);
 useEffect(()=>{active.current=true;return()=>{active.current=false;op.current++}},[]);
 const fields={project_id:scope.projectId,branch:scope.branch,scan_id:scope.scanId};
 async function inspect(){
  if(!enabled||busy)return;
  const n=++op.current;setBusy(true);setError('');setDraft(null);setExported('');setReview(null);setSelected([]);setRows(null);setDiagnostic(null);
  try{const v=await api<{rows:string[];blocked:Diagnostic[];blockedTotal:number}>('mixed_npm_rows',fields);if(!v||!Array.isArray(v.rows)||v.rows.length>1000||v.rows.some(id=>typeof id!=='string'||!reportRows.some(r=>r.id===id))||!Array.isArray(v.blocked)||v.blocked.length>100||!Number.isSafeInteger(v.blockedTotal)||v.blockedTotal<v.blocked.length||v.blocked.some(b=>!b||typeof b.path!=='string'||typeof b.reason!=='string'))throw Error('The local draft response could not be verified. Recheck the branch.');if(active.current&&op.current===n){setRows(reportRows.filter(r=>v.rows.includes(r.id)));setDiagnostic({blocked:v.blocked,blockedTotal:v.blockedTotal})}}
  catch(e){if(active.current&&op.current===n)setError(e instanceof Error?e.message:'Preview unavailable.')}
  finally{if(active.current&&op.current===n)setBusy(false)}
 }
 async function reviewSelection(){
  if(!enabled||busy||!rows||selected.length===0)return;
  const n=++op.current;setBusy(true);setError('');setDraft(null);setExported('');
  const selections=rows.filter(r=>selected.includes(r.id)).map(r=>({id:r.id,target:r.target}));
  try{const v=await api<Review>('mixed_npm_review',{...fields,selections});if(!v||!/^[a-f0-9]{64}$/.test(v.intentId)||v.confirmation!=='DRAFT MIXED '+v.intentId.slice(0,12)||!valid(v.changes)||typeof v.note!=='string'||v.changes.length!==selections.length||v.changes.some(c=>!selections.some(s=>s.id===c.id&&s.target===c.target&&rows.some(r=>r.id===c.id&&r.name===c.name&&r.from===c.from))))throw Error('The local draft review could not be verified.');if(active.current&&op.current===n)setReview(v)}
  catch(e){if(active.current&&op.current===n)setError(e instanceof Error?e.message:'Draft unavailable.')}
  finally{if(active.current&&op.current===n)setBusy(false)}
 }
 async function prepare(){
  if(!enabled||busy||!review)return;
  const n=++op.current;setBusy(true);setError('');setDraft(null);setExported('');const current=review;setReview(null);
  try{const v=await api<Draft>('mixed_npm_preview',{project_id:scope.projectId,branch:scope.branch,intent_id:current.intentId,confirmation:current.confirmation});if(!v||!/^[a-f0-9]{64}$/.test(v.draftId)||!valid(v.changes)||typeof v.note!=='string'||v.changes.length!==current.changes.length||v.changes.some(c=>!current.changes.some(r=>r.id===c.id&&r.target===c.target&&r.name===c.name&&r.from===c.from)))throw Error('The local draft response could not be verified.');if(active.current&&op.current===n)setDraft(v)}
  catch(e){if(active.current&&op.current===n)setError(e instanceof Error?e.message:'Draft unavailable. Start a fresh review.')}
  finally{if(active.current&&op.current===n)setBusy(false)}
 }
 async function exportDraft(){
  if(!enabled||busy||!draft||exported)return;
  const n=++op.current;setBusy(true);setError('');const current=draft;
  try{const v=await api<{directory:string;draftId:string}>('mixed_npm_export',{project_id:scope.projectId,branch:scope.branch,draft_id:current.draftId,confirmation:'EXPORT MIXED DRAFT '+current.draftId.slice(0,12)});if(!v||v.draftId!==current.draftId||typeof v.directory!=='string'||!v.directory)throw Error('Local export response could not be verified.');if(active.current&&op.current===n)setExported(v.directory)}
  catch(e){if(active.current&&op.current===n)setError(e instanceof Error?e.message:'Export unavailable.')}
  finally{if(active.current&&op.current===n)setBusy(false)}
 }
 return <section className="panel report-panel"><div className="panel-heading"><div><h2>Independent public package draft</h2><p>Mixed or unverified lockfiles cannot be passed to an automatic npm resolver without risking private dependencies. Check narrowly independent public packages for a local review-only draft.</p></div><Button disabled={!enabled||busy} onClick={()=>void inspect()}>Check draft candidates</Button></div>
 {diagnostic&&<details><summary>{diagnostic.blockedTotal} lock entries block automatic preparation (local details only)</summary><ul>{diagnostic.blocked.map((b,i)=><li key={i}><code>{b.path}</code> - {b.reason}</li>)}</ul>{diagnostic.blockedTotal>diagnostic.blocked.length&&<p>Additional entries omitted.</p>}</details>}
 {rows!==null&&<div className="form-stack">{rows.length===0?<p>No independent public candidates match the strict safety rules for this lockfile. Use your own authorized project tooling to update these packages.</p>:<><p>Choose the exact versions to draft. No dependency install, script, or private package lookup will run. The current repository remains unchanged; draft compatibility is not validated.</p>{rows.map(r=><label className="checkbox-label" key={r.id}><input type="checkbox" checked={selected.includes(r.id)} disabled={!enabled||busy||(!selected.includes(r.id)&&selected.length>=20)} onChange={e=>{setDraft(null);setExported('');setReview(null);setSelected(s=>e.target.checked?[...s,r.id]:s.filter(x=>x!==r.id))}}/>{r.name}: {r.from} to {r.target}</label>)}<Button kind="primary" disabled={!enabled||busy||selected.length===0} onClick={()=>void reviewSelection()}>Review selected versions</Button></>}</div>}
 {busy&&<p role="status">Checking exact public evidence...</p>}{error&&<p role="alert" className="notice error">{error}</p>}
 {review&&<div className="review-card"><h3>Confirm review-only draft</h3><p>{review.note}</p><ul>{review.changes.map(r=><li key={r.id}>{r.name}: {r.from} to {r.target}</li>)}</ul><Button disabled={!enabled||busy} onClick={()=>setReview(null)}>Cancel</Button><Button kind="primary" disabled={!enabled||busy} onClick={()=>void prepare()}>Confirm selected public metadata lookup and draft</Button></div>}
 {draft&&<div role="status" className="review-card"><h3>Draft prepared, not applied</h3><p>{draft.note}</p><p className="mono">Draft: {draft.draftId}</p><p>Candidate files may contain private local declarations. Keep them private. Review and validate in an isolated worktree with your authorized package registry configuration before making any manual change.</p><Button disabled={!enabled||busy||!!exported} onClick={()=>void exportDraft()}>Save private candidate files locally</Button>{exported&&<p>Saved in BranchMint private state: <code>{exported}</code>. Repository unchanged.</p>}<ul>{draft.changes.map(r=><li key={r.id}>{r.name}: {r.from} to {r.target}</li>)}</ul></div>}
 </section>
}
