import {useEffect,useRef,useState} from 'react';
import {api} from './api';
import {Button,Modal,niceCategory} from './ui';
import type {Report} from './types';
import {exactPlan,exactRun,forward,localRows,localNpmEligible,localReviewReason,readyToApply,signedId,exactStatus,recoveryAllowed,recoveryPhrase,readLocalRun,saveLocalRun,exactVersionReview,exactVersionResult,type LocalVersionReview,type LocalVersionResult,type LocalPlan,type LocalRun,type LocalStatus} from './local-npm-upgrade-model';

function storage(){try{return window.location.hostname==='127.0.0.1'?window.sessionStorage:undefined}catch{return undefined}}
export function LocalNpmUpgrade({report,projectId,branch,enabled,onApplied}:{report:Report|null;projectId:string;branch:string;enabled:boolean;onApplied:()=>void}){
 const eligible=localNpmEligible(report,projectId,branch),rows=localRows(report?.stored.report.rows||[]),[open,setOpen]=useState(false),[targets,setTargets]=useState<Record<string,string>>({}),[plan,setPlan]=useState<LocalPlan|null>(null),[receipt,setReceipt]=useState(''),[prepared,setPrepared]=useState<LocalRun|null>(null),[consent,setConsent]=useState(false),[checks,setChecks]=useState(false),[final,setFinal]=useState(false),[busy,setBusy]=useState(false),[error,setError]=useState(''),[uncertain,setUncertain]=useState(false),[done,setDone]=useState(false);
 const [knownRun,setKnownRun]=useState(()=>readLocalRun(storage(),projectId,branch)),[status,setStatus]=useState<LocalStatus|null>(null),[recoverConfirmed,setRecoverConfirmed]=useState(false),[lookup,setLookup]=useState('');
 const [versionReview,setVersionReview]=useState<LocalVersionReview|null>(null),[versionResult,setVersionResult]=useState<LocalVersionResult|null>(null),[versionConsent,setVersionConsent]=useState(false),[versionAttempted,setVersionAttempted]=useState(false),[versionError,setVersionError]=useState('');
 const active=useRef(true),running=useRef(false);
 useEffect(()=>{active.current=true;return()=>{active.current=false}},[]);
 const selected=rows.filter(r=>Object.hasOwn(targets,r.id)).map(r=>({id:r.id,target:targets[r.id]})),valid=selected.length>0&&selected.length<=20&&selected.every(s=>rows.some(r=>r.id===s.id&&forward(r.locked!,s.target)));
 async function invoke(action:()=>Promise<void>,mutating=false,statusAction=false,review=false){
  if(!enabled||running.current||(uncertain&&!statusAction))return;
  running.current=true;setBusy(true);setError('');
  try{await action()}catch(e){if(active.current){setError(mutating?'The operation result could not be confirmed. Do not retry automatically. Inspect the local BranchMint operation and repository status before continuing.':(review?localReviewReason(e):null)||'The local registry review was refused or unavailable. Recheck this exact clean branch and the local npm configuration. No raw registry output is shown.');if(mutating)setUncertain(true)}}finally{running.current=false;if(active.current)setBusy(false)}
 }
 function clearVersionLookup(){setVersionReview(null);setVersionResult(null);setVersionConsent(false);setVersionAttempted(false);setVersionError('')}
 async function reviewVersions(){
  if(!report||!eligible||!enabled||running.current||uncertain||selected.length<1||selected.length>20)return;
  clearVersionLookup();
  running.current=true;setBusy(true);setError('');
  try{
   const ids=selected.map(s=>s.id);
   const v=await api<unknown>('local_npm_versions_review',{project_id:projectId,branch,scan_id:report.scanId,row_ids:ids,confirmation:'REVIEW LOCAL NPM VERSIONS'});
   if(!exactVersionReview(v,rows,ids))throw Error('Unverified lookup review');
   if(active.current)setVersionReview(v);
  }catch{if(active.current)setVersionError('Local version lookup review was unavailable. Check the exact clean branch and reviewed npm configuration. You can still enter exact target versions manually.')}
  finally{running.current=false;if(active.current)setBusy(false)}
 }
 async function checkVersions(){
  if(!versionReview||!versionConsent||versionAttempted||!eligible||!enabled||running.current||uncertain)return;
  const review=versionReview;setVersionAttempted(true);setVersionConsent(false);setVersionError('');
  running.current=true;setBusy(true);setError('');
  try{
   const v=await api<unknown>('local_npm_versions',{project_id:projectId,branch,lookup_id:review.lookupId,confirmation:review.confirmation});
   if(!exactVersionResult(v,review))throw Error('Unverified lookup result');
   if(active.current)setVersionResult(v);
  }catch{if(active.current)setVersionError('The local lookup outcome could not be confirmed. It is not retried. You may still enter exact targets manually.')}
  finally{running.current=false;if(active.current)setBusy(false)}
 }
 async function makePlan(){
  if(!valid||!report||!eligible)return;await invoke(async()=>{
   const p=await api<unknown>('local_npm_plan',{project_id:projectId,branch,scan_id:report.scanId,selections:selected,confirmation:'REVIEW LOCAL NPM'});
   if(!exactPlan(p,report,projectId,branch,selected))throw Error('Unverified plan');
   if(active.current){setPlan(p);setConsent(false)}
  },false,false,true);
 }
 async function authorize(){
  if(!plan||!consent||!eligible)return;await invoke(async()=>{
   const v=await api<{receiptId:string}>('approve',{project_id:projectId,plan_id:plan.planId,confirmation:'AUTHORIZE LOCAL NPM '+plan.planId.slice(0,12)});
   if(!signedId(v?.receiptId))throw Error('Unverified receipt');
   if(active.current){setReceipt(v.receiptId);setChecks(false)}
  },true);
 }
 async function prepare(){
  if(!plan||!receipt||!checks||!eligible)return;await invoke(async()=>{
   const v=await api<unknown>('prepare',{project_id:projectId,plan_id:plan.planId,receipt_id:receipt,confirmation:'RUN LOCAL NPM AND TRUSTED CHECKS '+plan.planId.slice(0,12)});
   if(!exactRun(v,plan.planId))throw Error('Unverified preparation');
   saveLocalRun(storage(),projectId,branch,v.runId);if(active.current){setPrepared(v);setKnownRun(v.runId);setStatus(null);setFinal(false)}
  },true);
 }
 async function apply(){
  if(!prepared||!readyToApply(prepared)||!final||!plan||!eligible)return;
  await invoke(async()=>{
   const v=await api<{status:string}>('apply',{project_id:projectId,run_id:prepared.runId,worktree:plan.plan.scope.repo,confirmation:'APPLY '+prepared.runId.slice(0,12)});
   if(v?.status!=='applied_local')throw Error('Apply result uncertain');
   if(active.current){setDone(true);setStatus(null);setFinal(false)}
  },true);
 }
 async function checkStatus(){
  const id=knownRun||lookup.trim();
  if(!signedId(id))return;
  setStatus(null);setRecoverConfirmed(false);
  await invoke(async()=>{
   const v=await api<unknown>('local_npm_status',{project_id:projectId,branch,run_id:id});
   if(!exactStatus(v,id,knownRun===prepared?.runId?plan?.planId:undefined))throw Error('Unverified status');
   saveLocalRun(storage(),projectId,branch,id);
   if(active.current){setKnownRun(id);setStatus(v);setRecoverConfirmed(false);if(v.status!=='prepared')setFinal(false)}
  },false,true);
 }
 async function recover(){
  if(!recoverConfirmed||!recoveryAllowed(status,knownRun))return;
  await invoke(async()=>{
   setStatus(null);setRecoverConfirmed(false);
   const v=await api<{status:string}>('local_npm_recover',{project_id:projectId,branch,run_id:knownRun,confirmation:recoveryPhrase(knownRun)});
   if(v?.status!=='recovered_local')throw Error('Recovery result uncertain');
   if(active.current){setDone(true);setUncertain(false);setFinal(false)}
  },true,true);
 }
 function forget(){
  if(!status||status.status==='recovery_required')return;
  saveLocalRun(storage(),projectId,branch,'');setKnownRun('');setStatus(null);setPlan(null);setPrepared(null);setReceipt('');setTargets({});clearVersionLookup();setLookup('');setUncertain(false);setDone(false);setFinal(false);
 }
 const reopened=!!knownRun&&!prepared,canNew=eligible&&!reopened,canWrite=canNew&&!uncertain&&!done&&(!status||status.status==='prepared');
 const close=()=>{if(busy)return;setOpen(false);if(done)onApplied()};
 if(!eligible&&!knownRun&&report?.stored.report.ecosystem!=='npm')return null;
 return <section className="panel report-panel"><div className="panel-heading"><div><h2>Use local npm registry configuration</h2><p>Manual verified update for a clean root npm project, including supported private registries. No automatic checks, credential sharing, or apply.</p></div><Button disabled={!enabled||busy} onClick={()=>setOpen(true)}>{knownRun||plan||uncertain?'Review local operation':eligible?'Choose exact versions':'Check saved run status'}</Button></div>
 {open&&<Modal title={done?'Local operation complete':reopened?'Saved local npm operation':prepared?'Review resolved candidate':receipt?'Prepare & validate':plan?'Review local registry authorization':'Select exact npm versions'} subtitle={branch+(report?' · '+report.stored.report.scope.commit.slice(0,8):'')} onClose={close} footer={<><Button disabled={busy} onClick={close}>Close</Button>{canWrite&&(!plan?<Button kind="primary" disabled={!valid||busy||!enabled} onClick={()=>void makePlan()}>Review local npm configuration</Button>:!receipt?<Button kind="primary" disabled={!consent||busy||!enabled} onClick={()=>void authorize()}>Authorize exact local plan</Button>:!prepared?<Button kind="primary" disabled={!checks||busy||!enabled} onClick={()=>void prepare()}>Resolve & run trusted checks</Button>:readyToApply(prepared)?<Button kind="primary" disabled={!final||busy||!enabled} onClick={()=>void apply()}>Apply exact files locally</Button>:null)}</>}>
 {error&&<p role="alert" className="notice error">{error}</p>}{busy&&<p role="status">Local operation in progress. Do not close or repeat this action.</p>}
 {(knownRun||!eligible||uncertain)&&<div className="review-card"><h3>Saved local operation status</h3>{knownRun?<p className="mono">Run: {knownRun}</p>:<label>Signed run ID<input value={lookup} disabled={busy} onChange={e=>setLookup(e.target.value)}/></label>}<Button disabled={!enabled||busy||!signedId(knownRun||lookup.trim())} onClick={()=>void checkStatus()}>Check exact run status</Button>{status&&<><p role="status">{status.status.replaceAll('_',' ')}</p>{status.status==='prepared'&&reopened&&<p>Prepared candidate found. This reopened view does not contain the complete reviewed diff; apply remains disabled.</p>}{recoveryAllowed(status,knownRun)&&<><p className="notice warning">Recovery restores the exact interrupted local files using BranchMint's verified journal. It does not apply or commit updates.</p><label className="checkbox-label"><input type="checkbox" checked={recoverConfirmed} disabled={busy} onChange={e=>setRecoverConfirmed(e.target.checked)}/> I authorize recovery of this exact interrupted local operation.</label><Button kind="danger" disabled={!enabled||busy||!recoverConfirmed} onClick={()=>void recover()}>Recover exact local operation</Button></>}{status.status!=='recovery_required'&&<Button disabled={busy} onClick={forget}>Clear saved run reference (no file changes)</Button>}</>}{uncertain&&!knownRun&&<p>No run ID was confirmed. Do not repeat the resolver automatically; inspect local BranchMint state before starting another operation.</p>}</div>}
 {!plan&&canNew&&!uncertain&&<><p>Enter an exact stable newer version for each selected direct dependency. A private version may not appear in the public report; BranchMint checks it using your reviewed local registry only after consent.</p>{rows.length===0?<p>No eligible locked direct dependency rows found.</p>:rows.map(r=><div className="test-line" key={r.id}><label className="checkbox-label"><input type="checkbox" checked={Object.hasOwn(targets,r.id)} disabled={busy||uncertain||(!Object.hasOwn(targets,r.id)&&selected.length>=20)} onChange={e=>{clearVersionLookup();setTargets(t=>{const next={...t};if(e.target.checked)next[r.id]=r.recommended&&forward(r.locked!,r.recommended)?r.recommended:'';else delete next[r.id];return next})}}/>{r.name} ({niceCategory(r.category)}) · {r.locked}</label>{Object.hasOwn(targets,r.id)&&<input aria-label={'Exact target for '+r.name} disabled={busy||uncertain} value={targets[r.id]} placeholder="e.g. 2.3.1" onChange={e=>setTargets(t=>({...t,[r.id]:e.target.value}))}/>}</div>)}<small>Maximum 20 selected packages. Review reads local configuration, without sending lookup requests.</small>
 <div className="review-card"><h3>Check newer versions through local npm</h3><p>Optional. Review your local registry configuration then authorize one exact lookup for the selected package names. No install or update is performed.</p><Button disabled={busy||!enabled||selected.length===0||!!versionReview} onClick={()=>void reviewVersions()}>Review local version lookup</Button>
 {versionError&&<p role="alert" className="notice warning">{versionError}</p>}
 {versionReview&&<><h4>Reviewed local registry configuration</h4><dl><dt>Default registry</dt><dd>{versionReview.profile.defaultRegistry}</dd>{Object.entries(versionReview.profile.scopedRegistries).map(([scope,url])=><div key={scope}><dt>{scope}</dt><dd>{url}</dd></div>)}<dt>Credential registries</dt><dd>{versionReview.profile.credentialRegistries.join(', ')||'None recorded'}</dd><dt>Credential environment names (not values)</dt><dd>{versionReview.profile.credentialEnvironment.join(', ')||'None recorded'}</dd><dt>Local npm runtime</dt><dd>{versionReview.profile.runtimeNode}</dd><dd>{versionReview.profile.runtimeCli}</dd>{versionReview.profile.additionalCa&&<><dt>Reviewed additional CA</dt><dd>{versionReview.profile.additionalCa.path}</dd><dd>{versionReview.profile.additionalCa.sha256}</dd></>}<dt>Config fingerprint</dt><dd>{versionReview.profile.fingerprint}</dd><dt>Runtime fingerprint</dt><dd>{versionReview.profile.runtimeFingerprint}</dd></dl><ul>{versionReview.rows.map(r=><li key={r.id}>{r.name} (locked {r.locked})</li>)}</ul>
 {!versionAttempted&&<><label className="checkbox-label"><input type="checkbox" checked={versionConsent} disabled={busy} onChange={e=>setVersionConsent(e.target.checked)}/> I authorize one lookup of these exact package names through these reviewed local npm registries using existing credentials. No packages are installed, no project files are written, and no credentials or raw logs are sent to chat.</label><Button kind="primary" disabled={busy||!enabled||!versionConsent} onClick={()=>void checkVersions()}>Check available versions</Button></>}
 <Button disabled={busy} onClick={clearVersionLookup}>Close lookup review</Button></>}
 {versionResult&&<div><h4>Available stable newer versions</h4>{versionResult.rows.map(r=>{const row=rows.find(x=>x.id===r.id);return <div key={r.id} className="test-line"><span>{row?.name} · {r.status==='unavailable'?'Lookup unavailable':r.versions.length?r.versions.length+' newer versions':'No newer stable versions'}</span>{r.status==='checked'&&r.versions.length>0&&<><select aria-label={'Choose looked-up version for '+row?.name} value={r.versions.includes(targets[r.id])?targets[r.id]:''} disabled={busy} onChange={e=>{const target=e.target.value;if(r.versions.includes(target))setTargets(t=>({...t,[r.id]:target}))}}><option value="">Select exact version</option>{r.versions.map(v=><option key={v} value={v}>{v}</option>)}</select>{r.recommended&&<Button disabled={busy} onClick={()=>setTargets(t=>({...t,[r.id]:r.recommended!}))}>Use recommended {r.recommended}</Button>}</>}</div>})}<p className="subtle">Selecting a version fills the target field only. Review and confirm the separate update plan to proceed.</p></div>}
 </div></>}
 {plan&&<><div className="review-card"><h3>Exact selected versions</h3>{plan.plan.changes.map(c=><p key={c.id}>{c.name}: {c.from} → {c.target}</p>)}<p className="mono">Plan: {plan.planId}</p></div>
 <div className="review-card"><h3>Reviewed effective registry profile</h3><dl><dt>Default registry</dt><dd>{plan.plan.localNpm.defaultRegistry}</dd>{Object.entries(plan.plan.localNpm.scopedRegistries).map(([scope,url])=><div key={scope}><dt>{scope}</dt><dd>{url}</dd></div>)}<dt>Credential registries</dt><dd>{plan.plan.localNpm.credentialRegistries.join(', ')||'None recorded'}</dd><dt>Credential environment names (not values)</dt><dd>{plan.plan.localNpm.credentialEnvironment.join(', ')||'None recorded'}</dd><dt>Local npm runtime</dt><dd>{plan.plan.localNpm.runtimeNode}</dd><dd>{plan.plan.localNpm.runtimeCli}</dd>{plan.plan.localNpm.additionalCa&&<><dt>Reviewed additional CA</dt><dd>{plan.plan.localNpm.additionalCa.path}</dd><dd>{plan.plan.localNpm.additionalCa.sha256}</dd></>}<dt>Config and runtime fingerprint</dt><dd>{plan.plan.localNpm.fingerprint}</dd></dl></div>
 {!receipt&&<label className="checkbox-label"><input type="checkbox" checked={consent} disabled={busy||uncertain} onChange={e=>setConsent(e.target.checked)}/> I authorize this exact selected plan to use the reviewed local npm registry configuration and existing credentials for package metadata and tarball requests needed by the candidate. No credentials or raw logs are sent to chat. Nothing is applied to my branch.</label>}
 {receipt&&!prepared&&<><p className="notice warning">The resolver runs in a temporary candidate, not a security sandbox. Trusted project checks/scripts run only after credential configuration and environment are removed. Existing project scripts still execute code; authorize only a repository you trust.</p><label className="checkbox-label"><input type="checkbox" checked={checks} disabled={busy||uncertain} onChange={e=>setChecks(e.target.checked)}/> I authorize the local npm resolver and trusted project checks for this exact plan, including network requests to the reviewed registries.</label></>}
 {prepared&&<><div className="notice" role="status">Validation: {prepared.run.validation.state}. {readyToApply(prepared)?'Passed; review all resolved changes below.':'Apply is unavailable. No unverified changes may be applied.'}</div><p className="mono">Run: {prepared.runId}</p><h3>Resolved lock diff ({prepared.run.lockDelta.length})</h3><div className="table-scroll"><table><thead><tr><th>Entry</th><th>Before</th><th>After</th><th>Metadata changed</th></tr></thead><tbody>{prepared.run.lockDelta.map((d,i)=><tr key={d.path+':'+i}><td>{d.path}</td><td>{d.before??'—'}</td><td>{d.after??'—'}</td><td>{d.metadataChanged?'Yes':'No'}</td></tr>)}</tbody></table></div><h3>Frozen validation</h3>{(['baseline','updated'] as const).map(which=><div key={which}><h4>{which}</h4>{(prepared.run.validation[which]?.checks||[]).map((c,i)=><p key={i}>{c.name}: {c.status}</p>)}</div>)}{readyToApply(prepared)&&<><p>Manifest candidate SHA-256: <code>{prepared.run.artifacts?.manifest}</code></p><p>Lock candidate SHA-256: <code>{prepared.run.artifacts?.lock}</code></p>{!done&&<label className="checkbox-label"><input type="checkbox" checked={final} disabled={busy||uncertain} onChange={e=>setFinal(e.target.checked)}/> I reviewed the exact resolved lock changes and passing validation. I authorize writing the exact reviewed files to the original clean local branch now. No commit or push.</label>}</>}</>}
 </>}
 {done&&<p className="notice success">Local operation completed. Nothing was committed or pushed. Close to recheck the branch, or check exact run status.</p>}
 </Modal>}
 </section>;
}
