import type {Report,Row,Plan,Prepared} from './types';
export const signedId=(v:unknown):v is string=>typeof v==='string'&&/^[a-f0-9]{64}$/.test(v);
export const stable=(v:unknown):v is string=>typeof v==='string'&&v.length<=100&&/^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/.test(v);
export function forward(from:string,target:string){
 if(!stable(from)||!stable(target))return false;
 const a=from.split('.').map(BigInt),b=target.split('.').map(BigInt);
 for(let i=0;i<3;i++){if(a[i]!==b[i])return b[i]>a[i]}return false;
}
export const localRows=(rows:Row[])=>rows.filter(r=>['dependencies','devDependencies','optionalDependencies'].includes(r.category)&&typeof r.name==='string'&&typeof r.declared==='string'&&stable(r.locked));
export function validLocalNpmAvailability(v:unknown):v is NonNullable<Report['localNpmAvailability']>{
 return record(v)&&typeof v.canPrepare==='boolean'&&typeof v.previewOnly==='boolean'&&(v.canPrepareDirtyApply===undefined||typeof v.canPrepareDirtyApply==='boolean'&&(!v.canPrepareDirtyApply||v.canPrepare===true&&v.previewOnly===true))&&typeof v.reason==='string'&&v.reason.trim().length>0&&v.reason.length<=512;
}
export function localNpmGate(report:Report|null,projectId:string,branch:string){
 const blocked=(reason:string,canRequestPreview=false)=>({canPrepare:false,canApply:false,previewOnly:false,canPrepareDirtyApply:false,canRequestPreview,reason});
 if(!report)return blocked('Check updates first to inspect the selected branch. Saved operation status is available separately.');
 if(!signedId(report.scanId)||!report.stored?.report?.scope)return blocked('Report identity could not be verified. Check updates again.');
 const r=report.stored.report;
 if(r.project?.id!==projectId||!signedId(r.project?.digest)||r.scope.branch!==branch)return blocked('This report does not belong to the selected project and branch. Check updates again.');
 if(r.ecosystem!=='npm'||r.rootNode===false)return blocked('Local npm requires a supported root npm project and npm lockfile.');
 if(r.scope.checkedOut!==branch)return blocked(r.scope.checkedOut?'The selected branch is not checked out. Switch to it yourself, then check updates. BranchMint will not switch branches.':'The selected branch is not checked out or the checkout is detached. Choose/check out the branch yourself and recheck.');
 const a=report.localNpmAvailability,validAvailability=validLocalNpmAvailability(a);
 if(report.historicalWorkingTree||r.mode==='working-tree'){
  return blocked('This working-tree report is read-only and includes or may include uncommitted changes. Check committed files to inspect the saved Git snapshot instead. BranchMint will not write to your checkout.',true);
 }
 if(r.mode!=='committed')return blocked('This report is not a verified committed snapshot. Check updates again.');
 // Backend deliberately marks preview wrappers stale/dirty to deny the ordinary
 // report gate. Only the separately signed committed-preview lane may use them.
 if(report.stored.localNpmPreviewScan===true){
  if(!validAvailability||!a.canPrepare||!a.previewOnly||report.stale!==true||report.workingTreeDirty!==true)return blocked('Committed preview authority could not be verified. Request a new preview.',true);
  if(!Array.isArray(r.rows)||!signedId(r.sourceDigests?.manifest)||!signedId(r.sourceDigests?.lock))return blocked('The committed dependency file identity could not be verified. Request a new preview.',true);
  if(localRows(r.rows).length===0)return blocked('No supported exact locked direct dependencies were found. Review the root report.');
  return {canPrepare:true,canApply:false,previewOnly:true,canPrepareDirtyApply:a.canPrepareDirtyApply===true&&r.scope.dirty===true,canRequestPreview:false,reason:a.reason};
 }
 if(report.stale)return blocked(validAvailability&&!a.canPrepare?a.reason:'This saved report is stale. Check updates again, or explicitly preview the current committed files.',validAvailability&&!a.canPrepare?a.previewOnly:true);
 if(!validAvailability)return blocked('Local npm availability could not be verified. Check updates again.');
 if(!a.canPrepare)return blocked(a.reason,a.previewOnly);
 if(a.previewOnly)return blocked('Committed preview marker is missing. Request a new preview.',true);
 if(!Array.isArray(r.rows)||!signedId(r.sourceDigests?.manifest)||!signedId(r.sourceDigests?.lock))return blocked('The committed dependency file identity could not be verified. Check updates again.');
 if(localRows(r.rows).length===0)return blocked('No supported exact locked direct dependencies were found. Review the root report.');
 if(report.workingTreeDirty||r.scope.dirty!==false)return blocked('The working tree is not clean. Use a committed-files preview, or resolve local changes yourself and recheck.',true);
 return {canPrepare:true,canApply:true,previewOnly:false,canPrepareDirtyApply:false,canRequestPreview:false,reason:a.reason};
}
export function localNpmEligible(report:Report|null,projectId:string,branch:string){return localNpmGate(report,projectId,branch).canPrepare}
export type LocalNpmLane='normal'|'preview'|'dirty';
export const laneEligible=(gate:ReturnType<typeof localNpmGate>,lane:LocalNpmLane)=>gate.canPrepare&&(lane==='dirty'?gate.previewOnly&&gate.canPrepareDirtyApply:lane==='preview'?gate.previewOnly:!gate.previewOnly&&gate.canApply);
export const localPlanPhrase=(preview:boolean,dirty=false)=>dirty?'REVIEW COMMITTED NPM DIRTY APPLY':preview?'REVIEW COMMITTED NPM PREVIEW':'REVIEW LOCAL NPM';
export const localAuthorizationPhrase=(id:string,preview:boolean,dirty=false)=>(dirty?'AUTHORIZE LOCAL NPM DIRTY APPLY ':preview?'AUTHORIZE LOCAL NPM PREVIEW ':'AUTHORIZE LOCAL NPM ')+id.slice(0,12);
export const localPreparePhrase=(id:string,preview:boolean,dirty=false)=>(dirty?'RUN LOCAL NPM DIRTY APPLY AND TRUSTED CHECKS ':preview?'RUN LOCAL NPM PREVIEW AND TRUSTED CHECKS ':'RUN LOCAL NPM AND TRUSTED CHECKS ')+id.slice(0,12);
export const localApplyPhrase=(id:string,dirty=false)=>(dirty?'APPLY COMMITTED NPM ':'APPLY ')+id.slice(0,12);

export type LocalProfile={defaultRegistry:string;scopedRegistries:Record<string,string>;credentialRegistries:string[];credentialEnvironment:string[];fingerprint:string;runtimeNode:string;runtimeCli:string;runtimeFingerprint:string;additionalCa?:{path:string;sha256:string}|null};
export type LocalPlan=Plan&{plan:{localNpm:LocalProfile;localNpmPreviewOnly?:boolean;localNpmAllowUnrelatedDirty?:boolean;scanId:string;project:{id:string;digest:string};sourceDigests:{manifest:string;lock:string}}};
export type LocalRun=Prepared&{run:{planId:string;lockDelta:{path:string;before:string|null;after:string|null;metadataChanged:boolean}[];note?:string|null;artifacts?:{manifest:string;lock:string}|null}};
const record=(v:unknown):v is Record<string,unknown>=>!!v&&typeof v==='object'&&!Array.isArray(v);
const registry=(v:unknown):v is string=>{
 if(typeof v!=='string'||v.length>2048)return false;
 try{const u=new URL(v);return u.protocol==='https:'&&!u.username&&!u.password&&!u.search&&!u.hash&&u.hostname.length>0}catch{return false}
};
export function validProfile(v:unknown):v is LocalProfile{
 if(!record(v)||!registry(v.defaultRegistry)||!signedId(v.fingerprint)||!signedId(v.runtimeFingerprint)||typeof v.runtimeNode!=='string'||!v.runtimeNode||v.runtimeNode.length>1024||typeof v.runtimeCli!=='string'||!v.runtimeCli||v.runtimeCli.length>1024||!record(v.scopedRegistries))return false;
 if(v.additionalCa!==undefined&&v.additionalCa!==null&&(!record(v.additionalCa)||typeof v.additionalCa.path!=='string'||!v.additionalCa.path||v.additionalCa.path.length>1024||!signedId(v.additionalCa.sha256)))return false;
 const scopes=Object.entries(v.scopedRegistries);
 return scopes.length<=100&&scopes.every(([k,url])=>/^@[a-zA-Z0-9][a-zA-Z0-9._~-]*$/.test(k)&&registry(url))
 &&Array.isArray(v.credentialRegistries)&&v.credentialRegistries.length<=100&&v.credentialRegistries.every(registry)
 &&Array.isArray(v.credentialEnvironment)&&v.credentialEnvironment.length<=100&&v.credentialEnvironment.every(n=>typeof n==='string'&&/^[A-Za-z_][A-Za-z0-9_]{0,127}$/.test(n));
}
export type LocalSelection={id:string;target:string};
export const localSelectionLimit=(lane:LocalNpmLane)=>lane==='dirty'?100:20;
export function validLocalSelections(rows:Row[],selected:LocalSelection[],lane:LocalNpmLane){
 return selected.length>0&&selected.length<=localSelectionLimit(lane)&&new Set(selected.map(s=>s.id)).size===selected.length&&selected.every(s=>localRows(rows).some(r=>r.id===s.id&&stable(r.locked)&&forward(r.locked,s.target)));
}
// Dirty lookups are separately consented batches. Previously attempted blank
// rows are not silently retried; manually enter a target or unselect them.
export function nextLocalVersionBatch(selected:LocalSelection[],lane:LocalNpmLane,attempted:ReadonlySet<string>):string[]{
 if(lane==='preview'||selected.length>localSelectionLimit(lane)||new Set(selected.map(s=>s.id)).size!==selected.length)return [];
 const rows=lane==='dirty'?selected.filter(s=>!s.target.trim()&&!attempted.has(s.id)):selected;
 return rows.slice(0,20).map(s=>s.id);
}

export function exactPlan(v:unknown,report:Report,projectId:string,branch:string,selections:LocalSelection[],wantedLane?:LocalNpmLane):v is LocalPlan{
 if(!record(v)||!signedId(v.planId)||!record(v.plan))return false;
 const p=v.plan,s=p.scope,source=p.sourceDigests,gate=localNpmGate(report,projectId,branch),lane=wantedLane||(gate.previewOnly?'preview':'normal');
 return laneEligible(gate,lane)&&validLocalSelections(report.stored.report.rows,selections,lane)&&(lane==='preview'?p.localNpmPreviewOnly===true:p.localNpmPreviewOnly===undefined||p.localNpmPreviewOnly===false)&&(lane==='dirty'?p.localNpmAllowUnrelatedDirty===true:p.localNpmAllowUnrelatedDirty===undefined||p.localNpmAllowUnrelatedDirty===false)&&validProfile(p.localNpm)&&p.scanId===report.scanId&&record(p.project)&&p.project.id===projectId&&p.project.digest===report.stored.report.project?.digest&&record(s)&&s.branch===branch&&s.commit===report.stored.report.scope.commit&&s.repo===report.stored.report.scope.repo&&record(source)&&signedId(source.manifest)&&signedId(source.lock)&&source.manifest===report.stored.report.sourceDigests?.manifest&&source.lock===report.stored.report.sourceDigests?.lock
 &&Array.isArray(p.changes)&&p.changes.length===selections.length&&new Set(p.changes.map(c=>c?.id)).size===selections.length&&p.changes.every(c=>record(c)&&selections.some(x=>x.id===c.id&&x.target===c.target)&&report.stored.report.rows.some(r=>r.id===c.id&&r.name===c.name&&r.category===c.category&&r.locked===c.from));
}
export function exactRun(v:unknown,planId:string,previewOnly=false):v is LocalRun{
 if(!record(v)||!signedId(v.runId)||!record(v.run))return false;
 const r=v.run;
 if(r.planId!==planId||(previewOnly?r.status==='prepared':r.status==='preview_prepared')||!record(r.validation)||typeof r.validation.state!=='string'||typeof r.status!=='string'||!Array.isArray(r.lockDelta)||r.lockDelta.length>50000)return false;
 const validation=r.validation;
 for(const key of ['baseline','updated']){
  const suite=validation[key];
  if(suite!==undefined&&suite!==null&&(!record(suite)||!Array.isArray(suite.checks)||suite.checks.length>100||!suite.checks.every(c=>record(c)&&typeof c.name==='string'&&c.name.length<=128&&typeof c.status==='string'&&c.status.length<=64)))return false;
 }
 return r.lockDelta.every(d=>record(d)&&typeof d.path==='string'&&(d.before===null||typeof d.before==='string')&&(d.after===null||typeof d.after==='string')&&typeof d.metadataChanged==='boolean');
}
export const readyToApply=(v:LocalRun|null,previewOnly=false)=>!previewOnly&&!!v&&v.run.status==='prepared'&&v.run.validation.state==='passed'&&v.run.lockDelta.length>0&&signedId(v.run.artifacts?.manifest)&&signedId(v.run.artifacts?.lock);

export function localApplyAllowed(gate:ReturnType<typeof localNpmGate>,lane:LocalNpmLane,plan:LocalPlan|null,run:LocalRun|null,status:LocalStatus|null){
 if(!plan||!run||!laneEligible(gate,lane)||lane==='preview'||plan.plan.localNpmPreviewOnly===true||!exactRun(run,plan.planId)||!readyToApply(run))return false;
 if(lane==='dirty')return plan.plan.localNpmAllowUnrelatedDirty===true&&!!status&&exactStatus(status,run.runId,plan.planId)&&status.status==='prepared'&&status.canApply===true&&status.allowUnrelatedDirty===true&&status.previewOnly===false;
 return plan.plan.localNpmAllowUnrelatedDirty!==true&&gate.canApply&&(!status||status.canApply!==false&&status.status==='prepared'&&status.allowUnrelatedDirty!==true&&status.previewOnly!==true);
}
export type LocalStatus={status:'prepared'|'preview_prepared'|'blocked'|'applied_local'|'rolled_back'|'recovery_required';runId:string;planId:string;recoveryAvailable:boolean;canApply?:boolean;allowUnrelatedDirty?:boolean;previewOnly?:boolean};
export function exactStatus(v:unknown,runId:string,planId?:string):v is LocalStatus{
 return record(v)&&v.runId===runId&&signedId(v.runId)&&signedId(v.planId)&&(!planId||v.planId===planId)&&typeof v.status==='string'&&['prepared','preview_prepared','blocked','applied_local','rolled_back','recovery_required'].includes(v.status)&&typeof v.recoveryAvailable==='boolean'&&(!v.recoveryAvailable||v.status==='recovery_required')&&(v.canApply===undefined||typeof v.canApply==='boolean')&&(v.allowUnrelatedDirty===undefined||typeof v.allowUnrelatedDirty==='boolean')&&(v.previewOnly===undefined||typeof v.previewOnly==='boolean')&&!(v.previewOnly===true&&v.allowUnrelatedDirty===true)&&(!v.previewOnly||v.canApply===false&&v.recoveryAvailable===false)&&(!v.canApply||v.status==='prepared')&&(v.status!=='preview_prepared'||v.recoveryAvailable===false&&v.canApply===false&&v.allowUnrelatedDirty===false&&v.previewOnly===true);
}
export const recoveryPhrase=(runId:string,dirty=false)=>(dirty?'RECOVER COMMITTED NPM ':'RECOVER ')+runId.slice(0,12);
export const recoveryAllowed=(status:LocalStatus|null,runId:string)=>!!status&&status.runId===runId&&status.status==='recovery_required'&&status.recoveryAvailable&&status.previewOnly!==true;
export const savedRunKey=(projectId:string,branch:string)=>'branchmint.localNpm.run.'+JSON.stringify([projectId,branch]);
export function readLocalRun(store:Pick<Storage,'getItem'>|undefined,projectId:string,branch:string){
 try{const value=store?.getItem(savedRunKey(projectId,branch));return signedId(value)?value:''}catch{return ''}
}
export function saveLocalRun(store:Pick<Storage,'setItem'|'removeItem'>|undefined,projectId:string,branch:string,runId:string){
 try{if(signedId(runId))store?.setItem(savedRunKey(projectId,branch),runId);else if(runId==='')store?.removeItem(savedRunKey(projectId,branch))}catch{/* no persistence available */}
}

const LOCAL_REVIEW_REASONS=new Set([
 'Latest report required','Fresh selected branch report required','Fresh clean registered root npm report and exact selections required',
 'Duplicate selection','Selection not in scan','Invalid package identity','Unresolved locked version','Invalid package declaration','Enter an exact stable version','Unsupported direct package selection','Target must be a newer stable version',
 'Local npm home not configured','Explicit npm registry/global config override is unsupported; configure reviewed user or project .npmrc',
 'npm configuration path must be absolute','npm configuration must be on a local drive','Cannot inspect local npm configuration','Unsafe local npm configuration file','Cannot verify npm configuration path','Linked or noncanonical npm configuration file','Cannot read local npm configuration','npm configuration exceeds limit',
 'Invalid npm registry URL','Only canonical HTTPS npm registry URLs without credentials are supported','npm configuration is not UTF-8','Unsupported npm configuration line','Duplicate or ambiguous npm configuration setting','Invalid npm registry scope','npm configuration has an unsupported setting; only registry mappings and scoped token authentication are supported','Credential registry must exactly match a reviewed npm registry mapping','Required npm credential environment variable is missing','Unsupported npm credential environment format','Unsupported credential environment variable; use an npm-specific token variable','Unsupported npm authentication value format',
 'Selected branch moved; rescan','Competing or workspace lockfiles are unsupported','Missing committed manifest','Missing committed npm lock','Selected manifest or lock changed; rescan',
 'Approve 1-20 exact registry origins','Registry allowlist must contain unique canonical origins','Only canonical npm v3 lockfile format is supported','Missing root or oversized lock package map','Unsupported package path in lock graph','Invalid exact lock version','Registry tarball source missing','Lock entry has source outside approved registry origins','Lock source is not the exact package/version registry tarball','Strong tarball integrity required','Strong tarball integrity required for every registry record','Unknown lock record metadata; cannot verify graph',
 'Manifest and lock root declarations disagree','Manifest and lock root identity disagree','Missing exact direct lock record','Direct lock version does not satisfy declaration','Exact reviewed selection does not match current project','Package lock origin or path differs from its effective reviewed local registry','Local npm authorization does not support ambient proxy or external TLS overrides; review a supported direct registry connection','Additional npm CA must be certificate-only PEM','Additional npm CA must be an existing canonical local PEM certificate file','Dependency graph has unresolved required package','Dependency graph has incompatible resolved version','Plan no longer matches original verified scan','Project profile changed or is no longer authorized; rescan and reapprove'
]);
export function localReviewReason(value:unknown){
 const message=value instanceof Error?value.message:typeof value==='string'?value:'';
 return LOCAL_REVIEW_REASONS.has(message)?message:null;
}

export type LookupReviewRow={id:string;name:string;locked:string;declared:string;category:string};
export type LocalVersionReview={lookupId:string;profile:LocalProfile;rows:LookupReviewRow[];confirmation:string;committedDirtyLookup?:boolean};
export type LocalVersionRow={id:string;locked:string;versions:string[];recommended:string|null;status:'checked'|'unavailable'};
export type LocalVersionResult={lookupId:string;rows:LocalVersionRow[];committedDirtyLookup?:boolean};
export const localVersionReviewPhrase=(dirty=false)=>dirty?'REVIEW COMMITTED NPM DIRTY VERSIONS':'REVIEW LOCAL NPM VERSIONS';
export function exactVersionReview(v:unknown,rows:Row[],ids:string[],dirty=false):v is LocalVersionReview{
 if(!record(v)||!signedId(v.lookupId)||v.confirmation!==(dirty?'CHECK COMMITTED NPM DIRTY VERSIONS ':'CHECK LOCAL NPM VERSIONS ')+v.lookupId.slice(0,12)||(dirty?v.committedDirtyLookup!==true:v.committedDirtyLookup!==undefined&&v.committedDirtyLookup!==false)||!validProfile(v.profile)||!Array.isArray(v.rows)||ids.length<1||ids.length>20||new Set(ids).size!==ids.length||v.rows.length!==ids.length||new Set(v.rows.map(r=>r?.id)).size!==ids.length)return false;
 return v.rows.every(r=>record(r)&&ids.includes(r.id as string)&&rows.some(s=>s.id===r.id&&s.name===r.name&&s.category===r.category&&s.locked===r.locked&&s.declared===r.declared&&stable(r.locked)));
}
export function exactVersionResult(v:unknown,review:LocalVersionReview):v is LocalVersionResult{
 if(!record(v)||v.lookupId!==review.lookupId||(review.committedDirtyLookup===true?v.committedDirtyLookup!==true:v.committedDirtyLookup!==undefined&&v.committedDirtyLookup!==false)||!Array.isArray(v.rows)||v.rows.length!==review.rows.length||new Set(v.rows.map(r=>r?.id)).size!==review.rows.length)return false;
 return v.rows.every(r=>{
  if(!record(r)||!review.rows.some(s=>s.id===r.id&&s.locked===r.locked)||!stable(r.locked)||!Array.isArray(r.versions)||r.versions.length>500||new Set(r.versions).size!==r.versions.length||!r.versions.every(t=>stable(t)&&forward(r.locked as string,t))||!(r.recommended===null||stable(r.recommended)&&r.versions.includes(r.recommended)))return false;
  return r.status==='checked'||r.status==='unavailable'&&r.versions.length===0&&r.recommended===null;
 });
}

// A verified result may suggest a blank target, but never changes a chosen
// target or selects another package. Review/prepare remain explicit actions.
export function prefillRecommendedTargets(targets:Record<string,string>,result:LocalVersionResult):Record<string,string>{
 const next={...targets};
 for(const r of result.rows){
  if(Object.hasOwn(next,r.id)&&typeof next[r.id]==='string'&&!next[r.id].trim()&&r.status==='checked'&&stable(r.recommended)&&r.versions.includes(r.recommended)&&forward(r.locked,r.recommended))next[r.id]=r.recommended;
 }
 return next;
}
