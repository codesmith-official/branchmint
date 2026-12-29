import type {Report,Row,Plan,Prepared} from './types';
export const signedId=(v:unknown):v is string=>typeof v==='string'&&/^[a-f0-9]{64}$/.test(v);
export const stable=(v:unknown):v is string=>typeof v==='string'&&v.length<=100&&/^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/.test(v);
export function forward(from:string,target:string){
 if(!stable(from)||!stable(target))return false;
 const a=from.split('.').map(BigInt),b=target.split('.').map(BigInt);
 for(let i=0;i<3;i++){if(a[i]!==b[i])return b[i]>a[i]}return false;
}
export const localRows=(rows:Row[])=>rows.filter(r=>['dependencies','devDependencies','optionalDependencies'].includes(r.category)&&typeof r.name==='string'&&typeof r.declared==='string'&&stable(r.locked));
export function localNpmEligible(report:Report|null,projectId:string,branch:string){
 if(!report||report.historicalWorkingTree||report.stale||report.workingTreeDirty||!signedId(report.scanId))return false;
 const r=report.stored.report;
 return r.mode==='committed'&&r.ecosystem==='npm'&&r.rootNode!==false&&r.scope.dirty===false&&r.scope.branch===branch&&r.scope.checkedOut===branch&&r.project?.id===projectId;
}
export type LocalProfile={defaultRegistry:string;scopedRegistries:Record<string,string>;credentialRegistries:string[];credentialEnvironment:string[];fingerprint:string;runtimeNode:string;runtimeCli:string;runtimeFingerprint:string;additionalCa?:{path:string;sha256:string}|null};
export type LocalPlan=Plan&{plan:{localNpm:LocalProfile;scanId:string;project:{id:string};sourceDigests:{manifest:string;lock:string}}};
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
export function exactPlan(v:unknown,report:Report,projectId:string,branch:string,selections:LocalSelection[]):v is LocalPlan{
 if(!record(v)||!signedId(v.planId)||!record(v.plan))return false;
 const p=v.plan,s=p.scope,source=p.sourceDigests;
 return validProfile(p.localNpm)&&p.scanId===report.scanId&&record(p.project)&&p.project.id===projectId&&record(s)&&s.branch===branch&&s.commit===report.stored.report.scope.commit&&s.repo===report.stored.report.scope.repo&&record(source)&&signedId(source.manifest)&&signedId(source.lock)
 &&Array.isArray(p.changes)&&p.changes.length===selections.length&&new Set(p.changes.map(c=>c?.id)).size===selections.length&&p.changes.every(c=>record(c)&&selections.some(x=>x.id===c.id&&x.target===c.target)&&report.stored.report.rows.some(r=>r.id===c.id&&r.name===c.name&&r.category===c.category&&r.locked===c.from));
}
export function exactRun(v:unknown,planId:string):v is LocalRun{
 if(!record(v)||!signedId(v.runId)||!record(v.run))return false;
 const r=v.run;
 if(r.planId!==planId||!record(r.validation)||typeof r.validation.state!=='string'||typeof r.status!=='string'||!Array.isArray(r.lockDelta)||r.lockDelta.length>50000)return false;
 const validation=r.validation;
 for(const key of ['baseline','updated']){
  const suite=validation[key];
  if(suite!==undefined&&suite!==null&&(!record(suite)||!Array.isArray(suite.checks)||suite.checks.length>100||!suite.checks.every(c=>record(c)&&typeof c.name==='string'&&c.name.length<=128&&typeof c.status==='string'&&c.status.length<=64)))return false;
 }
 return r.lockDelta.every(d=>record(d)&&typeof d.path==='string'&&(d.before===null||typeof d.before==='string')&&(d.after===null||typeof d.after==='string')&&typeof d.metadataChanged==='boolean');
}
export const readyToApply=(v:LocalRun|null)=>!!v&&v.run.status==='prepared'&&v.run.validation.state==='passed'&&v.run.lockDelta.length>0&&signedId(v.run.artifacts?.manifest)&&signedId(v.run.artifacts?.lock);

export type LocalStatus={status:'prepared'|'blocked'|'applied_local'|'rolled_back'|'recovery_required';runId:string;planId:string;recoveryAvailable:boolean};
export function exactStatus(v:unknown,runId:string,planId?:string):v is LocalStatus{
 return record(v)&&v.runId===runId&&signedId(v.runId)&&signedId(v.planId)&&(!planId||v.planId===planId)&&typeof v.status==='string'&&['prepared','blocked','applied_local','rolled_back','recovery_required'].includes(v.status)&&typeof v.recoveryAvailable==='boolean'&&(!v.recoveryAvailable||v.status==='recovery_required');
}
export const recoveryPhrase=(runId:string)=>'RECOVER '+runId.slice(0,12);
export const recoveryAllowed=(status:LocalStatus|null,runId:string)=>!!status&&status.runId===runId&&status.status==='recovery_required'&&status.recoveryAvailable;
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
export type LocalVersionReview={lookupId:string;profile:LocalProfile;rows:LookupReviewRow[];confirmation:string};
export type LocalVersionRow={id:string;locked:string;versions:string[];recommended:string|null;status:'checked'|'unavailable'};
export type LocalVersionResult={lookupId:string;rows:LocalVersionRow[]};
export function exactVersionReview(v:unknown,rows:Row[],ids:string[]):v is LocalVersionReview{
 if(!record(v)||!signedId(v.lookupId)||v.confirmation!=='CHECK LOCAL NPM VERSIONS '+v.lookupId.slice(0,12)||!validProfile(v.profile)||!Array.isArray(v.rows)||ids.length<1||ids.length>20||new Set(ids).size!==ids.length||v.rows.length!==ids.length||new Set(v.rows.map(r=>r?.id)).size!==ids.length)return false;
 return v.rows.every(r=>record(r)&&ids.includes(r.id as string)&&rows.some(s=>s.id===r.id&&s.name===r.name&&s.category===r.category&&s.locked===r.locked&&s.declared===r.declared&&stable(r.locked)));
}
export function exactVersionResult(v:unknown,review:LocalVersionReview):v is LocalVersionResult{
 if(!record(v)||v.lookupId!==review.lookupId||!Array.isArray(v.rows)||v.rows.length!==review.rows.length||new Set(v.rows.map(r=>r?.id)).size!==review.rows.length)return false;
 return v.rows.every(r=>{
  if(!record(r)||!review.rows.some(s=>s.id===r.id&&s.locked===r.locked)||!stable(r.locked)||!Array.isArray(r.versions)||r.versions.length>500||new Set(r.versions).size!==r.versions.length||!r.versions.every(t=>stable(t)&&forward(r.locked as string,t))||!(r.recommended===null||stable(r.recommended)&&r.versions.includes(r.recommended)))return false;
  return r.status==='checked'||r.status==='unavailable'&&r.versions.length===0&&r.recommended===null;
 });
}
