import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import {hash,idFor,signature,readSmall,json,assertRealDirectory,git,checkPlanFresh,verifyProjectBinding,validateArtifact,repoScope} from '../../core/src/index.mjs';
import {verifyRun,checkoutSnapshot,runnerEnv,runChecks,requireNpmControls,commonDir,sameTrackedText,maintainEol} from './index.mjs';
import {inspectImpact,sourcePath} from './impact.mjs';
import {applyRepairTransaction,recoverRepairTransaction,loadRepairJournal} from './repair-transaction.mjs';
const fail=message=>{throw new Error(message)};
const maxSource=131072;
function tree(scope){
 const rows=git(scope.repo,['ls-tree','-r','-z','--full-tree',scope.commit],{binary:true,maxBuffer:16*1024*1024}).toString('utf8').split('\0').filter(Boolean);
 if(rows.length>5000)fail('Compatibility snapshot exceeds tracked file limit.');
 return new Map(rows.flatMap(row=>{const m=row.match(/^(100644|100755) blob ([a-f0-9]{40,64})\t([\s\S]+)$/);return m?[[m[3],m[2]]]:[]}));
}
function readSource(scope,name,files){
 if(!sourcePath(name)||!files.has(name))fail('Only existing, related source files are eligible: '+name);
 const oid=files.get(name),size=Number(git(scope.repo,['cat-file','-s',oid]).trim());if(!Number.isSafeInteger(size)||size>maxSource)fail('Source file exceeds repair limit.');
 const bytes=git(scope.repo,['cat-file','blob',oid],{binary:true,maxBuffer:maxSource});
 const text=bytes.toString('utf8');if(!Buffer.from(text,'utf8').equals(bytes)||text.includes('\0'))fail('Invalid source text.');
 return {bytes,text};
}
function approvedRun(store,runId){
 const run=store.get('runs',runId);verifyRun(store,run);const plan=store.get('plans',run.planId);verifyProjectBinding(store,plan);checkPlanFresh(plan);
 if(run.scope.repo!==plan.scope.repo||run.scope.commit!==plan.scope.commit||run.scope.branch!==plan.scope.branch||idFor(run.changes)!==idFor(plan.changes))fail('Run is not bound to approved plan.');
 return {run,plan};
}
function repairable(run){
 const checks=run.validation.updated?.checks;
 return run.status==='compatibility_review_required'&&run.validation.baseline?.state==='passed'&&run.validation.updated?.state==='failed'&&checks?.[0]?.status==='passed'&&checks.slice(1).some(c=>c.status==='failed')&&!!run.artifactDir&&!!run.artifacts?.lock;
}
function artifactBytes(store,run){
 const root=assertRealDirectory(path.join(path.dirname(store.file('runs',run.id)),run.id)),dir=assertRealDirectory(path.join(root,'prepared'));
 if(path.resolve(run.artifactDir)!==dir)fail('Prepared artifact directory mismatch.');
 const manifest=readSmall(path.join(dir,'package.json')),lock=readSmall(path.join(dir,'package-lock.json'));
 if(hash(manifest)!==run.artifacts?.manifest||hash(lock)!==run.artifacts?.lock)fail('Prepared package artifacts were changed.');
 return {manifest,lock};
}
export function compatibilityContext(store,runId){
 const {run,plan}=approvedRun(store,runId),impact=inspectImpact(plan),files=tree(plan.scope),sourceCandidates=[];
 for(const usage of impact){for(const name of usage.paths.slice(0,10)){if(sourceCandidates.length>=100)break;try{const original=readSource(plan.scope,name,files);if(related(original.text,usage.package))sourceCandidates.push({path:name,package:usage.package,beforeHash:hash(original.bytes)})}catch{/* unsupported source omitted */}}}
 return {runId,planId:plan.id,branch:plan.scope.branch,commit:plan.scope.commit,repairEligible:repairable(run),validation:run.validation.state,
  failedChecks:(run.validation.updated?.checks??[]).filter(c=>c.status==='failed').map(c=>({name:c.name,exitCode:c.exitCode})),
  packages:impact,sourceCandidates,review:'Inspect official migration guides for approved versions and related usages. Source changes require a minimal reviewed candidate and passing isolated checks. No files, source text or raw diagnostic output are sent automatically.'};
}
function span(before,after){
 const a=before.replace(/\r\n/g,'\n').split('\n'),b=after.replace(/\r\n/g,'\n').split('\n');let prefix=0,suffix=0;
 while(prefix<a.length&&prefix<b.length&&a[prefix]===b[prefix])prefix++;
 while(suffix<a.length-prefix&&suffix<b.length-prefix&&a[a.length-1-suffix]===b[b.length-1-suffix])suffix++;
 return {start:prefix+1,removed:a.slice(prefix,a.length-suffix),added:b.slice(prefix,b.length-suffix),changedLines:a.length-prefix-suffix+b.length-prefix-suffix};
}
function dangerousIncrease(before,after){
 // Conservative static boundary, not a semantic proof. New network/process/eval/credential access is out of scope.
 const patterns=[/\beval\s*\(/g,/\bnew\s+Function\s*\(/g,/\bchild_process\b/g,/\bprocess\.env\b/g,/\bfetch\s*\(/g,/\bdangerouslySetInnerHTML\b/g,/\bexec(?:File|Sync)?\s*\(/g,/\b(?:http|https)\.request\s*\(/g];
 return patterns.some(p=>(after.match(p)||[]).length>(before.match(p)||[]).length);
}
function related(text,pkg){
 return text.includes("'"+pkg+"'")||text.includes('"'+pkg+'"')||text.includes("'"+pkg+'/')||text.includes('"'+pkg+'/')||text.includes('`'+pkg+'`');
}
function validateEdits(plan,edits){
 if(!Array.isArray(edits)||edits.length<1||edits.length>5)fail('Choose 1-5 minimal existing related source files.');
 const files=tree(plan.scope),seen=new Set(),result=[];
 for(const edit of edits){
  if(!edit||typeof edit!=='object'||Array.isArray(edit)||Object.keys(edit).some(k=>!['path','package','beforeHash','replacement','reason','afterHash','changedLines'].includes(k))||typeof edit.path!=='string'||typeof edit.package!=='string'||typeof edit.replacement!=='string'||typeof edit.reason!=='string'||!edit.reason.trim()||edit.reason.length>400)fail('Invalid repair edit.');
  if(seen.has(edit.path.toLowerCase())||!plan.changes.some(c=>c.name===edit.package))fail('Duplicate file or package not approved.');seen.add(edit.path.toLowerCase());
  const original=readSource(plan.scope,edit.path,files);if(hash(original.bytes)!==edit.beforeHash)fail('Source digest changed; re-inspect the exact branch.');
  if(!related(original.text,edit.package))fail('Source file lacks a direct reference to the approved package; broaden only through separate review.');
  const next=Buffer.from(edit.replacement,'utf8');if(!next.length||next.length>maxSource||edit.replacement.includes('\0')||dangerousIncrease(original.text,edit.replacement))fail('Candidate is outside minimal safe source limits.');
  const changed=span(original.text,edit.replacement).changedLines;if(changed<1||changed>80)fail('Candidate exceeds minimal changed-line budget or has no substantive source change.');
  result.push({path:edit.path,package:edit.package,beforeHash:edit.beforeHash,afterHash:hash(next),replacement:edit.replacement,reason:edit.reason,changedLines:changed});
 }
 if(result.reduce((sum,e)=>sum+e.changedLines,0)>120)fail('Total source change budget exceeded.');
 return result.sort((a,b)=>a.path.localeCompare(b.path));
}
export function createRepairCandidate(store,runId,edits){
 const {run,plan}=approvedRun(store,runId);
 if(!repairable(run))fail('Source repair requires passed baseline, installed approved versions and a failed updated project check; a healthy update needs no source edit.');
 artifactBytes(store,run);
 const body={schema:1,runId,planId:plan.id,scope:plan.scope,createdAt:new Date().toISOString(),edits:validateEdits(plan,edits)};
 const candidate=validateArtifact('repairCandidates',{...body,id:idFor(body)});store.put('repairCandidates',candidate);return candidate;
}
function reviewedCandidate(store,candidateId){
 const candidate=store.get('repairCandidates',candidateId),{run,plan}=approvedRun(store,candidate.runId);
 if(!repairable(run)||candidate.planId!==plan.id||idFor(candidate.scope)!==idFor(plan.scope)||idFor(validateEdits(plan,candidate.edits))!==idFor(candidate.edits))fail('Repair candidate is not current or permitted.');
 return {candidate,run,plan,artifacts:artifactBytes(store,run)};
}
export function repairDiff(store,id){
 const {candidate,plan}=reviewedCandidate(store,id),files=tree(plan.scope);
 return {candidateId:id,branch:plan.scope.branch,changes:candidate.edits.map(e=>{const original=readSource(plan.scope,e.path,files);return {path:e.path,package:e.package,reason:e.reason,beforeHash:e.beforeHash,afterHash:e.afterHash,changedLines:e.changedLines,diff:span(original.text,e.replacement)}}),warning:'Human review must confirm migration evidence and unchanged business logic. Tests alone cannot prove equivalence.'};
}
function verifySnapshot(dest,expected){
 for(const [rel,digest] of expected){const f=path.join(dest,...rel.split('/'));assertRealDirectory(path.dirname(f));if(hash(readSmall(f))!==digest)fail('Validation changed a tracked file: '+rel)}
}
export function validateRepair(store,candidateId,confirmation){
 const {candidate,plan,run,artifacts}=reviewedCandidate(store,candidateId);
 if(confirmation!=='VALIDATE REPAIR '+candidateId.slice(0,12))fail('Repair validation requires explicit trusted-check and exact diff confirmation.');
 const id=crypto.randomBytes(32).toString('hex'),dir=path.join(path.dirname(store.file('repairs',id)),id);fs.mkdirSync(dir,{mode:0o700});const job=path.join(dir,'job');fs.mkdirSync(job,{mode:0o700});
 let body={schema:1,id,repairCandidateId:candidate.id,runId:run.id,planId:plan.id,scope:plan.scope,sourcePaths:candidate.edits.map(e=>e.path),createdAt:new Date().toISOString(),status:'blocked',validation:{state:'failed',baseline:run.validation.baseline,updated:{state:'not_run',reason:'Repair checks did not finish.'}}};
 try{
  const next=path.join(job,'updated');fs.mkdirSync(next);checkoutSnapshot(plan.scope,next);
  fs.writeFileSync(path.join(next,'package.json'),artifacts.manifest);fs.writeFileSync(path.join(next,'package-lock.json'),artifacts.lock);
  for(const e of candidate.edits){const f=path.join(next,...e.path.split('/'));assertRealDirectory(path.dirname(f));if(hash(readSmall(f))!==e.beforeHash)fail('Snapshot source digest differs.');fs.writeFileSync(f,e.replacement,'utf8')}
  const expected=new Map([...tree(plan.scope).keys()].map(rel=>[rel,hash(readSmall(path.join(next,...rel.split('/'))))]));
  const env=runnerEnv(job);requireNpmControls(next,env);
  const updated=runChecks(next,json(artifacts.manifest,'approved manifest'),env);
  verifySnapshot(next,expected);checkPlanFresh(plan);verifyProjectBinding(store,plan);
  body.validation={state:updated.state==='passed'?'passed':'failed',baseline:run.validation.baseline,updated};
  if(updated.state==='passed')body.status='validated';
 }catch{body.status='blocked';body.note='Validation did not establish a safe compatible result. Inspect the original run and candidate locally.'}
 finally{try{const expected=path.join(assertRealDirectory(dir),'job');if(assertRealDirectory(job)!==expected)fail('Unsafe repair cleanup path.');fs.rmSync(expected,{recursive:true,force:true,maxRetries:2})}catch{body.note='Temporary repair validation files require inspection.'}}
 const repair=validateArtifact('repairs',{...body,signature:signature(store,body)});store.put('repairs',repair);return repair;
}
function checkedRepair(store,id){
 const repair=store.get('repairs',id),{signature:sig,...body}=repair;
 if(!crypto.timingSafeEqual(Buffer.from(sig,'hex'),Buffer.from(signature(store,body),'hex')))fail('Repair result integrity mismatch.');
 const reviewed=reviewedCandidate(store,repair.repairCandidateId);
 if(repair.status!=='validated'||repair.planId!==reviewed.plan.id||repair.runId!==reviewed.run.id||idFor(repair.scope)!==idFor(reviewed.plan.scope)||idFor(repair.sourcePaths)!==idFor(reviewed.candidate.edits.map(e=>e.path)))fail('Repair is not eligible to apply.');
 return {...reviewed,repair};
}
export function applyRepair(store,id,{worktree,confirmation}){
 const {repair,candidate,plan,artifacts}=checkedRepair(store,id),{ctx}=checkPlanFresh(plan);
 if(confirmation!=='APPLY REPAIR '+id.slice(0,12))fail('Repair application confirmation mismatch.');
 const target=repoScope(worktree||plan.scope.repo,plan.scope.branch);
 if(target.checkedOut!==plan.scope.branch||target.commit!==plan.scope.commit||target.dirty||commonDir(target.repo)!==commonDir(plan.scope.repo))fail('Repair requires clean exact selected worktree. No branch switch performed.');
 const files=tree(plan.scope);
 const inputs=[{path:'package.json',original:ctx.manifestRaw,updated:artifacts.manifest},{path:'package-lock.json',original:ctx.lockRaw,updated:artifacts.lock},...candidate.edits.map(e=>({path:e.path,original:readSource(plan.scope,e.path,files).bytes,updated:Buffer.from(e.replacement,'utf8')}))];
 const snapshots=inputs.map(e=>{const f=path.join(target.repo,...e.path.split('/'));assertRealDirectory(path.dirname(f));const before=readSmall(f);if(!sameTrackedText(before,e.original))fail('Working source differs from approved snapshot: '+e.path);return {path:e.path,before,after:maintainEol(e.updated,before)}});
 return applyRepairTransaction(store,plan,repair,target,snapshots);
}
export function recoverRepair(store,id,{worktree,confirmation}){
 const {repair,plan}=checkedRepair(store,id);
 if(confirmation!=='RECOVER REPAIR '+id.slice(0,12)||!worktree)fail('Repair recovery requires exact confirmation and worktree.');
 return recoverRepairTransaction(store,plan,repair,worktree);
}

export function getRepairAppliedEvidence(store,id){
 const {repair,plan}=checkedRepair(store,id),journal=loadRepairJournal(store,repair);
 if(journal.outcome!=='applied'||!journal.outcomeAt)fail('No verified successful repair apply journal.');
 return {planId:plan.id,...journal.body.target,completedAt:journal.outcomeAt};
}
