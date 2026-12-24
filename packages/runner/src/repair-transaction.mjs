import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import {assertRealDirectory,readSmall,json,hash,idFor,signature,git,repoScope} from '../../core/src/index.mjs';
import {commonDir,safeRel} from './index.mjs';
import {withRecoveryLease,stageUpgrade,replaceDurably,finishJournal} from './transaction.mjs';

const token=()=>crypto.randomBytes(8).toString('hex');
const hex=/^[a-f0-9]{64}$/;
function fail(msg){throw new Error(msg)}
function exactPaths(repair){return ['package.json','package-lock.json',...repair.sourcePaths]}
function journalDir(store,repair){return path.join(assertRealDirectory(path.join(path.dirname(store.file('repairs',repair.id)),repair.id)),'apply-journal')}
function readSigned(store,file){
 const {signature:sig,...body}=json(readSmall(file),'repair transaction');
 if(typeof sig!=='string'||!hex.test(sig)||!crypto.timingSafeEqual(Buffer.from(sig,'hex'),Buffer.from(signature(store,body),'hex')))fail('Repair recovery record integrity mismatch.');
 return body;
}
function writeSigned(store,dir,file,body){
 const target=path.join(dir,file),temp=target+'.'+token()+'.tmp';
 if(fs.existsSync(target))fail('Repair journal already exists.');
 try{stageUpgrade(temp,Buffer.from(JSON.stringify({...body,signature:signature(store,body)},null,2)+'\n'));replaceDurably(temp,target)}
 finally{try{fs.unlinkSync(temp)}catch(e){if(e.code!=='ENOENT')throw e}}
}
function targetFile(root,relative){
 if(!safeRel(relative))fail('Invalid repair file path.');
 const full=path.join(root,...relative.split('/'));assertRealDirectory(path.dirname(full));return full;
}
function tempRelative(entry,nonce,recover=''){
 const dir=path.posix.dirname(entry.path),name='.branchmint-repair-'+nonce+(recover?'-recover-'+recover:'')+'-'+entry.index;
 return dir==='.'?name:dir+'/'+name;
}
function validateBody(body,repair){
 if(body.schema!==2||body.runId!==repair.id||body.planId!==repair.planId||body.candidateId!==repair.repairCandidateId||typeof body.target?.repo!=='string'||body.target.branch!==repair.scope.branch||body.target.commit!==repair.scope.commit||!/^[a-f0-9]{16}$/.test(body.nonce)||!Number.isSafeInteger(body.writerPid)||body.writerPid<=0||!Array.isArray(body.files))fail('Invalid repair journal metadata.');
 const names=exactPaths(repair);
 if(body.files.length!==names.length||body.files.some((f,i)=>f.path!==names[i]||f.index!==i||!safeRel(f.path)||!hex.test(f.before)||!hex.test(f.after))||new Set(names.map(n=>n.toLowerCase())).size!==names.length)fail('Invalid repair journal file set.');
}
function readBackups(dir,body){return body.files.map(f=>{
 const before=readSmall(path.join(dir,f.index+'.before')),after=readSmall(path.join(dir,f.index+'.after'));
 if(hash(before)!==f.before||hash(after)!==f.after)fail('Repair backup integrity mismatch: '+f.path);
 return {before,after};
})}
export function loadRepairJournal(store,repair){
 const dir=assertRealDirectory(journalDir(store,repair)),body=readSigned(store,path.join(dir,'journal.json'));validateBody(body,repair);
 let outcome=null,outcomeAt=null;const file=path.join(dir,'outcome.json');
 if(fs.existsSync(file)){const done=readSigned(store,file);if(done.schema!==1||done.runId!==repair.id||done.journalId!==idFor(body)||!['applied','rolled_back'].includes(done.status)||!Number.isFinite(Date.parse(done.completedAt)))fail('Invalid repair journal outcome.');outcome=done.status;outcomeAt=done.completedAt}
 return {dir,body,bytes:readBackups(dir,body),outcome,outcomeAt};
}
function begin(store,repair,target,files){
 const dir=journalDir(store,repair);
 try{fs.mkdirSync(dir,{mode:0o700})}catch(e){if(e.code==='EEXIST')fail('Repair apply journal already exists; inspect or recover.');throw e}
 assertRealDirectory(dir);
 const body={schema:2,runId:repair.id,planId:repair.planId,candidateId:repair.repairCandidateId,target:{repo:target.repo,branch:target.branch,commit:target.commit},writerPid:process.pid,nonce:token(),createdAt:new Date().toISOString(),files:files.map((f,index)=>({path:f.path,index,before:hash(f.before),after:hash(f.after)}))};
 validateBody(body,repair);
 for(let i=0;i<files.length;i++){stageUpgrade(path.join(dir,i+'.before'),files[i].before);stageUpgrade(path.join(dir,i+'.after'),files[i].after)}
 writeSigned(store,dir,'journal.json',body);return loadRepairJournal(store,repair);
}
function matchTemp(journal,name){
 for(const f of journal.body.files){
  if(name===tempRelative(f,journal.body.nonce))return {f,digest:f.after};
  const prefix=path.posix.dirname(f.path)==='.'?'':path.posix.dirname(f.path)+'/';
  if(name.startsWith(prefix)&&new RegExp('^\\.branchmint-repair-'+journal.body.nonce+'-recover-[a-f0-9]{16}-'+f.index+'$').test(name.slice(prefix.length)))return {f,digest:f.before};
 }
 return null;
}
function assertTarget(plan,journal,worktree){
 const target=repoScope(worktree,plan.scope.branch),binding=journal.body.target;
 if(target.repo!==binding.repo||target.commit!==binding.commit||target.checkedOut!==binding.branch||commonDir(target.repo)!==commonDir(plan.scope.repo))fail('Repair recovery requires the exact original repository, branch and base commit.');
 const paths=new Set(journal.body.files.map(f=>f.path));
 const entries=git(target.repo,['status','--porcelain','-z','--untracked-files=all']).split('\0').filter(Boolean);
 for(const entry of entries){const code=entry.slice(0,2),name=entry.slice(3);if(code===' M'&&paths.has(name))continue;if(code==='??'&&matchTemp(journal,name))continue;fail('Staged or unrelated edits prevent safe repair application/recovery.')}
 return target;
}
function known(journal,f){
 const file=targetFile(journal.body.target.repo,f.path),digest=hash(readSmall(file));
 if(digest!==f.before&&digest!==f.after)fail('Repair target contains unrelated edits: '+f.path);
 return {file,digest};
}
function cleanup(journal){
 const leftovers=[];
 for(const f of journal.body.files){
  const dir=path.dirname(targetFile(journal.body.target.repo,f.path));
  for(const name of fs.readdirSync(dir)){
   const rel=path.posix.dirname(f.path)==='.'?name:path.posix.dirname(f.path)+'/'+name;
   const m=matchTemp(journal,rel);if(!m||m.f.index!==f.index)continue;
   const full=targetFile(journal.body.target.repo,rel);
   try{if(hash(readSmall(full))===m.digest)fs.unlinkSync(full);else leftovers.push(rel)}catch{leftovers.push(rel)}
  }
 }
 return leftovers;
}
function restore(plan,journal,worktree){
 if(journal.outcome)fail('Repair transaction already finalized.');
 assertTarget(plan,journal,worktree);for(const f of journal.body.files)known(journal,f);
 for(const f of journal.body.files){
  assertTarget(plan,journal,worktree);const current=known(journal,f);if(current.digest===f.before)continue;
  const temp=targetFile(journal.body.target.repo,tempRelative(f,journal.body.nonce,token()));
  try{stageUpgrade(temp,journal.bytes[f.index].before);assertTarget(plan,journal,worktree);for(const entry of journal.body.files)known(journal,entry);if(known(journal,f).digest!==f.after)fail('Repair target changed concurrently.');replaceDurably(temp,current.file);if(known(journal,f).digest!==f.before)fail('Repair rollback readback failed.')}
  finally{try{if(fs.existsSync(temp)&&hash(readSmall(temp))===f.before)fs.unlinkSync(temp)}catch{/* keep unverified temp */}}
 }
 assertTarget(plan,journal,worktree);for(const f of journal.body.files)if(known(journal,f).digest!==f.before)fail('Repair rollback incomplete.');
 return cleanup(journal);
}
export function applyRepairTransaction(store,plan,repair,target,files){
 const journal=begin(store,repair,target,files);
 try{
  for(const f of journal.body.files)stageUpgrade(targetFile(target.repo,tempRelative(f,journal.body.nonce)),journal.bytes[f.index].after);
  for(const f of journal.body.files){
   assertTarget(plan,journal,target.repo);
   for(const item of journal.body.files){const expected=item.index<f.index?item.after:item.before;if(known(journal,item).digest!==expected)fail('Repair target changed before replacement.')}
   const temp=targetFile(target.repo,tempRelative(f,journal.body.nonce));if(hash(readSmall(temp))!==f.after)fail('Repair stage was modified.');
   replaceDurably(temp,targetFile(target.repo,f.path));if(known(journal,f).digest!==f.after)fail('Repair apply readback mismatch.');
  }
  assertTarget(plan,journal,target.repo);for(const f of journal.body.files)if(known(journal,f).digest!==f.after)fail('Repair apply incomplete.');
 }catch(e){
  try{restore(plan,journal,target.repo);finishJournal(store,journal,'rolled_back')}catch{fail('Repair interrupted; safe rollback not verified. Preserve journal and use repair-recover for '+repair.id)}
  throw e;
 }
 finishJournal(store,journal,'applied');
 return {status:'applied_local',repairId:repair.id,branch:target.branch,changedFiles:exactPaths(repair),sourceEdits:repair.sourcePaths.length,committed:false,pushed:false};
}
export function recoverRepairTransaction(store,plan,repair,worktree){
 const journal=loadRepairJournal(store,repair);
 return withRecoveryLease(journal,()=>{const current=loadRepairJournal(store,repair);if(current.outcome)fail('Repair transaction already finalized.');const leftovers=restore(plan,current,worktree);finishJournal(store,current,'rolled_back');return {status:'recovered_local',repairId:repair.id,restoredFiles:exactPaths(repair),leftoverTemps:leftovers,committed:false,pushed:false}});
}
