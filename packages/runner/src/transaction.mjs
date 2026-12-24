import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import {assertRealDirectory,readSmall,json,hash,idFor,signature} from '../../core/src/artifact-store.mjs';

const names=Object.freeze({manifest:'package.json',lock:'package-lock.json'});
const hex64=/^[a-f0-9]{64}$/;
const hex16=/^[a-f0-9]{16}$/;
const token=()=>crypto.randomBytes(8).toString('hex');
const fail=message=>{throw new Error(message)};
function journalDir(store,runId){
 const runs=path.dirname(store.file('runs',runId));
 return path.join(assertRealDirectory(path.join(runs,runId)),'apply-journal');
}
function durableWrite(file,bytes){
 const fd=fs.openSync(file,'wx',0o600);
 try{fs.writeFileSync(fd,bytes);fs.fsyncSync(fd)}finally{fs.closeSync(fd)}
}
function flushDirectory(dir){
 // Windows does not generally permit directory fsync via Node. File flushes
 // still occur before rename; power-loss durability depends on filesystem.
 if(process.platform==='win32')return;
 const fd=fs.openSync(dir,'r');
 try{fs.fsyncSync(fd)}finally{fs.closeSync(fd)}
}
function writeSigned(store,dir,name,body){
 const dest=path.join(dir,name),temp=path.join(dir,'.'+name+'-'+token());
 if(fs.existsSync(dest))fail('Recovery record already exists.');
 try{
  durableWrite(temp,JSON.stringify({...body,signature:signature(store,body)},null,2)+'\n');
  if(fs.existsSync(dest))fail('Recovery record already exists.');
  fs.renameSync(temp,dest);flushDirectory(dir);
 }finally{try{fs.unlinkSync(temp)}catch(e){if(e.code!=='ENOENT')throw e}}
}
function readSigned(store,file){
 const obj=json(readSmall(file),'signed transaction record'),{signature:sig,...body}=obj;
 if(typeof sig!=='string'||!hex64.test(sig)||!crypto.timingSafeEqual(Buffer.from(sig,'hex'),Buffer.from(signature(store,body),'hex')))fail('Recovery record integrity mismatch.');
 return body;
}
function knownHash(value){return typeof value==='string'&&hex64.test(value)}
function knownTarget(target){return target&&typeof target.repo==='string'&&typeof target.branch==='string'&&/^(?:[a-f0-9]{40}|[a-f0-9]{64})$/.test(target.commit)}
function verifyJournalShape(body,run){
 if(body.schema!==1||body.runId!==run.id||body.planId!==run.planId||!knownTarget(body.target)||body.target.branch!==run.scope.branch||body.target.commit!==run.scope.commit||!Number.isInteger(body.writerPid)||body.writerPid<1||body.writerPid>2147483647||typeof body.nonce!=='string'||!hex16.test(body.nonce)||typeof body.createdAt!=='string')fail('Invalid recovery journal metadata.');
 for(const key of Object.keys(names)){const entry=body.files?.[key];if(!entry||!knownHash(entry.before)||!knownHash(entry.after))fail('Invalid recovery file digests.')}
}
function backupPaths(dir,key){return {before:path.join(dir,key+'.before'),after:path.join(dir,key+'.after')}}
function verifyBackups(dir,body){
 const bytes={};
 for(const key of Object.keys(names)){
  const files=backupPaths(dir,key),before=readSmall(files.before),after=readSmall(files.after);
  if(hash(before)!==body.files[key].before||hash(after)!==body.files[key].after)fail('Recovery backup integrity mismatch: '+names[key]);
  bytes[key]={before,after};
 }
 return bytes;
}
function outcomeRecord(store,dir,body){
 const file=path.join(dir,'outcome.json');if(!fs.existsSync(file))return null;
 const result=readSigned(store,file);
 if(result.schema!==1||result.runId!==body.runId||result.journalId!==idFor(body)||!['applied','rolled_back'].includes(result.status)||typeof result.completedAt!=='string'||!Number.isFinite(Date.parse(result.completedAt)))fail('Invalid recovery outcome.');
 return result;
}
function outcome(store,dir,body){return outcomeRecord(store,dir,body)?.status??null}
export function beginJournal(store,run,target,original,updated){
 const dir=journalDir(store,run.id);
 // An existing journal (even incomplete) is never overwritten or replayed.
 try{fs.mkdirSync(dir,{mode:0o700})}catch(e){if(e.code==='EEXIST')fail('An apply journal already exists; inspect the run or recover an interrupted update. Rescan for a new apply.');throw e}assertRealDirectory(dir);flushDirectory(path.dirname(dir));
 const body={schema:1,runId:run.id,planId:run.planId,target:{repo:target.repo,branch:target.branch,commit:target.commit},writerPid:process.pid,nonce:token(),createdAt:new Date().toISOString(),files:{}};
 for(const key of Object.keys(names)){
  const paths=backupPaths(dir,key),before=original[key],after=updated[key];
  if(!Buffer.isBuffer(before)||!Buffer.isBuffer(after))fail('Recovery requires exact byte snapshots.');
  durableWrite(paths.before,before);durableWrite(paths.after,after);body.files[key]={before:hash(before),after:hash(after)};
 }
 verifyJournalShape(body,run);writeSigned(store,dir,'journal.json',body);
 return loadJournal(store,run);
}
export function loadJournal(store,run){
 const dir=assertRealDirectory(journalDir(store,run.id));
 const body=readSigned(store,path.join(dir,'journal.json'));verifyJournalShape(body,run);
 const completed=outcomeRecord(store,dir,body);
 return {dir,body,bytes:verifyBackups(dir,body),outcome:completed?.status??null,outcomeAt:completed?.completedAt??null};
}
export function finishJournal(store,journal,status){
 if(!['applied','rolled_back'].includes(status))fail('Invalid recovery outcome.');
 if(outcome(store,journal.dir,journal.body)!==null)fail('Recovery transaction already finalized.');
 writeSigned(store,journal.dir,'outcome.json',{schema:1,runId:journal.body.runId,journalId:idFor(journal.body),status,completedAt:new Date().toISOString()});
 if(outcome(store,journal.dir,journal.body)!==status)fail('Recovery outcome readback failed.');
}
function alive(pid){
 try{process.kill(pid,0);return true}catch(e){if(e.code==='ESRCH')return false;if(e.code==='EPERM')return true;throw e}
}
function attemptName(name,nonce){
 const m=name.match(new RegExp('^recovery-'+nonce+'-([1-9][0-9]{0,9})-[a-f0-9]{16}\\.lock$'));
 if(!m)return null;const pid=Number(m[1]);if(pid>2147483647)fail('Invalid recovery lock PID.');return pid;
}
export function withRecoveryLease(journal,fn){
 if(journal.outcome)fail('Recovery transaction already finalized: '+journal.outcome);
 if(alive(journal.body.writerPid))fail('Original update process is still running (or PID has been reused). Close it before recovery.');
 const name='recovery-'+journal.body.nonce+'-'+process.pid+'-'+token()+'.lock';
 const lease=path.join(journal.dir,name);durableWrite(lease,String(process.pid));
 try{
  for(const other of fs.readdirSync(journal.dir)){if(other===name)continue;const pid=attemptName(other,journal.body.nonce);if(pid&&alive(pid))fail('Another recovery process is active.')}
  return fn();
 }finally{try{fs.unlinkSync(lease)}catch(e){if(e.code!=='ENOENT')throw e}}
}
export function upgradeTempPaths(journal){
 const {repo}=journal.body.target,{nonce}=journal.body;
 return {manifest:path.join(repo,'.branchmint-'+nonce+'-pkg'),lock:path.join(repo,'.branchmint-'+nonce+'-lock')};
}
export function isJournalTemp(journal,name){
 const prefix='.branchmint-'+journal.body.nonce+'-';
 return name===prefix+'pkg'||name===prefix+'lock'||new RegExp('^\\.branchmint-'+journal.body.nonce+'-recover-[a-f0-9]{16}-(?:pkg|lock)$').test(name);
}
export function stageUpgrade(file,bytes){durableWrite(file,bytes)}
export function replaceDurably(from,to){
 // Git's index may trust size plus whole-second timestamps on Windows. A
 // same-size atomic replacement must have a distinct mtime before the rename,
 // without editing the index or staging the user's files.
 const original=fs.existsSync(to)?fs.statSync(to):null,staged=fs.statSync(from);
 if(original&&Math.floor(original.mtimeMs/1000)===Math.floor(staged.mtimeMs/1000)){
  const modified=new Date(staged.mtimeMs-2000);
  fs.utimesSync(from,staged.atime,modified);
  if(Math.floor(fs.statSync(from).mtimeMs/1000)===Math.floor(original.mtimeMs/1000))fail('Could not distinguish staged file timestamp.');
  const fd=fs.openSync(from,'r+');try{fs.fsyncSync(fd)}finally{fs.closeSync(fd)}
 }
 fs.renameSync(from,to);flushDirectory(path.dirname(to))
}
function readKnown(journal,key){
 const target=path.join(journal.body.target.repo,names[key]),bytes=readSmall(target),digest=hash(bytes),expected=journal.body.files[key];
 if(digest!==expected.before&&digest!==expected.after)fail('Recovery refused: '+names[key]+' contains unrelated changes.');
 return {target,digest};
}
export function restoreKnown(journal,assertTarget){
 if(journal.outcome)fail('Recovery transaction already finalized: '+journal.outcome);
 // Refuse all writes if either file is unrelated; recheck before every rename.
 assertTarget();
 for(const key of Object.keys(names))readKnown(journal,key);
 for(const key of Object.keys(names)){
  assertTarget();const current=readKnown(journal,key),expected=journal.body.files[key];
  if(current.digest===expected.before)continue;
  const temp=path.join(journal.body.target.repo,'.branchmint-'+journal.body.nonce+'-recover-'+token()+'-'+(key==='manifest'?'pkg':'lock'));
  try{
   durableWrite(temp,journal.bytes[key].before);assertTarget();
   for(const item of Object.keys(names))readKnown(journal,item);
   if(readKnown(journal,key).digest!==expected.after)fail('Recovery target changed concurrently.');
   replaceDurably(temp,current.target);
   if(readKnown(journal,key).digest!==expected.before)fail('Recovery readback mismatch: '+names[key]);
  }finally{try{fs.unlinkSync(temp)}catch(e){if(e.code!=='ENOENT')throw e}}
 }
 assertTarget();for(const key of Object.keys(names))if(readKnown(journal,key).digest!==journal.body.files[key].before)fail('Recovery incomplete.');
 const leftovers=[];
 for(const name of fs.readdirSync(journal.body.target.repo)){
  if(!isJournalTemp(journal,name))continue;
  const target=path.join(journal.body.target.repo,name);
  const key=name.endsWith('-pkg')?'manifest':'lock';
  const expected=name.includes('-recover-')?journal.body.files[key].before:journal.body.files[key].after;
  try{if(hash(readSmall(target))===expected)fs.unlinkSync(target);else leftovers.push(name)}catch{leftovers.push(name)}
 }
 return {restoredFiles:Object.values(names),leftoverTemps:leftovers};
}
