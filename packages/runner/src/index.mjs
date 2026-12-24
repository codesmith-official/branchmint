import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { spawnSync } from 'node:child_process';
import {inspectImpact} from './impact.mjs';
export {inspectImpact} from './impact.mjs';
export {compatibilityContext,createRepairCandidate,repairDiff,validateRepair,applyRepair,recoverRepair,getRepairAppliedEvidence} from './compatibility.mjs';
import {beginJournal,loadJournal,finishJournal,withRecoveryLease,upgradeTempPaths,isJournalTemp,stageUpgrade,replaceDurably,restoreKnown} from './transaction.mjs';
import {LIMIT,PUBLIC,DIRECT,own,fail,now,json,readSmall,depsObject,safeVersion,stable,cleanRange,rootLocked,lockMatches,overrideEntries,isPackage,isPublicLockEntry,signature,git,canonical,hash,repoScope,checkPlanFresh,verifyReceipt,assertRealDirectory,validateArtifact,verifyProjectBinding} from '../../core/src/index.mjs';
function npmCli(){
 const candidates=[process.env.npm_execpath,path.join(path.dirname(process.execPath),'node_modules','npm','bin','npm-cli.js'),path.resolve(path.dirname(process.execPath),'../lib/node_modules/npm/bin/npm-cli.js')].filter(Boolean);
 for(const dir of (process.env.PATH||'').split(path.delimiter)){try{const f=fs.realpathSync.native(path.join(dir,process.platform==='win32'?'npm.cmd':'npm'));if(f.endsWith('npm-cli.js'))candidates.push(f);else candidates.push(path.join(dir,'node_modules','npm','bin','npm-cli.js'))}catch{}}
 for(const f of candidates){try{if(fs.statSync(f).isFile()&&f.endsWith('npm-cli.js'))return f}catch{}}
 fail('npm CLI could not be resolved. Install supported Node.js with npm and retry.')
}
export function runnerEnv(runDir){
 const vars=['PATH','Path','SystemRoot','WINDIR','COMSPEC','PATHEXT','LANG','LC_ALL','TZ','HTTPS_PROXY','HTTP_PROXY','NO_PROXY','https_proxy','http_proxy','no_proxy','SSL_CERT_FILE','SSL_CERT_DIR','NODE_EXTRA_CA_CERTS','NODE_USE_ENV_PROXY'];
 const env={};for(const k of vars)if(process.env[k]!==undefined)env[k]=process.env[k];
 const home=path.join(runDir,'home');fs.mkdirSync(home,{recursive:true});const tmp=path.join(runDir,'tmp');fs.mkdirSync(tmp,{recursive:true});
 const cache=path.join(runDir,'npm-cache');fs.mkdirSync(cache,{recursive:true});
 const conf=path.join(home,'.npmrc'),globalConf=path.join(home,'global-npmrc');fs.writeFileSync(conf,'',{mode:0o600});fs.writeFileSync(globalConf,'',{mode:0o600});
 Object.assign(env,{HOME:home,USERPROFILE:home,APPDATA:home,LOCALAPPDATA:home,TEMP:tmp,TMP:tmp,TMPDIR:tmp,CI:'true',npm_config_cache:cache,npm_config_userconfig:conf,npm_config_globalconfig:globalConf,npm_config_registry:PUBLIC,npm_config_ignore_scripts:'true',npm_config_audit:'false',npm_config_fund:'false',npm_config_update_notifier:'false',npm_config_fetch_retries:'1'});
 return env
}
function runNpm(cwd,args,env,timeout=120000){
 const proc=spawnSync(process.execPath,[npmCli(),...args],{cwd,env,encoding:'utf8',timeout,maxBuffer:2*1024*1024,windowsHide:true,stdio:['ignore','pipe','pipe']});
 return {status:proc.status===0?'passed':'failed',exitCode:proc.status,signal:proc.signal||null,error:proc.error?String(proc.error.code||proc.error.message):null,summary:proc.status===0?null:String(proc.stderr||proc.stdout||'command failed').slice(-1800)}
}
const SAFE_NPM=['--ignore-scripts','--no-audit','--no-fund','--strict-ssl=true','--allow-git=none','--allow-remote=none','--allow-file=none','--allow-directory=none','--registry='+PUBLIC];
export function requireNpmControls(cwd,env){
 const r=spawnSync(process.execPath,[npmCli(),'config','ls','-l'],{cwd,env,encoding:'utf8',timeout:15000,maxBuffer:1024*1024});
 if(r.status!==0||!['allow-git','allow-remote','allow-file','allow-directory'].every(k=>new RegExp('^'+k+'\\s*=', 'm').test(r.stdout)))fail('npm lacks required supply-chain controls. Use a supported recent npm 11 release or newer.')
}
function publicLockOnly(lock){
 for(const [key,meta] of Object.entries(lock?.packages||{})){
  if(!key)continue;
  if(!safeVersion(own(meta,'version'))||!isPublicLockEntry(key,meta))fail('Unsupported or unverified public npm lock entry: '+key);
 }
}
function preflightPrepare(plan,ctx){
 if(plan.registry!=='public-npm')fail('Preparation requires a real explicitly authorized public npm scan, not fixture or offline data.');
 for(const k of DIRECT){for(const [name,spec] of Object.entries(depsObject(ctx.manifest,k))){if(!isPackage(name)||!cleanRange(spec)||(name.startsWith('@')&&!plan.allowedScopes.includes(name.split('/')[0])))fail('Non-public, non-registry or unauthorized scoped direct dependency: '+name)}}
 for(const row of overrideEntries(ctx.manifest.overrides)){if(!isPackage(row.name)||!cleanRange(row.declared)||(row.name.startsWith('@')&&!plan.allowedScopes.includes(row.name.split('/')[0])))fail('Unsupported or unauthorized override: '+row.name)}
 for(const key of ['bundleDependencies','bundledDependencies'])if(ctx.manifest[key])fail('Bundled dependencies unsupported in alpha.');
 publicLockOnly(ctx.lock);
}
function outputLockCheck(ctx,expected,after,changes){
 if(canonical(expected)!==canonical(after.manifest))fail('npm modified manifest beyond exact approved changes.');
 if(![2,3].includes(after.lock.lockfileVersion)||!lockMatches(after.manifest,after.lock))fail('Prepared lockfile root does not match approved manifest.');
 publicLockOnly(after.lock);
 const selected=new Set(changes.map(x=>x.category+':'+x.name));
 for(const k of DIRECT){for(const name of Object.keys(depsObject(ctx.manifest,k))){
  const old=rootLocked(ctx.lock,name),next=rootLocked(after.lock,name),selectedRow=changes.find(x=>x.category===k&&x.name===name);
  if(selected.has(k+':'+name)){if(next!==selectedRow.target)fail('Lock did not resolve approved target: '+name)}
  else if(old!==next)fail('Unapproved direct dependency resolution changed: '+name+' ('+old+' -> '+next+'). Approve related package only after review.')
 }}
 const before=ctx.lock.packages||{},end=after.lock.packages||{},keys=new Set([...Object.keys(before),...Object.keys(end)]),delta=[];
 for(const key of keys){if(!key)continue;const l=own(before,key),r=own(end,key);if(canonical(l??null)!==canonical(r??null))delta.push({path:key,before:own(l,'version')||null,after:own(r,'version')||null,metadataChanged:!!l&&!!r&&own(l,'version')===own(r,'version')})}
 return delta
}
export function safeRel(f){return typeof f==='string'&&f.length<=500&&!f.startsWith('/')&&!f.includes('\\')&&!f.includes(':')&&!f.includes('\0')&&f.split('/').every(x=>x&&x!=='.'&&x!=='..'&&x.toLowerCase()!=='.git'&&!/[<>:"|?*\x00-\x1f]/.test(x)&&!/[. ]$/.test(x)&&!(/^(con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/i.test(x)))}
export function checkoutSnapshot(scope,dest){
 const tree=git(scope.repo,['ls-tree','-r','-z','--full-tree',scope.commit],{binary:true,maxBuffer:16*1024*1024}).toString('utf8').split('\0').filter(Boolean);
 if(tree.length>5000)fail('Validation snapshot exceeds 5000 files.');
 let total=0;const seen=new Set();for(const row of tree){
  const m=row.match(/^(100644|100755) blob ([a-f0-9]{40,64})\t([\s\S]+)$/);
  if(!m)fail('Validation copy contains a submodule, symlink or unsupported entry.');
  const [,mode,oid,f]=m;if(!safeRel(f)||seen.has(f.toLowerCase()))fail('Unsafe/ambiguous validation file path.');seen.add(f.toLowerCase());
  if(f.split('/').includes('node_modules')||f.split('/').includes('.npmrc'))fail('Tracked node_modules or npm configuration prevents validation.');
  const size=Number(git(scope.repo,['cat-file','-s',oid]).trim());total+=size;if(size>LIMIT||total>80*1024*1024)fail('Validation snapshot file limit exceeded.');
  const destFile=path.join(dest,f);fs.mkdirSync(path.dirname(destFile),{recursive:true});fs.writeFileSync(destFile,git(scope.repo,['cat-file','blob',oid],{binary:true}),{mode:mode==='100755'?0o755:0o644,flag:'wx'});
 }
}
export function runChecks(dest,manifest,env){
 const names=['test','typecheck','lint','build'].filter(n=>typeof own(manifest.scripts,n)==='string');
 if(!names.length)return {state:'not_run',checks:[],reason:'No standard test/typecheck/lint/build script found.'};
 const install=runNpm(dest,['ci',...SAFE_NPM],env,180000);
 const checks=[{name:'npm ci (scripts disabled)',...install}];if(install.status!=='passed')return {state:'failed',checks};
 for(const name of names){const result=runNpm(dest,['run',name,'--ignore-scripts'],env,120000);checks.push({name,...result})}
 return {state:checks.every(c=>c.status==='passed')?'passed':'failed',checks}
}
function freshRunId(){return crypto.randomBytes(32).toString('hex')}
function signRun(store,body){return {...body,signature:signature(store,body)}}
export function verifyRun(store,run){run=validateArtifact('runs',run);const {signature:sig,...body}=run;if(!sig||!/^[a-f0-9]{64}$/.test(sig)||!crypto.timingSafeEqual(Buffer.from(sig,'hex'),Buffer.from(signature(store,body),'hex')))fail('Run integrity mismatch.');return body}
export function preparePlan(store,plan,receipt,{validate=false,checksConfirmation=null}={}){
 verifyProjectBinding(store,validateArtifact('plans',plan));verifyReceipt(store,plan,receipt);const {scope,ctx}=checkPlanFresh(plan);preflightPrepare(plan,ctx);
 if(validate&&checksConfirmation!=='RUN TRUSTED CHECKS '+plan.id.slice(0,12))fail('Running project scripts requires separate explicit approval. A snapshot is not a security sandbox.');
 const lease=path.join(path.dirname(store.file('receipts',receipt.id)),receipt.id+'.used');try{fs.writeFileSync(lease,now(),{flag:'wx',mode:0o600})}catch{fail('Approval already used; create a new receipt to retry.')}
 const id=freshRunId(),dir=path.join(path.dirname(store.file('runs',id)),id);fs.mkdirSync(dir,{mode:0o700});const job=path.join(dir,'job');fs.mkdirSync(job,{mode:0o700});
 let body={id,planId:plan.id,receiptId:receipt.id,createdAt:now(),scope:plan.scope,changes:plan.changes,status:'failed',validation:{state:'not_run'},artifactDir:null,sourceEdits:0};
 try{
  body.impact=inspectImpact(plan);
  const prepared=path.join(job,'prepared');fs.mkdirSync(prepared);const env=runnerEnv(job);requireNpmControls(prepared,env);
  const expected=structuredClone(ctx.manifest);
  for(const x of plan.changes)expected[x.category][x.name]=x.target; // explicit exact version
  fs.writeFileSync(path.join(prepared,'package.json'),JSON.stringify(expected,null,2)+'\n');fs.writeFileSync(path.join(prepared,'package-lock.json'),ctx.lockRaw);
  const resolved=runNpm(prepared,['install','--package-lock-only',...SAFE_NPM],env,180000);
  if(resolved.status!=='passed')fail('Lock resolution failed: '+(resolved.summary||resolved.error||resolved.exitCode));
  const packageBytes=readSmall(path.join(prepared,'package.json')),lockBytes=readSmall(path.join(prepared,'package-lock.json'));
  const after={manifest:json(packageBytes,'prepared package.json'),lock:json(lockBytes,'prepared package-lock.json')};
  const lockDelta=outputLockCheck(ctx,expected,after,plan.changes);
  const filesDir=path.join(dir,'prepared');fs.mkdirSync(filesDir,{mode:0o700});fs.writeFileSync(path.join(filesDir,'package.json'),packageBytes,{flag:'wx',mode:0o600});fs.writeFileSync(path.join(filesDir,'package-lock.json'),lockBytes,{flag:'wx',mode:0o600});
  body={...body,artifactDir:filesDir,artifacts:{manifest:hash(packageBytes),lock:hash(lockBytes)},lockDelta,status:'prepared',validation:{state:'not_run',reason:'Project validation not authorized. No checks were run.'}};
  if(validate){
   const base=path.join(job,'base-check'),next=path.join(job,'updated-check');fs.mkdirSync(base);fs.mkdirSync(next);checkoutSnapshot(scope,base);checkoutSnapshot(scope,next);fs.writeFileSync(path.join(next,'package.json'),packageBytes);fs.writeFileSync(path.join(next,'package-lock.json'),lockBytes);
   const baseline=runChecks(base,ctx.manifest,env),updated=baseline.state==='passed'?runChecks(next,after.manifest,env):{state:'not_run',reason:'Baseline did not pass.'};
   body.validation={state:baseline.state==='passed'&&updated.state==='passed'?'passed':baseline.state==='not_run'?'not_run':'failed',baseline,updated};
   if(body.validation.state==='failed'){body.status=baseline.state==='passed'?'compatibility_review_required':'baseline_failed';body.note='No source files edited. Review observed failures and approved package impact before proposing a minimal compatibility repair.'}
  }
  // Any concurrent branch movement invalidates the plan before the result is handed out.
  checkPlanFresh(plan);
 }catch(e){body.status='blocked';body.error=String(e.message||e).slice(0,2000)}
 finally{try{fs.rmSync(job,{recursive:true,force:true,maxRetries:2})}catch{body.cleanupWarning='Temporary validation files could not be completely removed; inspect run directory.'}}
 const run=validateArtifact('runs',signRun(store,body));store.put('runs',run);return run
}
export function commonDir(root){return fs.realpathSync.native(git(root,['rev-parse','--path-format=absolute','--git-common-dir']).trim())}
// Git can normalize CRLF to LF in committed blobs. Allow only exact byte-equivalent
// text after CRLF normalization, never arbitrary whitespace or JSON semantic changes.
function normalizeEol(buffer){
 const text=buffer.toString('utf8');if(!Buffer.from(text,'utf8').equals(buffer))fail('Invalid UTF-8 in manifest/lockfile.');
 return Buffer.from(text.replace(/\r\n/g,'\n'),'utf8')
}
export function sameTrackedText(working,committed){return working.equals(committed)||normalizeEol(working).equals(normalizeEol(committed))}
export function maintainEol(prepared,working){
 const text=working.toString('utf8'),lf=normalizeEol(prepared).toString('utf8');
 const uniformCrlf=text.includes('\r\n')&&!text.replace(/\r\n/g,'').includes('\n');
 return Buffer.from(uniformCrlf?lf.replace(/\n/g,'\r\n'):lf,'utf8')
}
function assertRecoveryTarget(plan,journal,worktree){
 const target=repoScope(worktree,plan.scope.branch),bound=journal.body.target;
 if(target.repo!==bound.repo||target.checkedOut!==bound.branch||target.commit!==bound.commit||commonDir(target.repo)!==commonDir(plan.scope.repo))
  fail('Recovery requires the exact original repository, selected branch and base commit.');
 // Permit only unstaged manifest/lock changes and this journal's own untracked temp files.
 // Staged edits, renames and unrelated changes must be handled manually.
 const entries=git(target.repo,['status','--porcelain','-z','--untracked-files=all']).split('\0').filter(Boolean);
 for(const entry of entries){
  const code=entry.slice(0,2),name=entry.slice(3);
  if(code===' M'&&['package.json','package-lock.json'].includes(name))continue;
  if(code==='??'&&isJournalTemp(journal,name))continue;
  fail('Recovery target contains staged or unrelated changes; inspect Git status.');
 }
 return target;
}
export function applyRun(store,plan,run,{worktree=plan.scope.repo,confirmation}={}){
 verifyRun(store,run);if(run.planId!==plan.id||run.status!=='prepared')fail('Run not eligible to apply. Resolve failures first.');verifyProjectBinding(store,validateArtifact('plans',plan));const {ctx}=checkPlanFresh(plan);
 const expectedPhrase=(run.validation.state==='passed'?'APPLY ':'APPLY UNVERIFIED ')+run.id.slice(0,12);
 if(confirmation!==expectedPhrase)fail('Application confirmation mismatch.');
 const target=repoScope(worktree,plan.scope.branch);
 if(target.checkedOut!==plan.scope.branch||target.commit!==plan.scope.commit||target.dirty||commonDir(target.repo)!==commonDir(plan.scope.repo))fail('Target must be a clean worktree for the exact selected branch and commit, in the same repository. No branch switch performed.');
 const runDir=assertRealDirectory(path.join(path.dirname(store.file('runs',run.id)),run.id));const dir=assertRealDirectory(path.join(runDir,'prepared'));
 if(path.resolve(run.artifactDir)!==path.resolve(dir))fail('Invalid artifact path.');
 const destPkg=path.join(target.repo,'package.json'),destLock=path.join(target.repo,'package-lock.json');
 const oldPkg=readSmall(destPkg),oldLock=readSmall(destLock);
 if(!sameTrackedText(oldPkg,ctx.manifestRaw)||!sameTrackedText(oldLock,ctx.lockRaw))fail('Working tree files differ from approved commit beyond Git line endings; no changes made.');
 const newPkg=readSmall(path.join(dir,'package.json')),newLock=readSmall(path.join(dir,'package-lock.json'));
 if(hash(newPkg)!==run.artifacts.manifest||hash(newLock)!==run.artifacts.lock)fail('Prepared files were modified; rescan.');
 const writtenPkg=maintainEol(newPkg,oldPkg),writtenLock=maintainEol(newLock,oldLock);
 // The journal and both verified original/updated byte snapshots are persisted
 // before either target file can be modified.
 const journal=beginJournal(store,run,target,{manifest:oldPkg,lock:oldLock},{manifest:writtenPkg,lock:writtenLock});
 const temps=upgradeTempPaths(journal),assertTarget=()=>assertRecoveryTarget(plan,journal,target.repo);
 try{
  stageUpgrade(temps.manifest,writtenPkg);stageUpgrade(temps.lock,writtenLock);
  assertTarget();
  if(!readSmall(destPkg).equals(oldPkg)||!readSmall(destLock).equals(oldLock))fail('Target changed before writing; no apply.');
  replaceDurably(temps.manifest,destPkg);
  // Recheck the second file and the first replacement before the second rename.
  assertTarget();
  if(!readSmall(destPkg).equals(writtenPkg)||!readSmall(destLock).equals(oldLock))fail('Target changed before lockfile replacement.');
  replaceDurably(temps.lock,destLock);
  assertTarget();
  if(!readSmall(destPkg).equals(writtenPkg)||!readSmall(destLock).equals(writtenLock))fail('Readback mismatch after apply.');
 }catch(error){
  try{restoreKnown(journal,assertTarget);finishJournal(store,journal,'rolled_back')}
  catch{fail('Apply interrupted and safe rollback could not be fully verified. Keep the journal; inspect files and use recover for run '+run.id+'.')}
  throw error;
 }
 try{finishJournal(store,journal,'applied')}
 catch{fail('Updated files passed readback, but journal completion could not be verified. Inspect Git status and run '+run.id+' before further changes.')}
 return {status:'applied_local',runId:run.id,repo:target.repo,branch:target.branch,baseCommit:target.commit,changedFiles:['package.json','package-lock.json'],sourceEdits:0,committed:false,pushed:false};
}
export function getAppliedEvidence(store,plan,run){
 verifyRun(store,run);if(run.planId!==plan.id||run.status!=='prepared')fail('Run is not eligible for applied evidence.');
 const journal=loadJournal(store,run);if(journal.outcome!=='applied'||!journal.outcomeAt)fail('No verified successful apply journal.');
 return {...journal.body.target,completedAt:journal.outcomeAt};
}
export function recoverRun(store,plan,run,{worktree,confirmation}={}){
 verifyRun(store,run);
 if(run.planId!==plan.id||run.status!=='prepared')fail('Run is not eligible for recovery.');
 if(confirmation!=='RECOVER '+run.id.slice(0,12))fail('Recovery confirmation mismatch.');
 if(typeof worktree!=='string'||!worktree)fail('Recovery requires the exact original worktree path.');
 checkPlanFresh(plan);
 const journal=loadJournal(store,run);
 return withRecoveryLease(journal,()=>{
  const current=loadJournal(store,run);if(current.outcome)fail('Recovery transaction already finalized: '+current.outcome);
  const assertTarget=()=>assertRecoveryTarget(plan,current,worktree);
  assertTarget();
  const result=restoreKnown(current,assertTarget);finishJournal(store,current,'rolled_back');
  return {status:'recovered_local',runId:run.id,repo:current.body.target.repo,branch:current.body.target.branch,...result,committed:false,pushed:false};
 });
}
