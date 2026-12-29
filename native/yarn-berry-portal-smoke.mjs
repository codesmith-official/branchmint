// Explicit direct Linux public synthetic fixture only; never part of default offline sanity.
// Uses the normal non-test native binary and authenticated local HTTP actions.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {spawn,execFileSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
assert.equal(process.platform,'linux');assert.equal(process.arch,'x64');
assert.equal(process.env.BRANCHMINT_APPROVED_DIRECT_LINUX_PORTAL_TEST,'1');
const here=fileURLToPath(new URL('.',import.meta.url)),root=path.resolve(here,'..');
const fixture=path.join(here,'tests','fixtures','runtime-node-2026-12-24','yarn-berry');
const exe=path.join(here,'target','debug','branchmint-native'),assets=path.join(root,'apps','portal','dist');
const temp=fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),'branchmint-berry-http-'));
const repo=path.join(temp,'repo'),home=path.join(temp,'home'),state=path.join(temp,'state');
const env={...Object.fromEntries(Object.entries(process.env).filter(([k])=>['PATH','TMPDIR','LANG','LC_ALL'].includes(k))),HOME:home,USERPROFILE:home,GIT_CONFIG_NOSYSTEM:'1',GIT_CONFIG_GLOBAL:'/dev/null',GIT_TERMINAL_PROMPT:'0',CI:'true'};
const git=(...args)=>execFileSync('git',['-C',repo,...args],{env,encoding:'utf8',maxBuffer:1024*1024,stdio:['ignore','pipe','pipe']}).trim();
const manifest=fs.readFileSync(path.join(fixture,'before-manifest.json')),lock=fs.readFileSync(path.join(fixture,'before-yarn.lock'));
const expectedManifest=JSON.parse(fs.readFileSync(path.join(fixture,'after-manifest.json'))),expectedLock=fs.readFileSync(path.join(fixture,'after-yarn.lock'));
const project='berry-public-fixture',branch='main',ctx={project_id:project,branch};
const phrase=(prefix,id)=>prefix+' '+id.slice(0,12);
let server;
try {
 fs.mkdirSync(repo);fs.mkdirSync(home);
 fs.writeFileSync(path.join(repo,'package.json'),manifest);fs.writeFileSync(path.join(repo,'yarn.lock'),lock);
 git('init','-b','main');git('config','user.name','Fixture');git('config','user.email','fixture@example.invalid');git('config','core.autocrlf','false');git('add','package.json','yarn.lock');git('commit','-m','Approved synthetic public Berry fixture');assert.equal(git('status','--porcelain'),'');
 server=spawn(exe,['portal',state,assets],{cwd:root,env,stdio:['ignore','pipe','pipe']});
 let stdout='';server.stderr.resume();
 const url=new URL(await new Promise((resolve,reject)=>{
  const timer=setTimeout(()=>reject(Error('Synthetic portal startup timeout')),15000);
  server.stdout.on('data',chunk=>{stdout+=chunk.toString();if(stdout.length>8192){clearTimeout(timer);reject(Error('Unexpected portal startup output'));return;}const match=stdout.match(/http:\/\/127\.0\.0\.1:\d+\/#([a-f0-9]{64})/);if(match){clearTimeout(timer);resolve(match[0]);}});
  server.once('error',e=>{clearTimeout(timer);reject(e);});server.once('exit',()=>{clearTimeout(timer);reject(Error('Synthetic portal exited'));});
 }));stdout='';
 const origin=url.origin,token=url.hash.slice(1);
 const req=(body,auth=true,requestOrigin=origin)=>fetch(origin+'/api/action',{method:'POST',signal:AbortSignal.timeout(600000),headers:{'Content-Type':'application/json',Origin:requestOrigin,...(auth?{Authorization:'Bearer '+token}:{})},body:JSON.stringify(body)});
 const call=async body=>{const res=await req(body);assert.equal(res.status,200,`Synthetic HTTP action failed: ${body.action}`);const result=await res.json();assert(result.data!==undefined);return result.data;};
 const denied=async (body,status=400,auth=true,requestOrigin=origin)=>assert.equal((await req(body,auth,requestOrigin)).status,status,`Expected refusal: ${body.action}`);
 const read={action:'upgrade_readiness'};await denied(read,403,false);await denied(read,403,true,'http://evil.invalid');
 const readiness=await call(read);assert.equal(readiness.yarnBerry.state,'approval_available');assert.equal(readiness.yarnBerry.expectedVersion,'4.19.0');assert.equal(readiness.yarnBerry.platform,'linux');
 const inspect=await call({action:'inspect',repo,branch});assert.equal(inspect.ecosystem,'yarn');assert.deepEqual([...inspect.yarnCandidates].sort(),['escape-string-regexp','is-number']);
 const setup=await call({action:'setup_draft',request:{projectId:project,name:'Disposable public Berry fixture',repo,workspace:null,branch,automaticCheck:false,intervalHours:24,publicNpm:false,allowedScopes:[],publicYarnPackages:['escape-string-regexp','is-number'],notifications:null,replace:false},notification_mode:'disabled',notification_settings:null});
 assert.deepEqual([...setup.draft.input.publicYarnPackages].sort(),['escape-string-regexp','is-number']);
 await denied({action:'setup_confirm',draft_id:setup.draftId,confirmation:'wrong'});
 await call({action:'setup_confirm',draft_id:setup.draftId,confirmation:phrase('CONFIGURE',setup.draftId)});
 const report=await call({action:'scan',...ctx});assert.equal(report.complete,true);assert.equal(report.stored.report.mode,'committed');assert.equal(report.upgradeScope.eligible,true);assert.equal(report.upgradeScope.adapter,'yarnBerry');assert.equal(report.upgradeScope.packageManager,'yarn@4.19.0');assert.equal(report.upgradeScope.lockKind,'yarn-berry');
 const selections=[{id:'dependencies:is-number',target:'7.0.0'}];assert.equal(report.stored.report.rows.find(x=>x.id===selections[0].id).recommended,'7.0.0');
 await denied({action:'plan',project_id:project,scan_id:report.scanId,selections});
 const draft={action:'upgrade_draft',...ctx,scan_id:report.scanId,adapter:'yarnBerry',selections};
 await denied({...draft,branch:'wrong'});await denied({...draft,adapter:'yarnClassic'});await denied(draft,403,false);await denied(draft,403,true,'http://evil.invalid');
 const reviewed=await call(draft),id=reviewed.intentId;assert.match(id,/^[a-f0-9]{64}$/);await denied(draft);
 const runtime=await call({action:'upgrade_runtime_preview',...ctx,intent_id:id});assert.equal(runtime.identity.adapter,'yarnBerry');assert.equal(runtime.identity.expectedVersion,'4.19.0');assert.match(runtime.fingerprint,/^[a-f0-9]{64}$/);
 const prepare={action:'upgrade_prepare',...ctx,intent_id:id,confirmation:phrase('PREPARE UPGRADES',id),runtime_fingerprint:runtime.fingerprint,runtime_confirmation:phrase('TRUST RUNTIME',runtime.fingerprint),trusted_checks_confirmation:phrase('RUN TRUSTED CHECKS',id)};
 await denied({...prepare,confirmation:'wrong'});await denied(prepare,403,false);
 const view=await call(prepare);assert.equal(view.status,'validated');const cid=view.candidateId,validation=view.validationId;assert.match(cid,/^[a-f0-9]{64}$/);assert.match(validation,/^[a-f0-9]{64}$/);
 await denied(prepare);assert.deepEqual(fs.readFileSync(path.join(repo,'package.json')),manifest);assert.deepEqual(fs.readFileSync(path.join(repo,'yarn.lock')),lock);assert.equal(git('status','--porcelain'),'');
 const reopen=await call({action:'upgrade_reopen',...ctx,candidate_id:cid});assert.equal(reopen.status,'validated');assert.equal(reopen.canApprove,true);assert.equal(reopen.canApply,false);assert.equal(reopen.validation.runtimeVersion,'4.19.0');assert.equal(reopen.validation.baselinePassed,true);assert.equal(reopen.validation.updatedPassed,true);
 const approve={action:'upgrade_candidate_approve',...ctx,candidate_id:cid,confirmation:phrase('APPROVE CANDIDATE',validation)};
 await denied({...approve,confirmation:'wrong'});const approved=await call(approve),receipt=approved.receiptId;assert.match(receipt,/^[a-f0-9]{64}$/);
 assert.deepEqual(fs.readFileSync(path.join(repo,'package.json')),manifest);assert.deepEqual(fs.readFileSync(path.join(repo,'yarn.lock')),lock);
 const apply={action:'upgrade_apply',...ctx,candidate_id:cid,receipt_id:receipt,confirmation:phrase('APPLY CANDIDATE',receipt)};
 await denied({...apply,confirmation:'wrong'});await denied(apply,403,false);await denied({...apply,branch:'wrong'});
 assert.equal((await call(apply)).status,'applied_local');await denied(apply);
 assert.deepEqual(JSON.parse(fs.readFileSync(path.join(repo,'package.json'))),expectedManifest);assert.deepEqual(fs.readFileSync(path.join(repo,'yarn.lock')),expectedLock);assert.deepEqual(git('diff','--name-only').split('\n').sort(),['package.json','yarn.lock']);assert.equal(git('ls-files','--others','--exclude-standard'),'');
 assert.equal((await call({action:'upgrade_operation_status',...ctx})).status,'terminal');
 console.log('DIRECT_LINUX_YARN_BERRY_AUTHENTICATED_HTTP_APPLY_OK');
}finally{
 if(server&&!server.killed){server.kill();await new Promise(resolve=>{if(server.exitCode!==null||server.signalCode!==null)return resolve();server.once('exit',resolve);setTimeout(resolve,1500);});}
 const real=fs.realpathSync(temp);assert.equal(path.dirname(real),fs.realpathSync(os.tmpdir()));assert(path.basename(real).startsWith('branchmint-berry-http-'));fs.rmSync(real,{recursive:true,force:true,maxRetries:4,retryDelay:300});
}
