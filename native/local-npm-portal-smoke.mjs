// Opt-in local-only synthetic registry fixture. No real package names or credentials.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import https from 'node:https';
import crypto from 'node:crypto';
import {spawn,execFileSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
const here=fileURLToPath(new URL('.',import.meta.url));
const repoRoot=path.resolve(here,'..');
const exe=process.env.BRANCHMINT_FIXTURE_EXE;
const assets=process.env.BRANCHMINT_FIXTURE_ASSETS;
const openssl=process.env.BRANCHMINT_FIXTURE_OPENSSL;
assert(exe&&assets&&openssl,'Explicit disposable fixture paths required');
const temp=fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),'bm-local-npm-fixture-'));
fs.chmodSync(temp,0o700);
const repo=path.join(temp,'repo'),state=path.join(temp,'state'),home=path.join(temp,'home');
fs.mkdirSync(repo);fs.mkdirSync(home);
const secret='synthetic-local-registry-fixture-token';
const selectPrivate=process.env.BRANCHMINT_FIXTURE_SELECT_PRIVATE==='1';
const drift=process.env.BRANCHMINT_FIXTURE_CONFIG_DRIFT==='1';
const checkVersions=process.env.BRANCHMINT_FIXTURE_CHECK_VERSIONS==='1';
const key=path.join(temp,'key.pem'),cert=path.join(temp,'cert.pem');
execFileSync(openssl,['req','-x509','-newkey','rsa:2048','-nodes','-keyout',key,'-out',cert,'-days','1','-subj','/CN=127.0.0.1','-addext','subjectAltName=IP:127.0.0.1'],{cwd:temp,stdio:'ignore'});
const npmCandidates=[path.join(path.dirname(process.execPath),'node_modules','npm','bin','npm-cli.js'),path.resolve(path.dirname(process.execPath),'../lib/node_modules/npm/bin/npm-cli.js')];
const npm=npmCandidates.find(p=>fs.existsSync(p));
assert(npm,'Existing official npm CLI required');
function child(executable,args,env,cwd){
 return new Promise((resolve,reject)=>{const c=spawn(executable,args,{cwd,env,windowsHide:true,stdio:['ignore','pipe','pipe']});let out='',err='';c.stdout.on('data',x=>out+=x.toString());c.stderr.on('data',x=>err+=x.toString());c.on('error',reject);const timer=setTimeout(()=>{c.kill();reject(Error('Fixture command timed out'))},180000);c.on('close',code=>{clearTimeout(timer);resolve({code,out,err})})});
}
function git(...args){return execFileSync('git',['-C',repo,...args],{stdio:'pipe',windowsHide:true}).toString().trim();}
function createPackage(name,version,dependencies={}){
 const d=path.join(temp,'pack-'+name.replace(/[^a-z0-9]/gi,'-')+'-'+version);fs.mkdirSync(d);
 fs.writeFileSync(path.join(d,'package.json'),JSON.stringify({name,version,main:'index.js',dependencies}));
 fs.writeFileSync(path.join(d,'index.js'),"module.exports = "+JSON.stringify(name+'@'+version)+";\n");
 // Existing npm packs only synthetic files, no scripts/network.
 const result=execFileSync(process.execPath,[npm,'pack','--ignore-scripts','--offline','--json','--loglevel=silent'],{cwd:d,env:{...minimalEnv,HOME:home,USERPROFILE:home,npm_config_cache:path.join(temp,'pack-cache'),npm_config_userconfig:path.join(temp,'empty-npmrc'),npm_config_globalconfig:path.join(temp,'empty-global-npmrc')},windowsHide:true,maxBuffer:1024*1024});
 const packed=JSON.parse(result.toString())[0];assert.equal(packed.name,name);const data=fs.readFileSync(path.join(d,packed.filename));return {name,version,dependencies,data,integrity:'sha512-'+crypto.createHash('sha512').update(data).digest('base64')};
}
const minimalEnv=Object.fromEntries(Object.entries(process.env).filter(([k])=>['PATH','Path','SystemRoot','WINDIR','COMSPEC','PATHEXT','TEMP','TMP','TMPDIR'].includes(k)));
fs.writeFileSync(path.join(temp,'empty-npmrc'),'');fs.writeFileSync(path.join(temp,'empty-global-npmrc'),'');
const packages=[createPackage('bm-public','1.0.0'),createPackage('bm-public','1.0.1',{'bm-leaf':'1.0.0'}),createPackage('bm-leaf','1.0.0'),createPackage('@bm-private/hidden','1.0.0'),createPackage('@bm-private/hidden','1.0.1')];
let requests=[];let violation=false;let portal;
const servers=[];
async function startRegistry(isPrivate) {
 const prefix=isPrivate?'/repository/team/':'/';
 const s=https.createServer({key:fs.readFileSync(key),cert:fs.readFileSync(cert)},(req,res)=>{
  try {
   if(req.method!=='GET'){res.writeHead(405).end();return;}
   const auth=req.headers.authorization;
   if((isPrivate&&auth!==`Bearer ${secret}`)||(!isPrivate&&auth)){violation=true;res.writeHead(401).end();return;}
   const url=new URL(req.url,'https://127.0.0.1');const rawRoute=decodeURIComponent(url.pathname);if(!rawRoute.startsWith(prefix)){violation=true;res.writeHead(404).end();return;}const route='/'+rawRoute.slice(prefix.length);
   requests.push({isPrivate,route});
   const group=packages.filter(p=>p.name.startsWith('@bm-private/')===isPrivate);
   const dist=p=>({tarball:`https://127.0.0.1:${s.address().port}${prefix}${p.name}/-/${p.name.split('/').at(-1)}-${p.version}.tgz`,integrity:p.integrity});
   const tar=group.find(p=>route===`/${p.name}/-/${p.name.split('/').at(-1)}-${p.version}.tgz`);
   if(tar){res.writeHead(200,{'Content-Type':'application/octet-stream','Content-Length':tar.data.length});res.end(tar.data);return;}
   const versions=group.filter(p=>route===`/${p.name}`);
   if(!versions.length){res.writeHead(404).end();return;}
   const last=versions.at(-1);
   const doc={name:last.name,'dist-tags':{latest:last.version},versions:Object.fromEntries(versions.map(p=>[p.version,{name:p.name,version:p.version,dependencies:p.dependencies,dist:dist(p)}]))};
   res.writeHead(200,{'Content-Type':'application/json'});res.end(JSON.stringify(doc));
  }catch{violation=true;res.writeHead(500).end();}
 });
 servers.push(s);await new Promise((r,j)=>{s.once('error',j);s.listen(0,'127.0.0.1',r)});return `https://127.0.0.1:${s.address().port}${prefix}`;
}
try{
 const publicRegistry=await startRegistry(false),privateRegistry=await startRegistry(true);
 const userconfig=path.join(home,'.npmrc');fs.writeFileSync(userconfig,`registry=${publicRegistry}\n`);
 const scopeAuth=privateRegistry.slice('https:'.length);
 fs.writeFileSync(path.join(repo,'.npmrc'),`@bm-private:registry=${privateRegistry}\n${scopeAuth}:_authToken=${'${NPM_TOKEN_DEMO}'}\n`);
 const env={...minimalEnv,HOME:home,USERPROFILE:home,NPM_CONFIG_USERCONFIG:userconfig,NPM_TOKEN_DEMO:secret,NODE_EXTRA_CA_CERTS:cert,CI:'true'};
 const manifest={name:'branchmint-local-fixture',version:'1.0.0',private:true,dependencies:{'bm-public':'1.0.0','@bm-private/hidden':'1.0.0'},scripts:{test:'node check.js'}};
 fs.writeFileSync(path.join(repo,'package.json'),JSON.stringify(manifest,null,2)+'\n');
 fs.writeFileSync(path.join(repo,'check.js'),"const assert=require('node:assert/strict'); assert.match(require('bm-public'),/^bm-public@1\\.0\\.[01]$/); assert.match(require('@bm-private/hidden'),/^@bm-private\\/hidden@1\\.0\\.[01]$/); assert.equal(process.env.NPM_TOKEN_DEMO,undefined); assert.equal(process.env.BRANCHMINT_NPM_AUTH_0,undefined);\n");
 const baseline=await child(process.execPath,[npm,'install','--package-lock-only','--ignore-scripts','--no-audit','--no-fund','--logs-max=0','--loglevel=silent'],{...env,npm_config_cache:path.join(temp,'fixture-cache'),npm_config_globalconfig:path.join(temp,'empty-global-npmrc')},repo);
 assert.equal(baseline.code,0,'Synthetic npm baseline resolution failed');assert(!violation);
 const beforeM=fs.readFileSync(path.join(repo,'package.json')),beforeL=fs.readFileSync(path.join(repo,'package-lock.json'));
 const before=JSON.parse(beforeL);assert.equal(before.packages['node_modules/@bm-private/hidden'].version,'1.0.0');
 git('init','-b','main');git('config','user.name','Fixture');git('config','user.email','fixture@example.invalid');git('config','core.autocrlf','false');git('add','.');git('commit','-m','Synthetic local npm registry fixture');assert.equal(git('status','--porcelain'),'');
 requests=[];portal=spawn(exe,['portal',state,assets],{cwd:repoRoot,env,windowsHide:true,stdio:['ignore','pipe','pipe']});
 let stdout='';const local=await new Promise((resolve,reject)=>{const timer=setTimeout(()=>reject(Error('Portal startup timeout')),15000);portal.stdout.on('data',b=>{stdout+=b.toString();const u=stdout.match(/http:\/\/127\.0\.0\.1:\d+\/#([a-f0-9]{64})/);if(u){clearTimeout(timer);resolve(new URL(u[0]))}});portal.on('error',reject);portal.on('exit',()=>reject(Error('Portal exited')))});
 const token=local.hash.slice(1),origin=local.origin;
 const req=(body,auth=true)=>fetch(origin+'/api/action',{method:'POST',headers:{'Content-Type':'application/json',Origin:origin,...(auth?{Authorization:'Bearer '+token}:{})},body:JSON.stringify(body)});
 const call=async body=>{const res=await req(body);const v=await res.json();assert.equal(res.status,200,`Action ${body.action}: ${JSON.stringify(v).replaceAll(secret,'[redacted]')}`);assert(!JSON.stringify(v).includes(secret));return v.data;};
 const project='local-npm-fixture',branch='main';
 const setup=await call({action:'setup_draft',request:{projectId:project,name:'Local npm disposable fixture',repo,workspace:null,branch,automaticCheck:false,intervalHours:24,publicNpm:false,allowedScopes:[],notifications:null,replace:false},notification_mode:'disabled',notification_settings:null});
 await call({action:'setup_confirm',draft_id:setup.draftId,confirmation:'CONFIGURE '+setup.draftId.slice(0,12)});
 const report=await call({action:'scan',project_id:project,branch});const scanId=report.scanId;assert(scanId);
 if(checkVersions){
 const lookupReview={action:'local_npm_versions_review',project_id:project,branch,scan_id:scanId,row_ids:['dependencies:bm-public','dependencies:@bm-private/hidden'],confirmation:'REVIEW LOCAL NPM VERSIONS'};
 assert.equal((await req(lookupReview,false)).status,403);
 assert.equal((await req({...lookupReview,confirmation:'wrong'})).status,400);
 const reviewed=await call(lookupReview);assert(reviewed.lookupId);assert.equal(reviewed.profile.additionalCa.sha256,crypto.createHash('sha256').update(fs.readFileSync(cert)).digest('hex'));assert.equal(requests.length,0,'Version review must not query private registry');
 const lookup={action:'local_npm_versions',project_id:project,branch,lookup_id:reviewed.lookupId,confirmation:reviewed.confirmation};
 assert.equal((await req({...lookup,confirmation:'wrong'})).status,400);
 assert.equal((await req({...lookup,branch:'other'})).status,400);assert.equal(requests.length,0);
 const result=await call(lookup);assert.equal(result.lookupId,reviewed.lookupId);assert.equal(result.rows.length,2);
 for(const row of result.rows){assert.equal(row.status,'checked');assert.equal(row.locked,'1.0.0');assert.deepEqual(row.versions,['1.0.1']);assert.equal(row.recommended,'1.0.1');}
 assert(requests.some(x=>x.isPrivate));assert(requests.some(x=>!x.isPrivate));assert(!violation);
 const count=requests.length;assert.equal((await req(lookup)).status,400);assert.equal(requests.length,count,'Lookup intent replay must not run npm');
 requests=[];console.log('LOCAL_NPM_VERSION_QA_OK explicit actual npm view local public/private versions; no network before consent; replay denied');
 }
 const rowId='dependencies:bm-public';const planRequest={action:'local_npm_plan',project_id:project,branch,scan_id:scanId,selections:[{id:rowId,target:'1.0.1'},...(selectPrivate?[{id:'dependencies:@bm-private/hidden',target:'1.0.1'}]:[])],confirmation:'REVIEW LOCAL NPM'};
 assert.equal((await req(planRequest,false)).status,403);
 assert.equal((await req({...planRequest,confirmation:'wrong'})).status,400);
 assert.equal(requests.length,0,'No registry request before consent');
 if(drift){
 const first=await call(planRequest),authorized=await call({action:'approve',project_id:project,plan_id:first.planId,confirmation:'AUTHORIZE LOCAL NPM '+first.planId.slice(0,12)});
 fs.writeFileSync(userconfig,'registry='+privateRegistry+'\n');
 const blocked=await call({action:'prepare',project_id:project,plan_id:first.planId,receipt_id:authorized.receiptId,confirmation:'RUN LOCAL NPM AND TRUSTED CHECKS '+first.planId.slice(0,12)});
 assert.equal(blocked.run.status,'blocked');assert.equal(requests.length,0,'Registry routing drift must fail before any npm request'); const blockedStatus=await call({action:'local_npm_status',project_id:project,branch,run_id:blocked.runId});assert.equal(blockedStatus.status,'blocked');assert.equal(blockedStatus.recoveryAvailable,false);
 assert.deepEqual(fs.readFileSync(path.join(repo,'package.json')),beforeM);assert.deepEqual(fs.readFileSync(path.join(repo,'package-lock.json')),beforeL);
 fs.writeFileSync(userconfig,'registry='+publicRegistry+'\n');
 console.log('LOCAL_NPM_CONFIG_DRIFT_QA_OK no registry requests or checkout writes on changed reviewed routing');
 }
 const plan=await call(planRequest);assert.equal(plan.plan.localNpm.defaultRegistry,publicRegistry);assert.equal(plan.plan.localNpm.scopedRegistries['@bm-private'],privateRegistry);assert.equal(plan.plan.localNpm.additionalCa.sha256,crypto.createHash('sha256').update(fs.readFileSync(cert)).digest('hex'));assert.equal(requests.length,0);
 const approve={action:'approve',project_id:project,plan_id:plan.planId,confirmation:'AUTHORIZE LOCAL NPM '+plan.planId.slice(0,12)};
 assert.equal((await req({...approve,confirmation:'APPROVE '+plan.planId.slice(0,12)})).status,400);
 const receipt=await call(approve);assert.equal(requests.length,0);
 const prep={action:'prepare',project_id:project,plan_id:plan.planId,receipt_id:receipt.receiptId,confirmation:'RUN LOCAL NPM AND TRUSTED CHECKS '+plan.planId.slice(0,12)};
 assert.equal((await req({...prep,confirmation:'wrong'})).status,400);
 const prepared=await call(prep);assert.equal(prepared.run.status,'prepared',JSON.stringify(prepared.run).replaceAll(secret,'[redacted]'));assert.equal(prepared.run.validation.state,'passed');assert(prepared.run.lockDelta.some(x=>x.path==='node_modules/bm-public'&&x.after==='1.0.1'));assert(prepared.run.lockDelta.some(x=>x.path==='node_modules/bm-leaf'));assert.equal(prepared.run.lockDelta.some(x=>x.path==='node_modules/@bm-private/hidden'&&x.after==='1.0.1'),selectPrivate);assert(requests.some(x=>x.isPrivate));assert(!violation);
 assert.deepEqual(fs.readFileSync(path.join(repo,'package.json')),beforeM);assert.deepEqual(fs.readFileSync(path.join(repo,'package-lock.json')),beforeL);
 assert.equal((await req(prep)).status,400,'Consumed receipt cannot rerun');
 const apply={action:'apply',project_id:project,run_id:prepared.runId,worktree:repo,confirmation:'APPLY '+prepared.runId.slice(0,12)};
 assert.equal((await req({...apply,confirmation:'wrong'})).status,400);
 const pending=await call({action:'local_npm_status',project_id:project,branch,run_id:prepared.runId});assert.equal(pending.status,'prepared'); const applied=await call(apply);assert.equal(applied.status,'applied_local'); const done=await call({action:'local_npm_status',project_id:project,branch,run_id:prepared.runId});assert.equal(done.status,'applied_local');assert.equal(done.recoveryAvailable,false);assert.equal((await req({action:'local_npm_status',project_id:project,branch:'other',run_id:prepared.runId})).status,400);assert.equal((await req({action:'local_npm_recover',project_id:project,branch,run_id:prepared.runId,confirmation:'RECOVER '+prepared.runId.slice(0,12)})).status,400);
 const m=JSON.parse(fs.readFileSync(path.join(repo,'package.json'))),l=JSON.parse(fs.readFileSync(path.join(repo,'package-lock.json')));
 assert.equal(m.dependencies['bm-public'],'1.0.1');assert.equal(m.dependencies['@bm-private/hidden'],selectPrivate?'1.0.1':'1.0.0');if(!selectPrivate)assert.deepEqual(l.packages['node_modules/@bm-private/hidden'],before.packages['node_modules/@bm-private/hidden']);else assert.equal(l.packages['node_modules/@bm-private/hidden'].version,'1.0.1');
 assert.equal((await req(apply)).status,400,'Application replay denied');
 function inspect(p){for(const e of fs.readdirSync(p,{withFileTypes:true})){const f=path.join(p,e.name);if(e.isDirectory())inspect(f);else if(e.isFile()&&fs.statSync(f).size<16*1024*1024)assert(!fs.readFileSync(f).includes(Buffer.from(secret)),'Credential leak in local state');}}
 inspect(state);
 console.log('LOCAL_NPM_AUTH_QA_OK actual npm private auth + selected public target + reviewed transitive delta + isolated baseline/candidate trusted checks + signed apply + replay rejected; secret absent in state; '+(selectPrivate?'selected private target updated':'unrelated private record unchanged'));
}catch(e){console.error(String(e).replaceAll(secret,'[redacted]'));process.exitCode=1}
finally{if(portal){portal.kill();await new Promise(r=>{if(portal.exitCode!==null)r();else portal.once('exit',r)})}for(const s of servers)await new Promise(r=>s.close(r));}
