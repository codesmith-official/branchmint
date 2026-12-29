import {test} from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {execFileSync,spawnSync} from 'node:child_process';
import {fileURLToPath,pathToFileURL} from 'node:url';
import {scanRepo,listBranches,makePlan,checkPlanFresh,Store,approvePlan,verifyReceipt,preparePlan,applyRun,idFor,signature,validateArtifact,scanPage,canonical,hash,recoverRun,isPublicLockEntry,ProjectRegistry,NotificationDefaults,selectProject,verifyProjectBinding,parseNotificationSettings,NotificationOutbox,notificationSnapshotFresh,renderChannelPreview,LocalScheduler,repoScope,NotificationDelivery,createHttpTransport,providerEndpoint,WindowsConnectionVault,createSmtpTransport,smtpConnection,smtpOptions,resolvePublicIpv4,publicIpv4,pinnedOptions,AutoDeliveryPolicy,workerTick,startupPlan,manageStartup,NativeConnectionVault,unixStartupPlan,manageUnixStartup,inspectImpact,compatibilityContext,createRepairCandidate,repairDiff,validateRepair,applyRepair,recoverRepair} from '../src/core.mjs';
import {Client} from '@modelcontextprotocol/sdk/client/index.js';
import {TASK_SCRIPT} from '../packages/core/src/windows-startup.mjs';
import {StdioClientTransport} from '@modelcontextprotocol/sdk/client/stdio.js';
const root=fileURLToPath(new URL('..',import.meta.url));
const git=(d,...a)=>execFileSync('git',['-C',d,...a],{encoding:'utf8',stdio:['ignore','pipe','pipe']}).trim();
function write(d,f,v){fs.writeFileSync(path.join(d,f),typeof v==='string'?v:JSON.stringify(v,null,2)+'\n')}
function manifest(v,extra={}){return {name:'fixture',version:'1.0.0',private:true,dependencies:{'is-number':'^'+v},devDependencies:{'is-buffer':'2.0.5'},scripts:{test:'node test.cjs'},...extra}}
function lock(m,v){return {name:'fixture',version:'1.0.0',lockfileVersion:3,requires:true,packages:{'':{name:'fixture',version:'1.0.0',dependencies:m.dependencies,devDependencies:m.devDependencies},'node_modules/is-number':{version:v,resolved:'https://registry.npmjs.org/is-number/-/is-number-'+v+'.tgz',integrity:'sha512-'+Buffer.alloc(64).toString('base64')},'node_modules/is-buffer':{version:'2.0.5',resolved:'https://registry.npmjs.org/is-buffer/-/is-buffer-2.0.5.tgz',integrity:'sha512-'+Buffer.alloc(64).toString('base64'),dev:true}}}}
function setup(t,{dirty=true}={}){const tmp=fs.mkdtempSync(path.join(os.tmpdir(),'deps-fixture-'));t.after(()=>fs.rmSync(tmp,{recursive:true,force:true}));const repo=path.join(tmp,'repo');fs.mkdirSync(repo);git(repo,'init','-b','main');git(repo,'config','user.name','Fixture');git(repo,'config','user.email','fixture@example.invalid');let m=manifest('6.0.0');write(repo,'package.json',m);write(repo,'package-lock.json',lock(m,'6.0.0'));write(repo,'test.cjs',"const assert=require('node:assert/strict');assert.equal(require('is-number')(5),true);\n");git(repo,'add','.');git(repo,'commit','-m','main');git(repo,'switch','-c','feature');m=manifest('5.0.0');write(repo,'package.json',m);write(repo,'package-lock.json',lock(m,'5.0.0'));git(repo,'add','.');git(repo,'commit','-m','feature');git(repo,'switch','main');if(dirty)write(repo,'test.cjs','// dirty main, preserve me\n');return {tmp,repo,store:new Store(path.join(tmp,'state'))}}
const catalog={'is-number':{versions:['5.0.0','5.1.0','6.0.0','7.0.0','8.0.0-beta.1'],latest:'7.0.0'},'is-buffer':{versions:['2.0.5'],latest:'2.0.5'}};
const lookup=async n=>{if(!catalog[n])throw new Error('not found');return catalog[n]};
test('exact selected branch, dirty checkout untouched, wanted and latest distinct',async t=>{
 const {repo}=setup(t),before=fs.readFileSync(path.join(repo,'test.cjs'),'utf8'),status=git(repo,'status','--porcelain');const main=await scanRepo({repo,branch:'main',lookup}),feature=await scanRepo({repo,branch:'feature',lookup});assert.equal(main.rows[0].locked,'6.0.0');assert.equal(feature.rows[0].locked,'5.0.0');assert.equal(feature.rows[0].wanted,'5.1.0');assert.equal(feature.rows[0].latest,'7.0.0');assert.equal(feature.rows[0].updateType,'minor');assert.equal(git(repo,'branch','--show-current'),'main');assert.equal(git(repo,'status','--porcelain'),status);assert.equal(fs.readFileSync(path.join(repo,'test.cjs'),'utf8'),before)
});
test('read working tree only for selected checked-out branch; working-tree report not approvable',async t=>{
 const {repo}=setup(t);const m=manifest('7.0.0');write(repo,'package.json',m);write(repo,'package-lock.json',lock(m,'7.0.0'));const r=await scanRepo({repo,branch:'main',workingTree:true,lookup});assert.equal(r.rows[0].locked,'7.0.0');await assert.rejects(()=>scanRepo({repo,branch:'feature',workingTree:true,lookup}),/only available/);assert.throws(()=>makePlan(r,[{id:'dependencies:is-number'}]),/Commit/)
});
test('no public lookup without permission; scoped names skipped and failures are not current',async t=>{
 const {repo}=setup(t,{dirty:false});const r=await scanRepo({repo,branch:'feature'});assert.equal(r.summary.unchecked,2);assert(r.rows.every(x=>x.status==='lookup_failed'));const f=await scanRepo({repo,branch:'feature',lookup:async()=>{throw new Error('unavailable')}});assert(f.rows.every(x=>x.status==='lookup_failed'));assert(f.warnings.some(x=>x.includes('incomplete')))
});
test('plan allows only exact wanted/latest; tampered and stale approval rejected',async t=>{
 const {repo,store}=setup(t);const r=await scanRepo({repo,branch:'feature',lookup});assert.throws(()=>makePlan(r,[{id:'dependencies:is-number',target:'9.9.9'}]),/Target not present/);assert.throws(()=>makePlan({...r,mode:'fake'},[{id:'dependencies:is-number'}]),/integrity/);const p=makePlan(r,[{id:'dependencies:is-number',target:'7.0.0'}]);assert.equal(p.changes[0].type,'major');assert.throws(()=>approvePlan(store,p,'yes'),/phrase mismatch/);const receipt=approvePlan(store,p,'APPROVE '+p.id.slice(0,12));assert(verifyReceipt(store,p,receipt));assert.throws(()=>verifyReceipt(store,p,{...receipt,branch:'main'}),/invalid/);git(repo,'branch','-f','feature','main');assert.throws(()=>checkPlanFresh(p),/moved/)
});
test('unknown nonregistry, peer, overrides and conflicting trees fail closed',async t=>{
 const {repo}=setup(t,{dirty:false});git(repo,'switch','feature');const m=manifest('5.0.0',{optionalDependencies:{'some-private':'file:../private'},peerDependencies:{'another-package':'^1.0.0'},overrides:{'is-buffer':'2.0.5'}});write(repo,'package.json',m);write(repo,'package-lock.json',lock(m,'5.0.0'));git(repo,'add','.');git(repo,'commit','-m','unusual');const r=await scanRepo({repo,branch:'feature',lookup});assert.equal(r.rows.find(x=>x.category==='overrides').actionable,false);assert.equal(r.rows.find(x=>x.name==='some-private').status,'unsupported');assert.equal(r.rows.find(x=>x.name==='another-package').status,'unknown');assert.equal(r.rows.find(x=>x.id==='dependencies:is-number').actionable,false)
});
test('CLI reads fixture, creates plan and refuses noninteractive approval',async t=>{
 const {repo,tmp}=setup(t),cat=path.join(tmp,'catalog.json'),state=path.join(tmp,'cli-state');write(tmp,'catalog.json',catalog);const run=(...args)=>spawnSync(process.execPath,[path.join(root,'src/cli.mjs'),...args,'--state-dir',state],{encoding:'utf8'});let result=run('scan','--repo',repo,'--branch','feature','--offline-catalog',cat,'--json');assert.equal(result.status,0,result.stderr);const scan=JSON.parse(result.stdout);assert.equal(scan.rows[0].locked,'5.0.0');result=run('plan','--scan',scan.id,'--select','dependencies:is-number=7.0.0','--json');assert.equal(result.status,0,result.stderr);const plan=JSON.parse(result.stdout);result=run('approve','--plan',plan.id);assert.equal(result.status,1);assert.match(result.stderr,/Interactive terminal required/);assert.equal(git(repo,'branch','--show-current'),'main')
});
test('real SDK stdio MCP: only read/plan tools, allowlisted branch and no network by default',async t=>{
 const {repo,tmp}=setup(t);const transport=new StdioClientTransport({command:process.execPath,args:[path.join(root,'src/mcp.mjs')],env:{...process.env,BRANCHMINT_REPO:repo,BRANCHMINT_BRANCHES:'feature',BRANCHMINT_PUBLIC_NPM:'0',BRANCHMINT_STATE_DIR:path.join(tmp,'mcp-state')}});
 const client=new Client({name:'fixture-test',version:'1.0.0'});t.after(()=>client.close());await client.connect(transport);const tools=await client.listTools();assert.deepEqual(tools.tools.map(x=>x.name).sort(),['create_repair_candidate','create_update_plan','get_compatibility_context','get_scan_page','inspect_update_impact','list_local_branches','scan_dependencies']);let res=await client.callTool({name:'list_local_branches',arguments:{}});assert.deepEqual(JSON.parse(res.content[0].text).branches,['feature']);res=await client.callTool({name:'scan_dependencies',arguments:{branch:'main'}});assert.equal(res.isError,true);res=await client.callTool({name:'scan_dependencies',arguments:{branch:'feature',limit:1}});const report=JSON.parse(res.content[0].text);assert.equal(report.rows[0].locked,'5.0.0');assert.equal(report.summary.unchecked,2);assert.equal(report.nextOffset,1);res=await client.callTool({name:'get_scan_page',arguments:{scanId:report.id,offset:1,limit:1}});assert.equal(JSON.parse(res.content[0].text).rows[0].name,'is-buffer')
});

test('incomplete registry metadata never reports current or authorizes an inferred target',async t=>{
 const {repo}=setup(t,{dirty:false});
 for(const latest of ['9.9.9',null,'8.0.0-beta.1']){
  const r=await scanRepo({repo,branch:'feature',lookup:async n=>n==='is-number'?{versions:['5.0.0','5.1.0','7.0.0'],latest}:catalog[n]});
  const row=r.rows.find(x=>x.name==='is-number');assert.equal(row.status,'unknown');assert.equal(row.actionable,false);assert.deepEqual(row.allowedTargets,[]);assert.equal(r.summary.unchecked,1);
  assert.throws(()=>makePlan(r,[{id:row.id}]),/Not actionable/);
 }
});
test('malformed dependency declarations and oversized overrides fail closed',async t=>{
 const {repo}=setup(t,{dirty:false});git(repo,'switch','feature');
 let m=manifest('5.0.0',{optionalDependencies:[]});write(repo,'package.json',m);write(repo,'package-lock.json',lock(m,'5.0.0'));git(repo,'add','.');git(repo,'commit','-m','malformed dependencies');
 let r=await scanRepo({repo,branch:'feature',lookup});assert(r.rows.every(x=>!x.actionable));
 m=manifest('5.0.0',{overrides:Object.fromEntries(Array.from({length:501},(_,i)=>['package-'+i,'1.0.0']))});
 write(repo,'package.json',m);git(repo,'add','package.json');git(repo,'commit','-m','oversized overrides');await assert.rejects(()=>scanRepo({repo,branch:'feature',lookup}),/Override tree exceeds safety limits/);
});
test('state rejects mismatched artifact IDs, modified content and redirected subdirectories',async t=>{
 const {repo,tmp,store}=setup(t,{dirty:false}),r=await scanRepo({repo,branch:'feature',lookup});
 store.put('scans',r);assert.equal(store.get('scans',r.id).id,r.id);
 const f=store.file('scans',r.id);write(path.dirname(f),path.basename(f),{...r,id:'1'.repeat(64)});assert.throws(()=>store.get('scans',r.id),/Artifact ID/);
 write(path.dirname(f),path.basename(f),{...r,framework:'tampered'});assert.throws(()=>store.get('scans',r.id),/content integrity/);
 const original=path.join(store.dir,'plans'),outside=path.join(tmp,'redirect-target');fs.mkdirSync(outside);fs.renameSync(original,path.join(store.dir,'plans-original'));fs.symlinkSync(outside,original,process.platform==='win32'?'junction':'dir');
 assert.throws(()=>store.file('plans','2'.repeat(64)),/Unsafe state directory/);
 assert.throws(()=>new Store(store.dir),/Unsafe state directory/);
 assert.deepEqual(fs.readdirSync(outside),[]);
});
test('rehashing a duplicate plan or signing a malformed receipt does not make it valid',async t=>{
 const {repo,store}=setup(t,{dirty:false}),r=await scanRepo({repo,branch:'feature',lookup}),p=makePlan(r,[{id:'dependencies:is-number'}]);
 const {id,...body}=p;const invalid={...body,changes:[...body.changes,...body.changes]};assert.throws(()=>checkPlanFresh({...invalid,id:idFor(invalid)}),/Plan rows/);
 const {id:receiptId,signature:receiptSignature,...receiptBody}=approvePlan(store,p,'APPROVE '+id.slice(0,12));
 for(const expiresAt of ['not a date',new Date(Date.now()+24*60*60*1000).toISOString()]){
  const modified={...receiptBody,expiresAt};assert.throws(()=>verifyReceipt(store,p,{...modified,id:idFor(modified),signature:signature(store,modified)}),/expired, malformed/);
 }
});

test('strict artifact contracts reject rehashed malformed scan and invalid selections',async t=>{
 const {repo,store}=setup(t,{dirty:false}),r=await scanRepo({repo,branch:'feature',lookup});
 assert.deepEqual(validateArtifact('scans',r),r);
 const {id,...body}=r;
 const altered={...body,summary:{...body.summary,total:999}};
 const malformed={...altered,id:idFor(altered)};
 assert.throws(()=>makePlan(malformed,[{id:'dependencies:is-number'}]),/Invalid scans artifact schema/);
 assert.throws(()=>store.put('scans',malformed),/Invalid scans artifact schema/);
 assert.throws(()=>validateArtifact('scans',{...r,unexpected:true}),/Invalid scans artifact schema/);
 assert.throws(()=>makePlan(r,[{id:'dependencies:is-number',target:7}]),/exact package targets/);
 const page=scanPage(r,0,1);assert.equal(page.totalRows,2);assert.equal(page.nextOffset,1);
 assert.throws(()=>scanPage(r,-1,1),/Invalid scan pagination/);
 assert.throws(()=>scanPage(r,0,201),/Invalid scan pagination/);
});
test('invalid plan scope and receipt schema fail before repository actions',async t=>{
 const {repo,store}=setup(t,{dirty:false}),r=await scanRepo({repo,branch:'feature',lookup}),p=makePlan(r,[{id:'dependencies:is-number'}]);
 const {id,...body}=p;
 const malformed={...body,scope:{...body.scope,repo:42}};
 assert.throws(()=>checkPlanFresh({...malformed,id:idFor(malformed)}),/Invalid plans artifact schema/);
 const receipt=approvePlan(store,p,'APPROVE '+p.id.slice(0,12));
 assert.deepEqual(validateArtifact('receipts',receipt),receipt);
 const {id:receiptId,signature:receiptSignature,...receiptBody}=receipt;
 const bad={...receiptBody,nonce:'not-hex'};
 assert.throws(()=>verifyReceipt(store,p,{...bad,id:idFor(bad),signature:signature(store,bad)}),/Invalid receipts artifact schema/);
});
test('signed incomplete or falsely passed run cannot apply',async t=>{
 const {repo,store}=setup(t,{dirty:false}),r=await scanRepo({repo,branch:'feature',lookup}),p=makePlan(r,[{id:'dependencies:is-number'}]),receipt=approvePlan(store,p,'APPROVE '+p.id.slice(0,12));
 const original=git(repo,'status','--porcelain');
 const body={id:'a'.repeat(64),planId:p.id,receiptId:receipt.id,createdAt:new Date().toISOString(),scope:p.scope,changes:p.changes,status:'prepared',validation:{state:'not_run'},artifactDir:null,sourceEdits:0};
 const invalid={...body,signature:signature(store,body)};
 assert.throws(()=>applyRun(store,p,invalid,{confirmation:'APPLY UNVERIFIED '+body.id.slice(0,12)}),/Invalid runs artifact schema/);
 const forged={...body,artifactDir:repo,artifacts:{manifest:'b'.repeat(64),lock:'c'.repeat(64)},lockDelta:[],validation:{state:'passed',baseline:{state:'passed'},updated:{state:'passed'}}};
 assert.throws(()=>applyRun(store,p,{...forged,signature:signature(store,forged)},{confirmation:'APPLY '+body.id.slice(0,12)}),/Invalid runs artifact schema/);
 assert.equal(git(repo,'status','--porcelain'),original);
});

test('canonical artifact hashing is deterministic and rejects non-JSON values',()=>{
 assert.equal(idFor({b:2,a:1}),idFor({a:1,b:2}));
 assert.equal(canonical([null,true,'yes',0]),'[null,true,"yes",0]');
 for(const v of [undefined,NaN,Infinity,new Date(),{missing:undefined},Array(1)])assert.throws(()=>canonical(v),/non-JSON/);
});

async function interruptedFixture(t){
 const {repo,tmp,store}=setup(t,{dirty:false});git(repo,'switch','feature');
 const r=await scanRepo({repo,branch:'feature',lookup}),p=makePlan(r,[{id:'dependencies:is-number',target:'5.1.0'}]),receipt=approvePlan(store,p,'APPROVE '+p.id.slice(0,12));store.put('plans',p);
 const beforePkg=fs.readFileSync(path.join(repo,'package.json')),beforeLock=fs.readFileSync(path.join(repo,'package-lock.json'));
 const m=JSON.parse(beforePkg.toString('utf8'));m.dependencies['is-number']='5.1.0';
 const afterPkg=Buffer.from(JSON.stringify(m,null,2)+'\n'),afterLock=Buffer.from(JSON.stringify(lock(m,'5.1.0'),null,2)+'\n');
 const id=idFor({repo,kind:'crash-fixture'}),runDir=path.join(store.dir,'runs',id),prepared=path.join(runDir,'prepared');fs.mkdirSync(prepared,{recursive:true});
 fs.writeFileSync(path.join(prepared,'package.json'),afterPkg);fs.writeFileSync(path.join(prepared,'package-lock.json'),afterLock);
 const body={id,planId:p.id,receiptId:receipt.id,createdAt:new Date().toISOString(),scope:p.scope,changes:p.changes,status:'prepared',validation:{state:'not_run'},artifactDir:prepared,sourceEdits:0,artifacts:{manifest:hash(afterPkg),lock:hash(afterLock)},lockDelta:[]};
 const run={...body,signature:signature(store,body)};store.put('runs',run);
 const config=path.join(tmp,'crash-config.json');write(tmp,'crash-config.json',{repo,storeDir:store.dir,id,prepared});
 const script=`
 import fs from 'node:fs';import path from 'node:path';
 import {Store,repoScope} from ${JSON.stringify(pathToFileURL(path.join(root,'src/core.mjs')).href)};
 import {beginJournal,upgradeTempPaths,stageUpgrade,replaceDurably} from ${JSON.stringify(pathToFileURL(path.join(root,'packages/runner/src/transaction.mjs')).href)};
 const cfg=JSON.parse(fs.readFileSync(process.argv[1],'utf8')),store=new Store(cfg.storeDir),run=store.get('runs',cfg.id),target=repoScope(cfg.repo,'feature');
 const original={manifest:fs.readFileSync(path.join(cfg.repo,'package.json')),lock:fs.readFileSync(path.join(cfg.repo,'package-lock.json'))};
 const updated={manifest:fs.readFileSync(path.join(cfg.prepared,'package.json')),lock:fs.readFileSync(path.join(cfg.prepared,'package-lock.json'))};
 const journal=beginJournal(store,run,target,original,updated),temps=upgradeTempPaths(journal);
 stageUpgrade(temps.manifest,updated.manifest);stageUpgrade(temps.lock,updated.lock);replaceDurably(temps.manifest,path.join(cfg.repo,'package.json'));
 process.exit(91);
 `;
 const crash=spawnSync(process.execPath,['--input-type=module','-e',script,config],{encoding:'utf8',timeout:30000});assert.equal(crash.status,91,crash.stderr);
 assert(fs.readFileSync(path.join(repo,'package.json')).equals(afterPkg));assert(fs.readFileSync(path.join(repo,'package-lock.json')).equals(beforeLock));
 // The real child exited after the first durable replacement. PIDs can be
 // reused immediately (especially on Windows CI); don't make file-integrity
 // assertions depend on a scheduler race. Only this synthetic signed fixture
 // exercises a provably live writer, then a separately verified unused PID.
 const journalFile=path.join(runDir,'apply-journal','journal.json');
 const {signature:journalSignature,...journal}=JSON.parse(fs.readFileSync(journalFile,'utf8'));
 assert.equal(journal.writerPid,crash.pid);assert.equal(journalSignature,signature(store,journal));
 const setFixtureWriter=writerPid=>{const body={...journal,writerPid};fs.writeFileSync(journalFile,JSON.stringify({...body,signature:signature(store,body)},null,2)+'\n')};
 setFixtureWriter(process.pid);
 assert.throws(()=>recoverRun(store,p,run,{worktree:repo,confirmation:'RECOVER '+run.id.slice(0,12)}),/Original update process is still running/);
 assert(fs.readFileSync(path.join(repo,'package.json')).equals(afterPkg));assert(fs.readFileSync(path.join(repo,'package-lock.json')).equals(beforeLock));
 let deadPid=null;
 for(let pid=2147483647;pid>2147483647-64;pid--){
  try{process.kill(pid,0)}catch(e){if(e.code==='ESRCH'){deadPid=pid;break}if(e.code!=='EPERM'&&e.code!=='EINVAL')throw e}
 }
 assert.notEqual(deadPid,null,'could not verify an unused synthetic writer PID');setFixtureWriter(deadPid);
 return {repo,tmp,store,p,run,beforePkg,beforeLock,afterPkg,afterLock,runDir};
}
test('interrupted child update can recover exact original bytes, only with human confirmation',async t=>{
 const {repo,store,p,run,beforePkg,beforeLock,afterPkg}=await interruptedFixture(t);
 assert.throws(()=>recoverRun(store,p,run,{worktree:repo,confirmation:'yes'}),/confirmation mismatch/);
 const cli=spawnSync(process.execPath,[path.join(root,'src/cli.mjs'),'recover','--run',run.id,'--worktree',repo,'--state-dir',store.dir],{encoding:'utf8'});assert.equal(cli.status,1);assert.match(cli.stderr,/Interactive terminal required/);
 assert(fs.readFileSync(path.join(repo,'package.json')).equals(afterPkg));
 const result=recoverRun(store,p,run,{worktree:repo,confirmation:'RECOVER '+run.id.slice(0,12)});
 assert.equal(result.status,'recovered_local');assert.deepEqual(result.leftoverTemps,[]);assert(fs.readFileSync(path.join(repo,'package.json')).equals(beforePkg));assert(fs.readFileSync(path.join(repo,'package-lock.json')).equals(beforeLock));assert.equal(git(repo,'status','--porcelain'),'');
 assert.throws(()=>recoverRun(store,p,run,{worktree:repo,confirmation:'RECOVER '+run.id.slice(0,12)}),/already finalized/);
});
test('interrupted recovery refuses unrelated edits and tampered backups without overwriting files',async t=>{
 const {repo,store,p,run,beforeLock,afterPkg,runDir}=await interruptedFixture(t);
 const custom=Buffer.from(JSON.stringify({...JSON.parse(afterPkg.toString('utf8')),description:'keep my unrelated changes'},null,2)+'\n');
 fs.writeFileSync(path.join(repo,'package.json'),custom);
 const recover=()=>recoverRun(store,p,run,{worktree:repo,confirmation:'RECOVER '+run.id.slice(0,12)});
 assert.throws(recover,/unrelated changes/);assert(fs.readFileSync(path.join(repo,'package.json')).equals(custom));assert(fs.readFileSync(path.join(repo,'package-lock.json')).equals(beforeLock));
 fs.writeFileSync(path.join(repo,'package.json'),afterPkg);
 fs.writeFileSync(path.join(runDir,'apply-journal','manifest.before'),'tampered');
 assert.throws(recover,/backup integrity mismatch/);assert(fs.readFileSync(path.join(repo,'package.json')).equals(afterPkg));assert(fs.readFileSync(path.join(repo,'package-lock.json')).equals(beforeLock));
});

test('public lookup withholds private, mixed, unknown and unauthorized scoped package names',async t=>{
 const {repo}=setup(t,{dirty:false});git(repo,'switch','feature');
 const m=manifest('5.0.0',{dependencies:{'is-number':'^5.0.0','private-sdk':'^1.0.0','unknown-sdk':'^1.0.0','@types/fixture':'^1.0.0'}});
 const l=lock(m,'5.0.0'),strong='sha512-'+Buffer.alloc(64).toString('base64');
 l.packages['node_modules/private-sdk']={version:'1.0.0',resolved:'https://private.example.invalid/private-sdk/-/sdk.tgz',integrity:strong};
 l.packages['node_modules/unknown-sdk']={version:'1.0.0',resolved:'https://registry.npmjs.org/unknown-sdk/-/sdk.tgz'};
 l.packages['node_modules/@types/fixture']={version:'1.0.0',resolved:'https://registry.npmjs.org/@types/fixture/-/fixture-1.0.0.tgz',integrity:strong};
 l.packages['node_modules/is-buffer/node_modules/is-number']={version:'5.0.0',resolved:'https://private.example.invalid/is-number/-/number.tgz',integrity:strong};
 write(repo,'package.json',m);write(repo,'package-lock.json',l);git(repo,'add','.');git(repo,'commit','-m','mixed registry fixture');
 let calls=[];const fake=async name=>{calls.push(name);return {versions:['1.0.0','2.0.5','2.1.0','5.0.0','7.0.0'],latest:'7.0.0'}};
 let r=await scanRepo({repo,branch:'feature',publicLookup:true,lookup:fake});
 assert.deepEqual(calls,['is-buffer']);assert.equal(r.rows.find(x=>x.name==='is-number').registryEvidence,'mixed');assert.equal(r.rows.find(x=>x.name==='private-sdk').registryEvidence,'non_public');assert.equal(r.rows.find(x=>x.name==='unknown-sdk').registryEvidence,'unknown');assert.equal(r.rows.find(x=>x.name==='@types/fixture').reasonCode,'scope_not_allowed');
 assert.equal(r.rows.find(x=>x.name==='is-buffer').actionable,false);assert.equal(r.rows.find(x=>x.name==='private-sdk').reasonCode,'registry_provenance');
 write(repo,'.npmrc','registry=https://private.example.invalid/\n');git(repo,'add','.npmrc');git(repo,'commit','-m','custom registry config');calls=[];
 r=await scanRepo({repo,branch:'feature',publicLookup:true,allowedScopes:['@types'],lookup:fake});assert.deepEqual(calls,[]);assert(r.rows.every(x=>x.registryEvidence==='custom_config'&&!x.actionable));
});
test('public origin policy rejects lookalikes, credential URLs, wrong tarballs and weak integrity',()=>{
 const good='sha512-'+Buffer.alloc(64).toString('base64'),name='node_modules/example';
 assert(isPublicLockEntry(name,{version:'1.0.0',resolved:'https://registry.npmjs.org/example/-/example-1.0.0.tgz',integrity:good}));
 for(const resolved of ['https://registry.npmjs.org.example.invalid/example/-/example-1.0.0.tgz','http://registry.npmjs.org/example/-/example-1.0.0.tgz','https://registry.npmjs.org/other/-/example-1.0.0.tgz','https://registry.npmjs.org/example/-/example-1.0.0.tgz?auth=fixture','https://user@registry.npmjs.org/example/-/example-1.0.0.tgz','file:../example.tgz'])assert.equal(isPublicLockEntry(name,{version:'1.0.0',resolved,integrity:good}),false);
 assert.equal(isPublicLockEntry(name,{version:'1.0.0',resolved:'https://registry.npmjs.org/example/-/example-1.0.0.tgz',integrity:'sha1-'+Buffer.alloc(20).toString('base64')}),false);
 assert.equal(isPublicLockEntry(name,{version:'1.0.0',resolved:'https://registry.npmjs.org/example/-/example-1.0.0.tgz',integrity:'sha512-short'}),false);
});
test('a uniquely resolved public optional dependency may plan, duplicate direct categories cannot',async t=>{
 const {repo,store}=setup(t,{dirty:false});git(repo,'switch','feature');
 const m=manifest('5.0.0',{dependencies:{},optionalDependencies:{'is-number':'^5.0.0'}});
 const l=lock(m,'5.0.0');l.packages[''].optionalDependencies=m.optionalDependencies;l.packages['node_modules/is-number'].optional=true;
 write(repo,'package.json',m);write(repo,'package-lock.json',l);git(repo,'add','.');git(repo,'commit','-m','optional fixture');
 let r=await scanRepo({repo,branch:'feature',lookup}),row=r.rows.find(x=>x.category==='optionalDependencies');
 assert.equal(row.actionable,true);const p=makePlan(r,[{id:row.id,target:'7.0.0'}]);assert.equal(p.changes[0].category,'optionalDependencies');assert(approvePlan(store,p,'APPROVE '+p.id.slice(0,12)));
 m.dependencies={'is-number':'^5.0.0'};l.packages[''].dependencies=m.dependencies;write(repo,'package.json',m);write(repo,'package-lock.json',l);git(repo,'add','.');git(repo,'commit','-m','duplicate direct categories');
 r=await scanRepo({repo,branch:'feature',lookup});assert(r.rows.filter(x=>x.name==='is-number').every(x=>!x.actionable&&x.reasonCode==='duplicate_declaration'));
});
test('missing currently locked release is incomplete rather than actionable',async t=>{
 const {repo}=setup(t,{dirty:false});const r=await scanRepo({repo,branch:'feature',lookup:async n=>n==='is-number'?{versions:['5.1.0','7.0.0'],latest:'7.0.0'}:catalog[n]});
 const row=r.rows.find(x=>x.name==='is-number');assert.equal(row.status,'unknown');assert.equal(row.reasonCode,'metadata_incomplete');assert.equal(row.actionable,false);assert.deepEqual(row.allowedTargets,[]);
});

async function repairFixture(t){
 const {repo,tmp,store}=setup(t,{dirty:false});git(repo,'switch','feature');fs.mkdirSync(path.join(repo,'src'));
 const original="const isNumber=require('is-number');\nmodule.exports=value=>require('is-number/package.json').version.startsWith('5.')&&isNumber(value);\n";
 const replacement="const isNumber=require('is-number');\nmodule.exports=value=>isNumber(value);\n";
 write(repo,'src/adapter.cjs',original);write(repo,'src/unrelated.cjs',"module.exports=42;\n");git(repo,'add','.');git(repo,'commit','-m','source fixture');
 const r=await scanRepo({repo,branch:'feature',publicLookup:true,lookup}),p=makePlan(r,[{id:'dependencies:is-number',target:'7.0.0'}]);store.put('scans',r);store.put('plans',p);const receipt=approvePlan(store,p,'APPROVE '+p.id.slice(0,12));
 const m=JSON.parse(fs.readFileSync(path.join(repo,'package.json'),'utf8'));m.dependencies['is-number']='7.0.0';
 const pkg=Buffer.from(JSON.stringify(m,null,2)+'\n'),l=Buffer.from(JSON.stringify(lock(m,'7.0.0'),null,2)+'\n'),id=idFor({repo,kind:'repair-fixture'}),prepared=path.join(store.dir,'runs',id,'prepared');fs.mkdirSync(prepared,{recursive:true});fs.writeFileSync(path.join(prepared,'package.json'),pkg);fs.writeFileSync(path.join(prepared,'package-lock.json'),l);
 const pass=name=>({name,status:'passed',exitCode:0,signal:null,error:null,summary:null}),validation={state:'failed',baseline:{state:'passed',checks:[pass('npm ci (scripts disabled)'),pass('test')]},updated:{state:'failed',checks:[pass('npm ci (scripts disabled)'),{name:'test',status:'failed',exitCode:1,signal:null,error:null,summary:'fixture only'}]}};
 const body={id,planId:p.id,receiptId:receipt.id,createdAt:new Date().toISOString(),scope:p.scope,changes:p.changes,status:'compatibility_review_required',validation,artifactDir:prepared,sourceEdits:0,artifacts:{manifest:hash(pkg),lock:hash(l)},lockDelta:[]};store.put('runs',{...body,signature:signature(store,body)});
 const context=compatibilityContext(store,id),source=context.sourceCandidates.find(c=>c.path==='src/adapter.cjs');assert(source);
 const edit={path:source.path,package:source.package,beforeHash:source.beforeHash,replacement,reason:'Synthetic obsolete version guard migration'};
 return {repo,tmp,store,p,id,original,replacement,edit,context,validation};
}
function syntheticValidatedRepair(x,candidate){
 const id=idFor({candidate:candidate.id,fixture:'validated-transaction'});fs.mkdirSync(path.join(x.store.dir,'repairs',id));
 const check=name=>({name,status:'passed',exitCode:0,signal:null,error:null,summary:null});
 const body={schema:1,id,repairCandidateId:candidate.id,runId:x.id,planId:x.p.id,scope:x.p.scope,sourcePaths:candidate.edits.map(e=>e.path),createdAt:new Date().toISOString(),status:'validated',validation:{state:'passed',baseline:x.validation.baseline,updated:{state:'passed',checks:[check('npm ci (scripts disabled)'),check('test')]}}};
 x.store.put('repairs',{...body,signature:signature(x.store,body)});return id;
}
test('compatibility impact and exact candidate reject unrelated packages, tests, stale digests and risky edits',async t=>{
 const x=await repairFixture(t),{store,repo,p,id,edit,context}=x;
 assert.equal(context.repairEligible,true);assert.deepEqual(inspectImpact(p)[0].paths,['src/adapter.cjs']);assert.equal(context.packages[0].status,'matched');assert.equal(context.failedChecks[0].name,'test');assert(!JSON.stringify(context).includes('fixture only'));
 for(const bad of [{...edit,package:'is-buffer'},{...edit,path:'test.cjs'},{...edit,path:'../escape.js'},{...edit,path:'src/unrelated.cjs'},{...edit,beforeHash:'0'.repeat(64)},{...edit,replacement:edit.replacement+'fetch("https://example.invalid");\n'},{...edit,replacement:edit.replacement+'// line\n'.repeat(100)}])assert.throws(()=>createRepairCandidate(store,id,[bad]));
 const candidate=createRepairCandidate(store,id,[edit]);assert.equal(candidate.edits.length,1);assert.equal(repairDiff(store,candidate.id).changes[0].path,edit.path);
 assert.throws(()=>validateRepair(store,candidate.id,'yes'),/confirmation/);assert.equal(git(repo,'status','--porcelain'),'');
 const f=store.file('repairCandidates',candidate.id),changed={...candidate,edits:[{...candidate.edits[0],replacement:'tampered'}]};write(path.dirname(f),path.basename(f),changed);assert.throws(()=>repairDiff(store,candidate.id),/integrity/);
});
test('validated synthetic repair applies only exact manifest lock and reviewed source; user approval required',async t=>{
 const x=await repairFixture(t),candidate=createRepairCandidate(x.store,x.id,[x.edit]),repairId=syntheticValidatedRepair(x,candidate);
 assert.throws(()=>applyRepair(x.store,repairId,{confirmation:'yes'}),/confirmation/);
 const marker=path.join(x.repo,'dirty.txt');fs.writeFileSync(marker,'preserve');assert.throws(()=>applyRepair(x.store,repairId,{confirmation:'APPLY REPAIR '+repairId.slice(0,12)}),/clean exact/);fs.unlinkSync(marker);
 const result=applyRepair(x.store,repairId,{confirmation:'APPLY REPAIR '+repairId.slice(0,12)});
 assert.deepEqual(result.changedFiles,['package.json','package-lock.json','src/adapter.cjs']);assert.equal(result.sourceEdits,1);assert.equal(result.committed,false);assert.equal(result.pushed,false);
 assert.equal(fs.readFileSync(path.join(x.repo,'src/adapter.cjs'),'utf8').replace(/\r\n/g,'\n'),x.replacement);
 assert.deepEqual(git(x.repo,'diff','--name-only').split('\n').sort(),['package-lock.json','package.json','src/adapter.cjs']);
 assert.throws(()=>recoverRepair(x.store,repairId,{worktree:x.repo,confirmation:'RECOVER REPAIR '+repairId.slice(0,12)}),/finalized/);
});
test('interrupted multi-file repair restores exact original bytes and refuses unrelated edits',async t=>{
 const x=await repairFixture(t),candidate=createRepairCandidate(x.store,x.id,[x.edit]),id=syntheticValidatedRepair(x,candidate);
 const paths=['package.json','package-lock.json','src/adapter.cjs'],before=paths.map(f=>fs.readFileSync(path.join(x.repo,f)));
 const config=path.join(x.tmp,'repair-crash.json'),script=path.join(x.tmp,'repair-crash.mjs');write(x.tmp,'repair-crash.json',{repo:x.repo,state:x.store.dir,id,core:pathToFileURL(path.join(root,'src/core.mjs')).href});
 write(x.tmp,'repair-crash.mjs',`import fs from 'node:fs';import path from 'node:path';const c=JSON.parse(fs.readFileSync(process.argv[2],'utf8'));const {Store,applyRepair}=await import(c.core);const rename=fs.renameSync;fs.renameSync=(a,b)=>{rename(a,b);if(fs.realpathSync.native(b)===fs.realpathSync.native(path.join(c.repo,'package-lock.json')))process.exit(77)};applyRepair(new Store(c.state),c.id,{worktree:c.repo,confirmation:'APPLY REPAIR '+c.id.slice(0,12)});`);
 const child=spawnSync(process.execPath,[script,config],{encoding:'utf8'});assert.equal(child.status,77,child.stderr);
 assert(!fs.readFileSync(path.join(x.repo,'package.json')).equals(before[0]));assert(!fs.readFileSync(path.join(x.repo,'package-lock.json')).equals(before[1]));assert(fs.readFileSync(path.join(x.repo,'src/adapter.cjs')).equals(before[2]));
 const marker=path.join(x.repo,'unrelated.txt');fs.writeFileSync(marker,'keep');const recover=()=>recoverRepair(x.store,id,{worktree:x.repo,confirmation:'RECOVER REPAIR '+id.slice(0,12)});
 assert.throws(recover,/unrelated edits/);fs.unlinkSync(marker);
 const restored=recover();assert.deepEqual(restored.restoredFiles,paths);assert.deepEqual(restored.leftoverTemps,[]);
 for(let i=0;i<paths.length;i++)assert(fs.readFileSync(path.join(x.repo,paths[i])).equals(before[i]));
 assert.equal(git(x.repo,'status','--porcelain'),'');
});

test('actual MCP compatibility context and candidate are branch allowlisted and never change source',async t=>{
 const x=await repairFixture(t),transport=new StdioClientTransport({command:process.execPath,args:[path.join(root,'src/mcp.mjs')],env:{...process.env,BRANCHMINT_REPO:x.repo,BRANCHMINT_BRANCHES:'feature',BRANCHMINT_PUBLIC_NPM:'1',BRANCHMINT_STATE_DIR:x.store.dir}});
 const client=new Client({name:'repair-mcp-fixture',version:'1.0.0'});t.after(()=>client.close());await client.connect(transport);
 let res=await client.callTool({name:'inspect_update_impact',arguments:{planId:x.p.id}});assert.equal(JSON.parse(res.content[0].text)[0].paths[0],'src/adapter.cjs');
 res=await client.callTool({name:'get_compatibility_context',arguments:{runId:x.id}});assert.equal(JSON.parse(res.content[0].text).repairEligible,true);
 res=await client.callTool({name:'create_repair_candidate',arguments:{runId:x.id,edits:[x.edit]}});assert.equal(res.isError,undefined);assert(JSON.parse(res.content[0].text).candidateId);
 assert.equal(git(x.repo,'status','--porcelain'),'');assert.equal(fs.readFileSync(path.join(x.repo,'src/adapter.cjs'),'utf8').replace(/\r\n/g,'\n'),x.original);
});
test('canonical repository aliases preserve identity and reject nested roots',t=>{
 const {repo,tmp,store}=setup(t,{dirty:false});
 const canonicalRoot=fs.realpathSync.native(repo),nested=path.join(repo,'nested'),alias=path.join(tmp,'repo-alias');
 fs.mkdirSync(nested);
 fs.symlinkSync(repo,alias,process.platform==='win32'?'junction':'dir');
 assert.equal(repoScope(alias,'main').repo,canonicalRoot);
 assert.equal(listBranches(alias).repo,canonicalRoot);
 assert.throws(()=>repoScope(nested,'main'),/repository root/);
 const registry=new ProjectRegistry(store);
 const input={id:'alias',name:'Alias',repo:alias,defaultBranch:'main',branches:['main'],publicNpm:false,allowedScopes:[]};
 assert.equal(registry.save(input,listBranches,{confirmation:'REGISTER PROJECT alias'}).repo,canonicalRoot);
 if(process.platform==='win32'){
  const alternate=repo.replace(/^[A-Za-z]:/,drive=>drive===drive.toUpperCase()?drive.toLowerCase():drive.toUpperCase());
  assert.equal(repoScope(alternate,'main').repo,canonicalRoot);
  assert.equal(listBranches(alternate).repo,canonicalRoot);
 }
});
test('same-second atomic replacement remains visible to Git without staging',async t=>{
 const {repo}=setup(t,{dirty:false}),target=path.join(repo,'package.json'),staged=path.join(repo,'staged.tmp');
 const {stageUpgrade,replaceDurably}=await import('../packages/runner/src/transaction.mjs');
 assert.equal(git(repo,'diff','--name-only'),'');
 const before=fs.readFileSync(target),after=Buffer.from(before.toString().replace('^6.0.0','^7.0.0'));
 assert.equal(before.length,after.length);assert(!before.equals(after));
 const original=fs.statSync(target);
 stageUpgrade(staged,after);fs.utimesSync(staged,original.atime,original.mtime);
 replaceDurably(staged,target);
 assert.notEqual(Math.floor(fs.statSync(target).mtimeMs/1000),Math.floor(original.mtimeMs/1000));
 assert(fs.readFileSync(target).equals(after));
 assert.equal(git(repo,'diff','--name-only'),'package.json');
 assert.equal(git(repo,'diff','--cached','--name-only'),'');
});
test('state accepts selected parent alias but rejects state-root and child redirects',t=>{
 const {tmp}=setup(t,{dirty:false}),realParent=path.join(tmp,'real-parent'),alias=path.join(tmp,'parent-alias');
 fs.mkdirSync(realParent);fs.symlinkSync(realParent,alias,process.platform==='win32'?'junction':'dir');
 const selected=path.join(alias,'state'),state=new Store(selected);
 assert.equal(state.dir,path.join(fs.realpathSync.native(realParent),'state'));
 const outside=path.join(tmp,'outside-state');fs.mkdirSync(outside);
 const maliciousRoot=path.join(alias,'malicious');fs.symlinkSync(outside,maliciousRoot,process.platform==='win32'?'junction':'dir');
 assert.throws(()=>new Store(maliciousRoot),/Unsafe state directory/);
 assert.deepEqual(fs.readdirSync(outside),[]);
 const original=path.join(state.dir,'plans');fs.renameSync(original,path.join(state.dir,'plans-original'));
 fs.symlinkSync(outside,original,process.platform==='win32'?'junction':'dir');
 assert.throws(()=>state.file('plans','0'.repeat(64)),/Unsafe state directory/);
 assert.deepEqual(fs.readdirSync(outside),[]);
});
