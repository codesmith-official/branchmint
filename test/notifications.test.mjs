import {test} from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {execFileSync,spawnSync} from 'node:child_process';
import {fileURLToPath,pathToFileURL} from 'node:url';
import {scanRepo,listBranches,makePlan,checkPlanFresh,Store,approvePlan,verifyReceipt,preparePlan,applyRun,idFor,signature,validateArtifact,scanPage,canonical,hash,recoverRun,isPublicLockEntry,ProjectRegistry,NotificationDefaults,selectProject,verifyProjectBinding,parseNotificationSettings,NotificationOutbox,notificationSnapshotFresh,renderChannelPreview,LocalScheduler,repoScope,NotificationDelivery,createHttpTransport,providerEndpoint,WindowsConnectionVault,createSmtpTransport,smtpConnection,smtpOptions,resolvePublicIpv4,publicIpv4,pinnedOptions,AutoDeliveryPolicy,workerTick,startupPlan,manageStartup,NativeConnectionVault,unixStartupPlan,manageUnixStartup} from '../src/core.mjs';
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
test('local multi-project profiles, global notification copies and stale approval protection',async t=>{
 const a=setup(t,{dirty:false}),b=setup(t,{dirty:false}),registry=new ProjectRegistry(a.store),defaults=new NotificationDefaults(a.store);
 assert.equal(defaults.get().settings.enabled,false);
 const settings={enabled:true,recipients:[{channel:'email',destination:'developer@example.invalid',role:'developer'},{channel:'google_chat',destination:'engineering-space',role:'manager'}],frequency:'on_change',managerDigest:'weekly',events:{updates:true,applied:true,failures:false}};
 const saved=defaults.save(settings,'SAVE GLOBAL NOTIFICATIONS');assert.equal(saved.configured,true);
 const input={id:'alpha',name:'Alpha',repo:a.repo,defaultBranch:'feature',branches:['feature'],publicNpm:false,allowedScopes:[],notifications:defaults.copy()};
 const p1=registry.save(input,listBranches,{confirmation:'REGISTER PROJECT alpha'});
 const second={id:'beta',name:'Beta',repo:b.repo,defaultBranch:'main',branches:['main','feature'],publicNpm:true,allowedScopes:['@types']};
 const p2=registry.save(second,listBranches,{confirmation:'REGISTER PROJECT beta'});
 assert.deepEqual(registry.list().map(p=>p.id),['alpha','beta']);
 assert.equal(p1.notifications.source,'global-copy');assert.equal(p1.notifications.settings.recipients.length,2);
 assert.equal(p2.notifications.settings.enabled,false);
 defaults.save({...settings,recipients:[{channel:'email',destination:'manager@example.invalid',role:'manager'}]},'SAVE GLOBAL NOTIFICATIONS');
 assert.deepEqual(registry.get('alpha').notifications.settings,settings);
 assert.equal(registry.get('alpha').notifications.copiedFrom,saved.digest);
 assert.throws(()=>selectProject(p1,'main'),/allowlist/);
 assert.throws(()=>registry.save({...input,id:'bad',branches:['missing'],defaultBranch:'missing'},listBranches,{confirmation:'REGISTER PROJECT bad'}),/existing exact local branches/);
 assert.throws(()=>registry.save(input,listBranches,{confirmation:'REGISTER PROJECT alpha'}),/already exists/);
 const cat=path.join(a.tmp,'project-catalog.json');write(a.tmp,'project-catalog.json',catalog);
 const runCli=(...args)=>spawnSync(process.execPath,[path.join(root,'src/cli.mjs'),...args,'--state-dir',a.store.dir],{encoding:'utf8'});
 const result=runCli('project-scan','--project','alpha','--offline-catalog',cat,'--json');assert.equal(result.status,0,result.stderr);
 const report=JSON.parse(result.stdout);assert.equal(report.project.id,'alpha');assert.equal(report.scope.repo,fs.realpathSync.native(a.repo));assert.equal(report.scope.branch,'feature');
 const plan=makePlan(report,[{id:'dependencies:is-number',target:'7.0.0'}]);assert.equal(plan.project.digest,report.project.digest);verifyProjectBinding(a.store,plan);
 assert.throws(()=>approvePlan(a.store,plan,'yes'),/phrase mismatch/);const oldReceipt=approvePlan(a.store,plan,'APPROVE '+plan.id.slice(0,12));
 const changed=registry.save({...input,name:'Alpha revised',notifications:undefined},listBranches,{replace:true,confirmation:'REPLACE PROJECT alpha'});
 assert.deepEqual(changed.notifications.settings,settings);
 assert.throws(()=>approvePlan(a.store,plan,'APPROVE '+plan.id.slice(0,12)),/Project profile changed/);assert.throws(()=>preparePlan(a.store,plan,oldReceipt),/Project profile changed/);
 assert.throws(()=>registry.remove('beta','yes'),/confirmation mismatch/);assert.equal(registry.remove('beta','REMOVE PROJECT beta').repoUnchanged,true);
 assert(fs.existsSync(path.join(b.repo,'package.json')));assert.equal(git(b.repo,'status','--porcelain'),'');
 assert.throws(()=>parseNotificationSettings({...settings,smtpPassword:'fixture'}),/Invalid notification settings/);
 assert.throws(()=>parseNotificationSettings({...settings,recipients:[{channel:'slack',destination:'https://example.invalid/hook',role:'developer'}]}),/Invalid notification settings/);
});
test('multi-project MCP allows only owner-selected projects and never shares recipients',async t=>{
 const a=setup(t,{dirty:false}),b=setup(t,{dirty:false}),registry=new ProjectRegistry(a.store);
 const make=(id,repo,branch)=>({id,name:id,repo,defaultBranch:branch,branches:[branch],publicNpm:false,allowedScopes:[],notifications:{source:'custom',settings:{enabled:true,recipients:[{channel:'google_chat',destination:'secret-room-reference',role:'manager'}],frequency:'on_change',managerDigest:'none',events:{updates:true,applied:false,failures:false}}}});
 registry.save(make('alpha',a.repo,'feature'),listBranches,{confirmation:'REGISTER PROJECT alpha'});
 registry.save(make('beta',b.repo,'main'),listBranches,{confirmation:'REGISTER PROJECT beta'});
 registry.save(make('hidden',b.repo,'feature'),listBranches,{confirmation:'REGISTER PROJECT hidden'});
 const transport=new StdioClientTransport({command:process.execPath,args:[path.join(root,'src/mcp.mjs')],env:{...process.env,BRANCHMINT_REPO:'',BRANCHMINT_PROJECT_IDS:'alpha,beta',BRANCHMINT_BRANCHES:'',BRANCHMINT_PUBLIC_NPM:'0',BRANCHMINT_PUBLIC_SCOPES:'',BRANCHMINT_STATE_DIR:a.store.dir}});
 const client=new Client({name:'multi-project-test',version:'1.0.0'});t.after(()=>client.close());await client.connect(transport);
 const call=(name,args)=>client.callTool({name,arguments:args});
 const tools=await client.listTools();assert.deepEqual(tools.tools.map(x=>x.name).sort(),['create_repair_candidate','create_update_plan','get_compatibility_context','get_scan_page','inspect_update_impact','list_local_branches','list_projects','scan_dependencies']);
 let res=await call('list_projects',{});assert.deepEqual(JSON.parse(res.content[0].text).map(p=>p.id),['alpha','beta']);assert(!res.content[0].text.includes('secret-room-reference'));
 res=await call('scan_dependencies',{projectId:'hidden'});assert.equal(res.isError,true);
 res=await call('scan_dependencies',{projectId:'alpha',branch:'main'});assert.equal(res.isError,true);
 res=await call('scan_dependencies',{projectId:'alpha'});const alpha=JSON.parse(res.content[0].text);assert.equal(alpha.project.id,'alpha');assert.equal(alpha.scope.branch,'feature');assert.equal(alpha.scope.repo,fs.realpathSync.native(a.repo));
 res=await call('scan_dependencies',{projectId:'beta'});const beta=JSON.parse(res.content[0].text);assert.equal(beta.project.id,'beta');assert.equal(beta.scope.repo,fs.realpathSync.native(b.repo));
 res=await call('get_scan_page',{projectId:'beta',scanId:alpha.id});assert.equal(res.isError,true);
 res=await call('create_update_plan',{projectId:'beta',scanId:alpha.id,selections:[{id:'dependencies:is-number'}]});assert.equal(res.isError,true);
 res=await call('get_scan_page',{projectId:'alpha',scanId:alpha.id});assert.equal(res.isError,undefined);
});

test('notification outbox deduplicates availability, detects latest changes and suppresses dirty linked worktrees',async t=>{
 const {repo,tmp,store}=setup(t,{dirty:false}),registry=new ProjectRegistry(store);
 const settings={enabled:true,recipients:[{channel:'email',destination:'developer@example.invalid',role:'developer'},{channel:'google_chat',destination:'private-space-reference',role:'manager'}],frequency:'on_change',managerDigest:'weekly',events:{updates:true,applied:true,failures:true}};
 const profile=registry.save({id:'notifier',name:'Notifier',repo,defaultBranch:'feature',branches:['feature'],publicNpm:true,allowedScopes:[],notifications:{source:'custom',settings}},listBranches,{confirmation:'REGISTER PROJECT notifier'});
 const outbox=new NotificationOutbox(store),scan=async(latest='7.0.0',offline=false)=>{
  const versions=latest==='5.0.0'?['5.0.0']:['5.0.0','5.1.0','6.0.0','7.0.0',...(latest==='8.0.0'?['8.0.0']:[])];
  const report=await scanRepo({...selectProject(profile),publicLookup:!offline,lookup:async n=>n==='is-number'?{versions,latest}:catalog[n]});store.put('scans',report);return report;
 };
 let r=await scan();assert.equal(notificationSnapshotFresh(r.scope),true);
 const first=outbox.observeScan(r.id,notificationSnapshotFresh);assert.equal(first.status,'queued');
 r=await scan();assert.equal(outbox.observeScan(r.id,notificationSnapshotFresh).status,'unchanged');
 let preview=outbox.preview('notifier',notificationSnapshotFresh);assert.equal(preview.previews.length,2);
 assert.equal(preview.previews.find(p=>p.channel==='email').frequency,'on_change');assert.equal(preview.previews.find(p=>p.channel==='google_chat').frequency,'weekly_digest');
 assert(!JSON.stringify(preview).includes('private-space-reference'));assert(!JSON.stringify(preview).includes('developer@example.invalid'));assert(!JSON.stringify(preview).includes(repo));
 r=await scan('8.0.0');const changed=outbox.observeScan(r.id,notificationSnapshotFresh);assert.equal(changed.status,'queued');assert.notEqual(changed.eventId,first.eventId);
 preview=outbox.preview('notifier',notificationSnapshotFresh);assert.equal(preview.previews.length,2);assert(JSON.stringify(preview).includes('latest: 8.0.0'));assert(preview.previews.every(p=>p.eventIds[0]===changed.eventId));
 const wt=path.join(tmp,'checked-feature');git(repo,'worktree','add',wt,'feature');
 assert(notificationSnapshotFresh(r.scope));const original=fs.readFileSync(path.join(wt,'package.json'));
 fs.writeFileSync(path.join(wt,'package.json'),Buffer.concat([original,Buffer.from(' ')]));assert.equal(notificationSnapshotFresh(r.scope),false);
 assert.equal(outbox.observeScan(r.id,notificationSnapshotFresh).status,'skipped');assert.equal(outbox.preview('notifier',notificationSnapshotFresh).previews.length,0);
 fs.writeFileSync(path.join(wt,'package.json'),original);fs.writeFileSync(path.join(wt,'marker.txt'),'unrelated committed marker\n');git(wt,'add','marker.txt');git(wt,'commit','-m','unrelated commit');
 r=await scan('8.0.0');assert(notificationSnapshotFresh(r.scope));assert.equal(outbox.observeScan(r.id,notificationSnapshotFresh).status,'unchanged');
 preview=outbox.preview('notifier',notificationSnapshotFresh);assert.equal(preview.previews.length,2);assert(JSON.stringify(preview).includes(r.scope.commit.slice(0,12)));assert(preview.previews.every(p=>p.eventIds[0]===changed.eventId));
 r=await scan('5.0.0');assert.equal(outbox.observeScan(r.id,notificationSnapshotFresh).status,'cleared');assert.equal(outbox.preview('notifier',notificationSnapshotFresh).previews.length,0);
 r=await scan('7.0.0');const again=outbox.observeScan(r.id,notificationSnapshotFresh);assert.equal(again.status,'queued');assert.notEqual(again.eventId,first.eventId);
 const offline=await scan('7.0.0',true);assert.equal(outbox.observeScan(offline.id,notificationSnapshotFresh).status,'skipped');
 const cli=spawnSync(process.execPath,[path.join(root,'src/cli.mjs'),'notifications-preview','--project','notifier','--state-dir',store.dir],{encoding:'utf8'});assert.equal(cli.status,0,cli.stderr);assert.equal(JSON.parse(cli.stdout).dryRun,true);
});
test('failed-run notification preview is deduplicated and contains no raw errors or recipient addresses',async t=>{
 const {repo,store}=setup(t,{dirty:false}),registry=new ProjectRegistry(store);
 const settings={enabled:true,recipients:[{channel:'slack',destination:'private-channel-ref',role:'developer'}],frequency:'on_change',managerDigest:'none',events:{updates:false,applied:false,failures:true}};
 const profile=registry.save({id:'failure',name:'Failure project',repo,defaultBranch:'feature',branches:['feature'],publicNpm:true,allowedScopes:[],notifications:{source:'custom',settings}},listBranches,{confirmation:'REGISTER PROJECT failure'});
 const report=await scanRepo({...selectProject(profile),lookup});const p=makePlan(report,[{id:'dependencies:is-number',target:'7.0.0'}]);store.put('plans',p);const receipt=approvePlan(store,p,'APPROVE '+p.id.slice(0,12));
 const body={id:idFor({repo,case:'failed-run'}),planId:p.id,receiptId:receipt.id,createdAt:new Date().toISOString(),scope:p.scope,changes:p.changes,status:'blocked',validation:{state:'not_run'},artifactDir:null,sourceEdits:0,error:'PRIVATE_RAW_ERROR_TOKEN '+repo};
 const run={...body,signature:signature(store,body)};store.put('runs',run);
 const outbox=new NotificationOutbox(store);assert.equal(outbox.recordRun(p.id,run.id).status,'queued');assert.equal(outbox.recordRun(p.id,run.id).status,'already_queued');
 const preview=outbox.preview('failure',notificationSnapshotFresh);assert.equal(preview.previews.length,1);const output=JSON.stringify(preview);assert(!output.includes('PRIVATE_RAW_ERROR_TOKEN'));assert(!output.includes('private-channel-ref'));assert(!output.includes(repo));assert(output.includes('Local validation failed'));
});
test('channel preview payloads are transport-free and mention-safe',()=>{
 const channels=['email','slack','teams','google_chat','discord','telegram','mattermost','rocket_chat','webex','matrix','custom_webhook'];
 for(const channel of channels){const rendered=renderChannelPreview(channel,'Title\r\nInjected','Hello @everyone <@123>');assert(rendered);const output=JSON.stringify(rendered);assert(!output.includes('@everyone'));assert(!output.includes('<@123>'));}
 assert.equal(renderChannelPreview('slack','t','x').mrkdwn,false);
 assert.deepEqual(renderChannelPreview('discord','t','x').allowed_mentions,{parse:[]});
 assert.equal(renderChannelPreview('teams','t','x').type,'message');
 assert.equal(renderChannelPreview('email','A\r\nB','x').subject,'A B');
});

test('scheduler defaults daily, catches up once, supports manual scans and independent project intervals',async t=>{
 const {repo,store}=setup(t,{dirty:false}),registry=new ProjectRegistry(store);
 const input={id:'daily',name:'Daily',repo,defaultBranch:'feature',branches:['feature','main'],publicNpm:true,allowedScopes:[]};
 registry.save(input,listBranches,{confirmation:'REGISTER PROJECT daily'});
 registry.save({...input,id:'weekly'},listBranches,{confirmation:'REGISTER PROJECT weekly'});
 let clock=Date.UTC(2026,11,23),calls=0;
 const scheduler=new LocalScheduler(store,()=>clock),hour=3600000;
 const ops={scope:repoScope,fresh:notificationSnapshotFresh,scan:async selected=>{calls++;return scanRepo({...selected,lookup})}};
 assert.equal((await scheduler.run('daily',ops)).status,'disabled');assert.equal(calls,0);
 assert.throws(()=>scheduler.configure('daily',{enabled:true,intervalHours:2,confirmation:'SAVE SCHEDULE daily'}));
 assert.throws(()=>scheduler.configure('daily',{enabled:true,branch:'missing',confirmation:'SAVE SCHEDULE daily'}),/allowlist/);
 assert.throws(()=>scheduler.configure('daily',{enabled:true,confirmation:'yes'}),/confirmation mismatch/);
 const daily=scheduler.configure('daily',{enabled:true,confirmation:'SAVE SCHEDULE daily'});
 assert.equal(daily.intervalHours,24);assert.equal(daily.branch,'feature');
 scheduler.configure('weekly',{enabled:true,branch:'main',intervalHours:168,confirmation:'SAVE SCHEDULE weekly'});
 let results=await scheduler.tick(ops);assert(results.every(r=>r.status==='completed'));assert.equal(calls,2);
 assert.equal(scheduler.get('daily').nextDue,clock+24*hour);assert.equal(scheduler.get('weekly').nextDue,clock+168*hour);
 clock+=7*hour;assert.equal((await scheduler.run('daily',ops)).status,'not_due');assert.equal(calls,2);
 clock+=72*hour;assert.equal((await scheduler.run('daily',ops)).status,'completed');assert.equal(calls,3);
 assert.equal((await scheduler.run('daily',ops)).status,'not_due');assert.equal(calls,3);
 assert.equal((await scheduler.run('daily',ops,{manual:true})).status,'completed');assert.equal(calls,4);
 assert.equal(scheduler.get('daily').nextDue,clock+24*hour);assert.equal((await scheduler.run('weekly',ops)).status,'not_due');
 assert.equal(git(repo,'branch','--show-current'),'main');assert.equal(git(repo,'status','--porcelain'),'');
 const status=spawnSync(process.execPath,[path.join(root,'src/cli.mjs'),'scheduler-status','--state-dir',store.dir],{encoding:'utf8'});
 assert.equal(status.status,0,status.stderr);assert.equal(JSON.parse(status.stdout).length,2);
 scheduler.configure('daily',{enabled:false,confirmation:'SAVE SCHEDULE daily'});assert.equal((await scheduler.run('daily',ops,{manual:true})).status,'disabled');
});
test('scheduler suppresses dirty, stale, incomplete and unauthorized scans; locks prevent overlap',async t=>{
 const {repo,store}=setup(t,{dirty:false}),registry=new ProjectRegistry(store);
 const input={id:'guard',name:'Guard',repo,defaultBranch:'main',branches:['main'],publicNpm:true,allowedScopes:[]};
 registry.save(input,listBranches,{confirmation:'REGISTER PROJECT guard'});
 registry.save({...input,id:'private',publicNpm:false},listBranches,{confirmation:'REGISTER PROJECT private'});
 let clock=Date.UTC(2026,11,23),calls=0;
 const scheduler=new LocalScheduler(store,()=>clock),ops={scope:repoScope,fresh:notificationSnapshotFresh,scan:async selected=>{calls++;return scanRepo({...selected,lookup})}};
 assert.throws(()=>scheduler.configure('private',{enabled:true,confirmation:'SAVE SCHEDULE private'}),/authorized/);
 scheduler.configure('guard',{enabled:true,intervalHours:6,confirmation:'SAVE SCHEDULE guard'});
 const marker=path.join(repo,'dirty-local.txt');fs.writeFileSync(marker,'preserve');
 assert.equal((await scheduler.run('guard',ops)).status,'deferred');assert.equal(calls,0);assert.equal(scheduler.get('guard').nextDue,clock+15*60000);
 fs.unlinkSync(marker);clock+=15*60000;
 const release=scheduler.lock('guard');assert(release);
 assert.equal((await scheduler.run('guard',ops,{manual:true})).status,'busy');
 assert.throws(()=>scheduler.configure('guard',{enabled:false,confirmation:'SAVE SCHEDULE guard'}),/busy/);release();
 const incomplete={...ops,scan:async selected=>scanRepo({...selected,lookup:async()=>{throw new Error('fixture network unavailable')}})};
 assert.equal((await scheduler.run('guard',incomplete)).status,'incomplete');assert.equal(scheduler.get('guard').lastSuccess,null);
 clock=scheduler.get('guard').nextDue;
 const stale={...ops,scan:async selected=>{const result=await ops.scan(selected);fs.writeFileSync(marker,'new local change');return result}};
 assert.equal((await scheduler.run('guard',stale)).status,'deferred');assert.equal(scheduler.get('guard').lastSuccess,null);fs.unlinkSync(marker);
 clock=scheduler.get('guard').nextDue;
 assert.equal((await scheduler.run('guard',ops)).status,'completed');assert.equal(scheduler.get('guard').failures,0);
 registry.save({...input,name:'Guard changed'},listBranches,{replace:true,confirmation:'REPLACE PROJECT guard'});
 assert.equal((await scheduler.run('guard',ops,{manual:true})).status,'configuration_changed');
 const state=JSON.parse(fs.readFileSync(scheduler.file('guard'),'utf8'));state.enabled=false;write(path.dirname(scheduler.file('guard')),path.basename(scheduler.file('guard')),state);
 assert.throws(()=>scheduler.get('guard'),/integrity mismatch/);
});

test('hourly and three-hour scheduler options, exact binding and manual-only setup validation',async t=>{
 const {repo,store}=setup(t,{dirty:false}),registry=new ProjectRegistry(store);
 const input={id:'quick',name:'Quick',repo,defaultBranch:'feature',branches:['feature'],publicNpm:true,allowedScopes:[]};
 registry.save(input,listBranches,{confirmation:'REGISTER PROJECT quick'});
 let clock=Date.UTC(2026,11,23),calls=0;
 const scheduler=new LocalScheduler(store,()=>clock),ops={scope:repoScope,fresh:notificationSnapshotFresh,scan:async selected=>{calls++;return scanRepo({...selected,lookup})}};
 const opts={enabled:true,intervalHours:1,confirmation:'SAVE SCHEDULE quick'};
 assert.throws(()=>scheduler.configure('quick',{...opts,expectedProjectDigest:'0'.repeat(64)}),/Project changed/);
 scheduler.configure('quick',opts);
 assert.equal((await scheduler.run('quick',ops)).status,'completed');assert.equal(scheduler.get('quick').nextDue,clock+3600000);
 clock+=3599999;assert.equal((await scheduler.run('quick',ops)).status,'not_due');clock+=1;
 assert.equal((await scheduler.run('quick',ops)).status,'completed');assert.equal(calls,2);
 scheduler.configure('quick',{...opts,intervalHours:3});assert.equal((await scheduler.run('quick',ops)).status,'completed');
 assert.equal(scheduler.get('quick').nextDue,clock+3*3600000);
 const args=['project-save','--id','new','--repo',repo,'--branch','feature','--state-dir',store.dir];
 const cli=(...flags)=>spawnSync(process.execPath,[path.join(root,'src/cli.mjs'),...args,...flags],{encoding:'utf8'});
 assert.match(cli('--auto-check').stderr,/explicit --public-npm/);
 assert.match(cli('--check-hours','3').stderr,/requires --auto-check/);
 assert.match(cli('--auto-check','--manual-check').stderr,/not both/);
 const prepared=cli('--auto-check','--public-npm','--check-hours','3');assert.match(prepared.stdout,/"intervalHours": 3/);assert.match(prepared.stderr,/Interactive terminal required/);
 assert.throws(()=>registry.get('new'));assert.equal(git(repo,'status','--porcelain'),'');
});

test('delivery engine gates digest time, retries confirmed non-sends, deduplicates accepted and ambiguous outcomes',async t=>{
 const {repo,store}=setup(t,{dirty:false}),registry=new ProjectRegistry(store);
 const settings={enabled:true,recipients:[
  {channel:'slack',destination:'developer-channel',role:'developer',connectionRef:'slack-dev'},
  {channel:'google_chat',destination:'manager-room',role:'manager',connectionRef:'weekly-manager'},
  {channel:'email',destination:'unknown@example.invalid',role:'developer',connectionRef:'mail-unknown'},
  {channel:'discord',destination:'unconfigured-room',role:'developer'}
 ],frequency:'on_change',managerDigest:'weekly',events:{updates:true,applied:true,failures:true}};
 const profile=registry.save({id:'deliver',name:'Deliver',repo,defaultBranch:'feature',branches:['feature'],publicNpm:true,allowedScopes:[],notifications:{source:'custom',settings}},listBranches,{confirmation:'REGISTER PROJECT deliver'});
 const report=await scanRepo({...selectProject(profile),lookup});store.put('scans',report);new NotificationOutbox(store).observeScan(report.id,notificationSnapshotFresh);
 let clock=Date.parse(report.createdAt)+1000;
 const engine=new NotificationDelivery(store,()=>clock),requests=[];
 const transport=async req=>{requests.push(req);if(req.recipient.channel==='email')throw new Error('SENSITIVE_FIXTURE_TOKEN');if(req.recipient.channel==='slack'&&requests.filter(r=>r.recipient.channel==='slack').length===1)return {status:'retryable_not_sent',retryAfterMs:600000};return {status:'accepted'}};
 await assert.rejects(()=>engine.dispatch('deliver',notificationSnapshotFresh,transport,{confirmation:'yes'}),/confirmation mismatch/);assert.equal(requests.length,0);
 const opts={confirmation:'DELIVER PROJECT deliver'};
 let result=await engine.dispatch('deliver',notificationSnapshotFresh,transport,opts);
 assert.equal(requests.length,2);assert.deepEqual(result.attempts.map(x=>x.status).sort(),['retryable_not_sent','unknown']);
 assert.equal((await engine.dispatch('deliver',notificationSnapshotFresh,transport,opts)).attempts.length,0);
 clock+=599999;assert.equal((await engine.dispatch('deliver',notificationSnapshotFresh,transport,opts)).attempts.length,0);
 clock+=1;result=await engine.dispatch('deliver',notificationSnapshotFresh,transport,opts);assert.equal(result.attempts[0].status,'accepted');assert.equal(requests.length,3);
 assert.equal((await engine.dispatch('deliver',notificationSnapshotFresh,transport,opts)).attempts.length,0);
 clock+=8*24*3600000;result=await engine.dispatch('deliver',notificationSnapshotFresh,transport,opts);assert.equal(result.attempts[0].channel,'google_chat');assert.equal(result.attempts[0].status,'accepted');assert.equal(requests.length,4);
 const history=engine.list('deliver');assert.equal(history.length,4);const text=JSON.stringify(history);assert(!text.includes('SENSITIVE_FIXTURE_TOKEN'));assert(!text.includes('developer-channel'));assert(!text.includes('weekly-manager'));assert(!text.includes('unknown@example.invalid'));
 assert.equal((await engine.dispatch('deliver',notificationSnapshotFresh,transport,opts)).attempts.length,0);
 const cli=spawnSync(process.execPath,[path.join(root,'src/cli.mjs'),'delivery-status','--project','deliver','--state-dir',store.dir],{encoding:'utf8'});assert.equal(cli.status,0,cli.stderr);assert.equal(JSON.parse(cli.stdout).length,4);
});
test('delivery engine blocks dirty and stale snapshots, concurrent passes and uncertain pending records',async t=>{
 const {repo,store}=setup(t,{dirty:false}),registry=new ProjectRegistry(store);
 const settings={enabled:true,recipients:[{channel:'slack',destination:'channel',role:'developer',connectionRef:'vault-ref'}],frequency:'on_change',managerDigest:'none',events:{updates:true,applied:false,failures:false}};
 const input={id:'safe',name:'Safe',repo,defaultBranch:'main',branches:['main'],publicNpm:true,allowedScopes:[],notifications:{source:'custom',settings}};
 const p=registry.save(input,listBranches,{confirmation:'REGISTER PROJECT safe'});
 const report=await scanRepo({...selectProject(p),lookup});store.put('scans',report);const outbox=new NotificationOutbox(store);outbox.observeScan(report.id,notificationSnapshotFresh);
 const clock=Date.parse(report.createdAt)+1000,engine=new NotificationDelivery(store,()=>clock),opts={confirmation:'DELIVER PROJECT safe'};let calls=0;
 const transport=async()=>{calls++;return {status:'accepted'}};
 const marker=path.join(repo,'dirty.txt');fs.writeFileSync(marker,'local edit');assert.equal((await engine.dispatch('safe',notificationSnapshotFresh,transport,opts)).attempts.length,0);assert.equal(calls,0);fs.unlinkSync(marker);
 const lock=engine.lock('safe');assert(lock);assert.equal((await engine.dispatch('safe',notificationSnapshotFresh,transport,opts)).status,'busy');lock();
 const group=outbox.eligibleGroups('safe',notificationSnapshotFresh).groups[0];
 const eventIds=group.events.map(e=>e.id),id=idFor({fixture:'interrupted-pending',eventIds});
 engine.write({schema:1,id,project:report.project,recipientId:group.delivery.recipientId,channel:'slack',eventIds,attempt:1,startedAt:clock,finishedAt:null,nextRetry:null,status:'pending'});
 assert.equal((await engine.dispatch('safe',notificationSnapshotFresh,transport,opts)).attempts.length,0);assert.equal(calls,0);
 registry.save({...input,name:'Changed'},listBranches,{replace:true,confirmation:'REPLACE PROJECT safe'});
 assert.equal((await engine.dispatch('safe',notificationSnapshotFresh,transport,opts)).attempts.length,0);
 const f=engine.file(id),record=JSON.parse(fs.readFileSync(f,'utf8'));record.status='accepted';write(path.dirname(f),path.basename(f),record);
 assert.throws(()=>engine.get(id),/integrity mismatch/);assert.equal(git(repo,'status','--porcelain'),'');
});
test('delivery retry budget is bounded and permanent rejection is not retried',async t=>{
 const {repo,store}=setup(t,{dirty:false}),registry=new ProjectRegistry(store);
 const profile=registry.save({id:'budget',name:'Budget',repo,defaultBranch:'feature',branches:['feature'],publicNpm:true,allowedScopes:[],notifications:{source:'custom',settings:{enabled:true,recipients:[{channel:'slack',destination:'ref',role:'developer',connectionRef:'fixture'},{channel:'email',destination:'reject@example.invalid',role:'developer',connectionRef:'fixture-mail'}],frequency:'on_change',managerDigest:'none',events:{updates:true,applied:false,failures:false}}}},listBranches,{confirmation:'REGISTER PROJECT budget'});
 const report=await scanRepo({...selectProject(profile),lookup});store.put('scans',report);new NotificationOutbox(store).observeScan(report.id,notificationSnapshotFresh);
 let clock=Date.parse(report.createdAt)+1000,calls=0;const engine=new NotificationDelivery(store,()=>clock),opts={confirmation:'DELIVER PROJECT budget'};
 const transport=async req=>{calls++;return req.recipient.channel==='email'?{status:'permanent_not_sent'}:{status:'retryable_not_sent'}};
 for(let i=0;i<4;i++){await engine.dispatch('budget',notificationSnapshotFresh,transport,opts);clock+=24*3600000}
 assert.equal(calls,5);assert.equal(engine.list('budget').filter(r=>r.status==='exhausted').length,1);
 assert.equal((await engine.dispatch('budget',notificationSnapshotFresh,transport,opts)).attempts.length,0);
});

test('delivery timeout aborts the adapter and remains unknown without automatic retry',async t=>{
 const {repo,store}=setup(t,{dirty:false}),registry=new ProjectRegistry(store);
 const profile=registry.save({id:'timeout',name:'Timeout',repo,defaultBranch:'feature',branches:['feature'],publicNpm:true,allowedScopes:[],notifications:{source:'custom',settings:{enabled:true,recipients:[{channel:'slack',destination:'fixture',role:'developer',connectionRef:'test-only'}],frequency:'on_change',managerDigest:'none',events:{updates:true,applied:false,failures:false}}}},listBranches,{confirmation:'REGISTER PROJECT timeout'});
 const report=await scanRepo({...selectProject(profile),lookup});store.put('scans',report);new NotificationOutbox(store).observeScan(report.id,notificationSnapshotFresh);
 const engine=new NotificationDelivery(store,()=>Date.parse(report.createdAt)+1000,10);let signal,calls=0;
 const transport=({signal:s})=>{signal=s;calls++;return new Promise(()=>{})};
 const opts={confirmation:'DELIVER PROJECT timeout'};
 const result=await engine.dispatch('timeout',notificationSnapshotFresh,transport,opts);
 assert.equal(result.attempts[0].status,'unknown');assert(signal.aborted);assert.equal(calls,1);
 assert.equal((await engine.dispatch('timeout',notificationSnapshotFresh,transport,opts)).attempts.length,0);assert.equal(calls,1);
});

test('fixed-origin HTTPS providers send only expected bounded payloads using synthetic fetch',async()=>{
 const fixture=[
  {channel:'slack',destination:'channel-a',secret:'https://hooks.slack.com/services/TTEST/BTEST/fixture-only-abcdef',response:'ok',status:200},
  {channel:'google_chat',destination:'space-a',secret:'https://chat.googleapis.com/v1/spaces/SPACE_TEST/messages?key=fixture-key&token=fixture-token',response:JSON.stringify({name:'spaces/SPACE_TEST/messages/FIXTURE'}),status:200},
  {channel:'discord',destination:'channel-d',secret:'https://discord.com/api/webhooks/123456789012345678/fixture-only-abcdefghijklmnopqrstuvwxyz',response:JSON.stringify({id:'123456789012345678'}),status:200},
  {channel:'telegram',destination:'-123456789',secret:'123456789:fixture-only-abcdefghijklmnopqrstuvwxyz',response:JSON.stringify({ok:true,result:{message_id:42}}),status:200},
  {channel:'teams',destination:'team-test',secret:'https://fixture.environment.api.powerplatform.com/powerautomate/automations/direct/cu/20/workflows/fixture-id/triggers/manual/paths/invoke?api-version=1&sp=%2Ftriggers%2Fmanual%2Frun&sv=1&sig=fixture-only',response:'',status:202}
 ];
 for(const f of fixture){
  const recipient={channel:f.channel,destination:f.destination,role:'developer',connectionRef:'fixture'},calls=[];
  const transport=createHttpTransport({resolve:r=>{assert.deepEqual(r,recipient);return f.secret}},async(url,init)=>{calls.push({url,init});return new Response(f.response,{status:f.status})});
  const signal=new AbortController().signal,payload=renderChannelPreview(f.channel,'Fixture','Test only @everyone');
  const result=await transport({recipient,payload,attemptId:'fixture-attempt',signal});assert.equal(result.status,'accepted',f.channel);assert.equal(calls.length,1);
  assert.equal(calls[0].url.protocol,'https:');assert.equal(calls[0].init.redirect,'error');assert.equal(calls[0].init.credentials,'omit');assert.equal(calls[0].init.signal,signal);
  const sent=JSON.parse(calls[0].init.body);assert(!JSON.stringify(sent).includes('@everyone'));assert(!JSON.stringify(sent).includes(f.secret));
  if(f.channel==='discord'){assert.equal(calls[0].url.searchParams.get('wait'),'true');assert.deepEqual(sent.allowed_mentions,{parse:[]})}
  if(f.channel==='telegram')assert.equal(sent.chat_id,f.destination);
  if(f.channel==='teams')assert.equal(sent.attachments[0].content.body.length,2);
 }
});
test('HTTPS transport rejects lookalike and local URLs, never follows redirects or retries ambiguous responses',async()=>{
 const recipient={channel:'slack',destination:'fixture',role:'developer',connectionRef:'fixture'},good='https://hooks.slack.com/services/TTEST/BTEST/fixture-only-abcdef';
 const bad=['http://hooks.slack.com/services/TTEST/BTEST/fixture-only-abcdef','https://hooks.slack.com.example.invalid/services/TTEST/BTEST/fixture-only-abcdef','https://127.0.0.1/services/TTEST/BTEST/fixture-only-abcdef','https://localhost/services/TTEST/BTEST/fixture-only-abcdef','https://user@hooks.slack.com/services/TTEST/BTEST/fixture-only-abcdef','https://hooks.slack.com/services/TTEST/BTEST/fixture-only-abcdef?redirect=elsewhere','https://hooks.slack.com:8443/services/TTEST/BTEST/fixture-only-abcdef'];
 let calls=0;
 const req={recipient,payload:renderChannelPreview('slack','Fixture','Test only'),attemptId:'fixture',signal:new AbortController().signal};
 for(const secret of bad){const transport=createHttpTransport({resolve:()=>secret},async()=>{calls++;throw new Error('must never call')});assert.equal((await transport(req)).status,'permanent_not_sent')}
 assert.equal(calls,0);
 assert.throws(()=>providerEndpoint({...recipient,channel:'teams'},'https://outlook.office.com/webhook/fixture'),/approved/);
 assert.throws(()=>providerEndpoint({...recipient,channel:'google_chat'},'https://chat.googleapis.com/v1/spaces/X/messages?key=x&token=y&token=z'),/approved/);
 for(const [status,body,expected] of [[200,'something else','unknown'],[302,'moved','unknown'],[500,'server fault','unknown'],[403,'forbidden','permanent_not_sent'],[429,'rate limited','retryable_not_sent']]){
  const result=await createHttpTransport({resolve:()=>good},async(url,init)=>{assert.equal(init.redirect,'error');return new Response(body,{status,headers:{'retry-after':'90'}})})(req);
  assert.equal(result.status,expected);if(status===429)assert.equal(result.retryAfterMs,90000);
 }
 const failure=await createHttpTransport({resolve:()=>good},async()=>{throw new Error('sensitive fixture response')})(req);assert.deepEqual(failure,{status:'unknown'});
 const huge=await createHttpTransport({resolve:()=>good},async()=>new Response('x'.repeat(70000)))(req);assert.deepEqual(huge,{status:'unknown'});
});
test('Windows DPAPI vault encrypts synthetic provider values and prevents wrong recipient reuse',{skip:process.platform!=='win32'},t=>{
 const {tmp,store}=setup(t,{dirty:false}),vault=new WindowsConnectionVault(store),r={channel:'slack',destination:'synthetic-room',role:'developer',connectionRef:'fixture-ref'};
 const secret='https://hooks.slack.com/services/TTEST/BTEST/fixture-only-abcdef',rotated='https://hooks.slack.com/services/TTEST/BTEST/fixture-only-rotated';
 assert.equal(vault.has(r),false);assert.throws(()=>vault.save(r,secret,{confirmation:'yes'}),/confirmation mismatch/);
 const saved=vault.save(r,secret,{confirmation:'SAVE CONNECTION fixture-ref'});assert.equal(saved.configured,true);
 const f=vault.file(r.connectionRef),raw=fs.readFileSync(f,'utf8');assert(!raw.includes(secret));assert(!raw.includes('synthetic-room'));assert(raw.includes('ciphertext'));
 const unlock=vault.lock(r.connectionRef);assert.throws(()=>vault.save(r,rotated,{confirmation:'ROTATE CONNECTION fixture-ref',replace:true}),/locked/);unlock();
 assert.equal(vault.resolve(r),secret);assert.throws(()=>vault.resolve({...r,destination:'other-room'}),/does not belong/);
 assert.throws(()=>vault.save({...r,destination:'other-room'},rotated,{confirmation:'ROTATE CONNECTION fixture-ref',replace:true}),/does not belong/);
 assert.throws(()=>vault.save(r,rotated,{confirmation:'SAVE CONNECTION fixture-ref'}),/already exists/);
 vault.save(r,rotated,{confirmation:'ROTATE CONNECTION fixture-ref',replace:true});assert.equal(vault.resolve(r),rotated);assert(!fs.readFileSync(f,'utf8').includes(rotated));
 assert.throws(()=>vault.remove(r,'yes'),/confirmation mismatch/);assert.equal(vault.remove(r,'REMOVE CONNECTION fixture-ref').configured,false);assert(!fs.existsSync(f));
 const email={channel:'email',destination:'fixture@example.invalid',role:'developer',connectionRef:'fixture-smtp'},smtp=JSON.stringify({host:'smtp.example.invalid',port:587,user:'fixture@example.invalid',password:'fixture-only-example-credential-2',from:'fixture@example.invalid'});
 vault.save(email,smtp,{confirmation:'SAVE CONNECTION fixture-smtp'});assert.equal(vault.resolve(email),smtp);assert(!fs.readFileSync(vault.file(email.connectionRef),'utf8').includes('fixture-only-example-credential-2'));vault.remove(email,'REMOVE CONNECTION fixture-smtp');
 const matrix={channel:'matrix',destination:'!room:example.invalid',role:'developer',connectionRef:'fixture-matrix'},matrixSecret=JSON.stringify({homeserver:'https://matrix.example.invalid',accessToken:'fixture-matrix-token',unencryptedRoom:true});
 vault.save(matrix,matrixSecret,{confirmation:'SAVE CONNECTION fixture-matrix'});assert.equal(vault.resolve(matrix),matrixSecret);vault.remove(matrix,'REMOVE CONNECTION fixture-matrix');
 assert.equal(fs.realpathSync.native(vault.dir),path.join(fs.realpathSync.native(tmp),'state','connections'));
 const p=new ProjectRegistry(store).save({id:'vault-cli',name:'Vault CLI',repo:path.join(tmp,'repo'),defaultBranch:'feature',branches:['feature'],publicNpm:false,allowedScopes:[],notifications:{source:'custom',settings:{enabled:true,recipients:[r],frequency:'on_change',managerDigest:'none',events:{updates:true,applied:false,failures:false}}}},listBranches,{confirmation:'REGISTER PROJECT vault-cli'});
 const cli=spawnSync(process.execPath,[path.join(root,'src/cli.mjs'),'connection-save','--project',p.id,'--ref',r.connectionRef,'--state-dir',store.dir],{encoding:'utf8'});assert.match(cli.stderr,/Interactive terminal required/);assert(!fs.existsSync(f));
});
test('transport selection is bound to displayed project configuration and unsupported recipients are skipped',async t=>{
 const {repo,store}=setup(t,{dirty:false}),registry=new ProjectRegistry(store);
 const p=registry.save({id:'send-guard',name:'Sender',repo,defaultBranch:'feature',branches:['feature'],publicNpm:true,allowedScopes:[],notifications:{source:'custom',settings:{enabled:true,recipients:[{channel:'slack',destination:'fake',role:'developer',connectionRef:'fake'}],frequency:'on_change',managerDigest:'none',events:{updates:true,applied:false,failures:false}}}},listBranches,{confirmation:'REGISTER PROJECT send-guard'});
 const report=await scanRepo({...selectProject(p),lookup});store.put('scans',report);new NotificationOutbox(store).observeScan(report.id,notificationSnapshotFresh);
 const engine=new NotificationDelivery(store,()=>Date.parse(report.createdAt)+1000);let calls=0;const transport=async()=>{calls++;return {status:'accepted'}};
 await assert.rejects(()=>engine.dispatch('send-guard',notificationSnapshotFresh,transport,{confirmation:'DELIVER PROJECT send-guard',expectedProjectDigest:'0'.repeat(64)}),/Project changed/);
 assert.equal((await engine.dispatch('send-guard',notificationSnapshotFresh,transport,{confirmation:'DELIVER PROJECT send-guard',recipientReady:()=>false})).attempts.length,0);
 assert.equal(calls,0);assert.equal(engine.list('send-guard').length,0);
});

test('TLS SMTP adapter requires protected exact address and public pinned mail host; synthetic outcomes conservative',async()=>{
 const recipient={channel:'email',destination:'recipient@example.invalid',role:'developer',connectionRef:'mail-test'};
 const c={host:'smtp.example.invalid',port:587,user:'sender@example.invalid',password:'fixture-only-example-credential-1',from:'sender@example.invalid'};
 const secret=JSON.stringify(c),req={recipient,payload:renderChannelPreview('email','Fixture','No recipient test'),attemptId:'fixture',signal:new AbortController().signal};
 const optionsSeen=[],messages=[],closed=[];
 const factory=options=>{optionsSeen.push(options);return {close:()=>closed.push(true),sendMail:async msg=>{messages.push(msg);return {accepted:[recipient.destination],rejected:[]}}}};
 const transport=createSmtpTransport({resolve:()=>secret},factory,async()=>['93.184.216.34']);
 assert.equal((await transport(req)).status,'accepted');assert.equal(messages[0].to,recipient.destination);assert.equal(messages[0].from,c.from);assert.equal(messages[0].disableFileAccess,true);assert.equal(messages[0].disableUrlAccess,true);
 assert.equal(optionsSeen[0].host,'93.184.216.34');assert.equal(optionsSeen[0].tls.servername,c.host);assert.equal(optionsSeen[0].tls.rejectUnauthorized,true);assert.equal(optionsSeen[0].requireTLS,true);assert.equal(optionsSeen[0].secure,false);assert.equal(optionsSeen[0].debug,false);
 assert.equal(smtpOptions({...c,port:465},'93.184.216.34').secure,true);assert.equal(closed.length,1);
 for(const bad of [{...c,port:25},{...c,host:'127.0.0.1'},{...c,host:'mail.local'},{...c,from:'a@example.invalid,b@example.invalid'},{...c,tls:{rejectUnauthorized:false}}])assert.throws(()=>smtpConnection(recipient,JSON.stringify(bad)),/SMTP/);
 const blocked=await createSmtpTransport({resolve:()=>secret},factory,async()=>['127.0.0.1'])(req);assert.equal(blocked.status,'permanent_not_sent');assert.equal(messages.length,1);
 for(const [error,expected] of [[{responseCode:450,command:'RCPT TO'},'retryable_not_sent'],[{responseCode:550,command:'RCPT TO'},'permanent_not_sent'],[{code:'ETIMEDOUT',command:'DATA'},'unknown']]){
  const result=await createSmtpTransport({resolve:()=>secret},()=>({close(){},sendMail:async()=>{throw error}}),async()=>['93.184.216.34'])(req);assert.equal(result.status,expected);
 }
});
test('custom hostname safeguards pin TLS identity, reject mixed/private DNS and refuse arbitrary schemes',async()=>{
 for(const ip of ['127.0.0.1','10.2.3.4','172.16.100.1','192.168.0.1','169.254.169.254','100.100.100.200','198.18.1.1','192.0.2.4','224.0.0.1','::1','::ffff:127.0.0.1'])assert.equal(publicIpv4(ip),false,ip);
 assert.equal(publicIpv4('93.184.216.34'),true);
 await assert.rejects(()=>resolvePublicIpv4('chat.example.invalid',async()=>['93.184.216.34','127.0.0.1']),/private/);
 await assert.rejects(()=>resolvePublicIpv4('localhost',async()=>['93.184.216.34']),/hostname/);
 const url=new URL('https://chat.example.invalid/hooks/example'),pinned=pinnedOptions(url,'93.184.216.34',{method:'POST',headers:{'content-type':'application/json'}});
 assert.equal(pinned.hostname,'93.184.216.34');assert.equal(pinned.servername,url.hostname);assert.equal(pinned.headers.host,url.hostname);assert.equal(pinned.rejectUnauthorized,true);assert.equal(pinned.agent,false);assert.equal(pinned.path,'/hooks/example');
 assert.throws(()=>pinnedOptions(url,'127.0.0.1',{method:'POST'}),/Unsafe/);assert.throws(()=>pinnedOptions(new URL('http://chat.example.invalid/hook'),'93.184.216.34',{method:'POST'}),/Unsafe/);
});
test('remaining messaging adapters use fixed Webex API or pinned custom HTTPS boundary',async()=>{
 const cases=[
  {channel:'mattermost',destination:'room',secret:'https://mattermost.example.invalid/hooks/fixture-secret-abc',response:'ok',custom:true},
  {channel:'rocket_chat',destination:'room',secret:'https://rocket.example.invalid/hooks/fixtureid/fixture-secret-abc',response:'{"success":true}',custom:true},
  {channel:'webex',destination:'fixture-room-id-1234',secret:'fixture-webex-access-token',response:'{"id":"fixture-id"}',custom:false},
  {channel:'matrix',destination:'!room:example.invalid',secret:JSON.stringify({homeserver:'https://matrix.example.invalid',accessToken:'fixture-matrix-access-token',unencryptedRoom:true}),response:'{"event_id":"$abc"}',custom:true},
  {channel:'custom_webhook',destination:'workflow',secret:'https://workflow.example.invalid/incoming/fixture',response:'{"received":true}',custom:true}
 ];
 for(const f of cases){
  const recipient={channel:f.channel,destination:f.destination,role:'developer',connectionRef:'fixture'},calls=[];
  const fake=async(url,init)=>{calls.push({url,init});return new Response(f.response)};
  const wrong=async()=>{throw new Error('wrong transport path')};
  const transport=createHttpTransport({resolve:()=>f.secret},f.custom?wrong:fake,f.custom?fake:wrong);
  const result=await transport({recipient,payload:renderChannelPreview(f.channel,'Fixture','Test only'),attemptId:'fixture-id',signal:new AbortController().signal});
  assert.equal(result.status,'accepted',f.channel);assert.equal(calls.length,1);assert.equal(calls[0].init.redirect,'error');
  const body=JSON.parse(calls[0].init.body);
  if(f.channel==='webex'){assert.equal(calls[0].url.href,'https://webexapis.com/v1/messages');assert.equal(body.roomId,f.destination);assert.equal(calls[0].init.headers.authorization,'Bearer '+f.secret)}
  if(f.channel==='matrix'){assert.equal(calls[0].init.method,'PUT');assert(calls[0].url.pathname.includes('/send/m.room.message/fixture-id'));assert.equal(body.msgtype,'m.text');assert.equal(calls[0].init.headers.authorization,'Bearer fixture-matrix-access-token')}
  if(f.channel==='custom_webhook')assert.equal(body.type,'branchmint.notification');
 }
 const recipient={channel:'custom_webhook',destination:'workflow',role:'developer',connectionRef:'fixture'},req={recipient,payload:renderChannelPreview('custom_webhook','Fixture','Test only'),attemptId:'fixture',signal:new AbortController().signal};
 for(const secret of ['https://127.0.0.1/hook','https://localhost/hook','https://host.internal/hook','https://example.invalid:8080/hook','https://user:pass@example.invalid/hook']){
  let calls=0;const fake=async()=>{calls++;return new Response('ok')};assert.equal((await createHttpTransport({resolve:()=>secret},fake,fake)(req)).status,'permanent_not_sent');assert.equal(calls,0)
 }
 const result=await createHttpTransport({resolve:()=> 'https://workflow.example.invalid/hook'},undefined,async()=>new Response('rate limited',{status:429}))(req);
 assert.equal(result.status,'unknown');
});

test('automatic worker never delivers without saved scope, blocks rotation and supports revoke independently of checks',async t=>{
 const {repo,store}=setup(t,{dirty:false}),registry=new ProjectRegistry(store);
 const settings={enabled:true,recipients:[{channel:'slack',destination:'room',role:'developer',connectionRef:'fixture'}],frequency:'on_change',managerDigest:'none',events:{updates:true,applied:false,failures:false}};
 const input={id:'auto',name:'Auto',repo,defaultBranch:'main',branches:['main'],publicNpm:true,allowedScopes:[],notifications:{source:'custom',settings}};
 const profile=registry.save(input,listBranches,{confirmation:'REGISTER PROJECT auto'}),outbox=new NotificationOutbox(store);
 const scan=async latest=>{const r=await scanRepo({...selectProject(profile),lookup:async n=>n==='is-number'?{versions:['6.0.0','7.0.0','8.0.0','9.0.0'],latest}:catalog[n]});store.put('scans',r);outbox.observeScan(r.id,notificationSnapshotFresh);return r};
 await scan('7.0.0');
 let generation='1'.repeat(64),calls=0;
 const vault={fingerprint:r=>r.connectionRef==='fixture'?generation:null,resolve:(r,expected)=>{assert.equal(expected,generation);return 'synthetic'}};
 const factory=v=>async request=>{assert.equal(v.resolve(request.recipient),'synthetic');calls++;return {status:'accepted'}};
 const ops={scope:repoScope,fresh:notificationSnapshotFresh,scan:async selection=>scanRepo({...selection,lookup})};
 await workerTick(store,ops,vault,factory);assert.equal(calls,0);
 const policy=new AutoDeliveryPolicy(store),shown=policy.preview('auto',vault),opts={enabled:true,confirmation:'ENABLE AUTO DELIVERY auto',expectedProjectDigest:shown.project.digest,expectedConfigDigest:shown.configDigest};
 assert.throws(()=>policy.save('auto',vault,{...opts,confirmation:'yes'}),/confirmation/);
 assert.throws(()=>policy.save('auto',vault,{...opts,expectedConfigDigest:'0'.repeat(64)}),/scope changed/);
 policy.save('auto',vault,opts);
 await workerTick(store,ops,vault,factory);assert.equal(calls,1);
 await workerTick(store,ops,vault,factory);assert.equal(calls,1);
 await scan('8.0.0');generation='2'.repeat(64);
 await workerTick(store,ops,vault,factory);assert.equal(calls,1);
 const rotated=policy.preview('auto',vault);policy.save('auto',vault,{...opts,expectedConfigDigest:rotated.configDigest});
 const marker=path.join(repo,'dirty.txt');fs.writeFileSync(marker,'local change');
 await workerTick(store,ops,vault,factory);assert.equal(calls,1);fs.unlinkSync(marker);
 await workerTick(store,ops,vault,factory);assert.equal(calls,2);
 policy.save('auto',vault,{enabled:false,confirmation:'DISABLE AUTO DELIVERY auto'});await scan('9.0.0');
 await workerTick(store,ops,vault,factory);assert.equal(calls,2);
 assert.equal(git(repo,'status','--porcelain'),'');
});
test('worker suppresses availability after incomplete scheduled lookup, and profile changes invalidate automatic permission',async t=>{
 const {repo,store}=setup(t,{dirty:false}),registry=new ProjectRegistry(store);
 const input={id:'auto-guard',name:'Guard',repo,defaultBranch:'feature',branches:['feature'],publicNpm:true,allowedScopes:[],notifications:{source:'custom',settings:{enabled:true,recipients:[{channel:'slack',destination:'fake',role:'developer',connectionRef:'fixture'}],frequency:'on_change',managerDigest:'none',events:{updates:true,applied:false,failures:false}}}};
 const p=registry.save(input,listBranches,{confirmation:'REGISTER PROJECT auto-guard'}),r=await scanRepo({...selectProject(p),lookup});store.put('scans',r);new NotificationOutbox(store).observeScan(r.id,notificationSnapshotFresh);
 const vault={fingerprint:()=> 'a'.repeat(64),resolve:()=> 'fixture'},policy=new AutoDeliveryPolicy(store),shown=policy.preview(p.id,vault);
 policy.save(p.id,vault,{enabled:true,confirmation:'ENABLE AUTO DELIVERY '+p.id,expectedProjectDigest:shown.project.digest,expectedConfigDigest:shown.configDigest});
 const scheduler=new LocalScheduler(store);scheduler.configure(p.id,{enabled:true,confirmation:'SAVE SCHEDULE '+p.id});
 let sends=0;
 const ops={scope:repoScope,fresh:notificationSnapshotFresh,scan:async selection=>scanRepo({...selection,lookup:async()=>{throw new Error('registry offline')}})};
 const result=await workerTick(store,ops,vault,()=>async()=>{sends++;return {status:'accepted'}});
 assert.equal(result.scans[0].status,'incomplete');assert.equal(sends,0);
 registry.save({...input,name:'Changed'},listBranches,{replace:true,confirmation:'REPLACE PROJECT '+p.id});
 assert.equal(policy.allows(p.id,policy.get(p.id),input.notifications.settings.recipients[0],vault),false);
 const file=policy.file(p.id),saved=JSON.parse(fs.readFileSync(file,'utf8'));saved.enabled=false;write(path.dirname(file),path.basename(file),saved);assert.throws(()=>policy.get(p.id),/integrity mismatch/);
});
test('Windows startup plan is deterministic and confirmation-gated; PowerShell parses without registering a task',{skip:process.platform!=='win32'},t=>{
 const {store}=setup(t,{dirty:false}),plan=startupPlan(store.dir);
 assert.equal(plan.name,startupPlan(store.dir).name);assert(plan.arguments.includes('-WindowStyle Hidden'));assert.equal(plan.stateDir,store.dir);
 let calls=0;const invoke=(action,passed)=>{calls++;assert.deepEqual(passed,plan);return {configured:action==='enable',matches:action==='enable',state:'fixture'}};
 assert.throws(()=>manageStartup('enable',plan,'yes',invoke),/confirmation/);assert.equal(calls,0);
 assert.equal(manageStartup('enable',plan,'ENABLE BRANCHMINT STARTUP',invoke).configured,true);
 assert.equal(manageStartup('disable',plan,'DISABLE BRANCHMINT STARTUP',invoke).configured,false);assert.equal(calls,2);
 const launch=Buffer.from(plan.arguments.split(' ').at(-1),'base64').toString('utf16le');
 for(const script of [TASK_SCRIPT,launch]){
  const parser='$s=[Console]::In.ReadToEnd();$tokens=$null;$errors=$null;[void][System.Management.Automation.Language.Parser]::ParseInput($s,[ref]$tokens,[ref]$errors);if($errors.Count -gt 0){$errors | Out-String | Write-Output;exit 1}';
  const result=spawnSync(plan.execute,['-NoProfile','-NonInteractive','-EncodedCommand',Buffer.from(parser,'utf16le').toString('base64')],{input:script,encoding:'utf8'});assert.equal(result.status,0,result.stdout+result.stderr);
 }
 assert(!TASK_SCRIPT.includes('Register-ScheduledTask -Force'));assert(TASK_SCRIPT.includes('-RunLevel Limited'));assert(TASK_SCRIPT.includes('-LogonType Interactive'));
});

test('native vault uses only isolated OS keyring references, generation binding and tamper checks with mock backend',t=>{
 const {store}=setup(t,{dirty:false}),values=new Map(),backend={get:k=>values.get(k)??null,set:(k,v)=>values.set(k,v),remove:k=>values.delete(k)};
 const v=new NativeConnectionVault(store,backend),r={channel:'slack',destination:'room-fixture',role:'developer',connectionRef:'native-ref'};
 const secret='https://hooks.slack.com/services/TTEST/BTEST/fixture-only-native',rotated='https://hooks.slack.com/services/TTEST/BTEST/fixture-only-rotated';
 assert.throws(()=>v.save(r,secret,{confirmation:'yes'}),/confirmation/);assert.equal(values.size,0);
 v.save(r,secret,{confirmation:'SAVE CONNECTION native-ref'});assert.equal(values.size,1);const fp=v.fingerprint(r);assert.equal(v.resolve(r,fp),secret);
 assert(!fs.readFileSync(v.file(r.connectionRef),'utf8').includes(secret));assert.throws(()=>v.resolve({...r,destination:'other-room'}),/does not belong/);
 const firstKey=[...values.keys()][0];values.set(firstKey,rotated);assert.throws(()=>v.resolve(r),/changed outside/);values.set(firstKey,secret);
 v.save(r,rotated,{confirmation:'ROTATE CONNECTION native-ref',replace:true});assert.equal(values.size,1);assert.notEqual(v.fingerprint(r),fp);assert.throws(()=>v.resolve(r,fp),/changed after/);assert.equal(v.resolve(r),rotated);
 assert.equal(v.remove(r,'REMOVE CONNECTION native-ref').configured,false);assert.equal(values.size,0);assert.equal(v.has(r),false);
});
test('Linux systemd user and macOS LaunchAgent plans are opt-in and leave unrelated files untouched with mock service manager',t=>{
 const {tmp,store}=setup(t,{dirty:false}),home=path.join(tmp,'home & space');fs.mkdirSync(home);
 for(const platform of ['linux','darwin']){
  const p=unixStartupPlan(store.dir,{platform,home,uid:1000}),calls=[];let active=false,enabled=false;
  const run=(command,args)=>{
   calls.push({command,args});assert(!args.includes('sudo'));assert(['status','enable','disable'].every(x=>x!==command));
   if(platform==='linux'){
    assert.equal(command,'/usr/bin/systemctl');assert.equal(args[0],'--user');
    if(args[1]==='is-active')return {status:active?0:3,stdout:active?'active':'inactive',stderr:''};
    if(args[1]==='is-enabled')return {status:enabled?0:1,stdout:enabled?'enabled':fs.existsSync(p.file)?'disabled':'',stderr:enabled||fs.existsSync(p.file)?'':'Unit file '+p.name+' does not exist.'};
    if(args[1]==='enable'){active=true;enabled=true}
    if(args[1]==='disable'){active=false;enabled=false}
   }else{
    assert.equal(command,'/bin/launchctl');
    if(args[0]==='print')return active?{status:0,stdout:'fixture',stderr:''}:{status:113,stdout:'',stderr:'Could not find service'};
    if(args[0]==='bootstrap'){active=true;enabled=true;assert.equal(args[2],p.file)}
    if(args[0]==='bootout'){active=false;enabled=false}
   }
   return {status:0,stdout:'',stderr:''}
  };
  assert.throws(()=>manageUnixStartup(p,'enable','yes',run),/confirmation/);assert.equal(calls.length,0);
  assert.equal(manageUnixStartup(p,'status','',run).configured,false);assert(!fs.existsSync(p.file));
  assert.equal(manageUnixStartup(p,'enable','ENABLE BRANCHMINT STARTUP',run).configured,true);assert.equal(fs.readFileSync(p.file,'utf8'),p.content);
  assert.equal(manageUnixStartup(p,'status','',run).enabled,true);assert(p.content.includes('worker-watch'));
  if(platform==='linux'){assert(p.content.includes('WantedBy=default.target'));assert(p.content.includes('WorkingDirectory='+path.dirname(p.entry).replace(/%/g,'%%')+'\n'));assert(!p.content.includes('WorkingDirectory="'));}else assert(p.content.includes('ProgramArguments'));
  fs.writeFileSync(p.file,'unrelated content');assert.throws(()=>manageUnixStartup(p,'disable','DISABLE BRANCHMINT STARTUP',run),/conflicts/);assert.equal(fs.readFileSync(p.file,'utf8'),'unrelated content');
  fs.writeFileSync(p.file,p.content);assert.equal(manageUnixStartup(p,'disable','DISABLE BRANCHMINT STARTUP',run).configured,false);assert(!fs.existsSync(p.file));
 }
});
