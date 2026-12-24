#!/usr/bin/env node
import fs from 'node:fs';
import readline from 'node:readline/promises';
import {Writable} from 'node:stream';
import {stdin,stdout} from 'node:process';
import {VERSION,Store,listBranches,scanRepo,makePlan,approvePlan,ProjectRegistry,displayProject,selectProject,verifyProjectBinding,NotificationDefaults,parseNotificationSettings,noProjectNotifications,readSmall,json,NotificationOutbox,notificationSnapshotFresh,LocalScheduler,repoScope,parseScanInterval,NotificationDelivery,createConnectionVault,supportsHttpChannel,createHttpTransport,createSmtpTransport,AutoDeliveryPolicy,workerTick,startupPlan,manageStartup,unixStartupPlan,manageUnixStartup} from '../../../packages/core/src/index.mjs';
import {preparePlan,applyRun,recoverRun,getAppliedEvidence,inspectImpact,compatibilityContext,createRepairCandidate,repairDiff,validateRepair,applyRepair,recoverRepair,getRepairAppliedEvidence} from '../../../packages/runner/src/index.mjs';
const USAGE=`Dependency updater alpha ${VERSION}
  branchmint projects
  branchmint project-save --id <id> --repo <path> --branch <default-branch> [--allow-branch <branch>] [--name <name>] [--public-npm] [--allow-scope @scope] [--copy-global-notifications | --notifications-config <json> | --disable-notifications] [--auto-check [--check-hours 1|3|6|12|24|168] | --manual-check] [--replace]
  branchmint project-remove --id <id>
  branchmint project-scan --project <id> [--branch <allowed-branch>] [--offline-catalog <file>] [--json]
  branchmint notifications-preview --project <id>   (dry-run, no external send)
  branchmint scheduler-save --project <id> [--branch <allowed-branch>] [--hours 1|3|6|12|24|168] [--disable]
  branchmint scheduler-status
  branchmint scheduler-tick [--project <id>] [--now]
  branchmint scheduler-watch   (foreground, one-minute due-state check)
  branchmint delivery-status --project <id>   (local attempt history, no send)
  branchmint connection-status --project <id>  (OS vault metadata only)
  branchmint connection-save --project <id> --ref <reference> [--replace] (private terminal secret prompt)
  branchmint connection-remove --project <id> --ref <reference> (interactive)
  branchmint delivery-send --project <id>   (interactive real send; configured providers only)
  branchmint auto-delivery-save --project <id> [--disable] (interactive)
  branchmint auto-delivery-status --project <id>
  branchmint worker-tick | worker-watch   (checks saved permissions; no auto-upgrade)
  branchmint startup-status | startup-enable | startup-disable (Windows/macOS/Linux, interactive changes)
  branchmint notifications-show
  branchmint notifications-save --config <json>
  branchmint branches --repo <path>
  branchmint scan --repo <path> --branch <local-branch> --public-npm [--allow-scope @scope] [--working-tree] [--json]
  branchmint scan --repo <path> --branch <branch> --offline-catalog <file> [--json]
  branchmint plan --scan <scan-id> --select <row-id>[=<target>] [--select ...]
  branchmint approve --plan <plan-id>      (interactive, exact versions)
  branchmint prepare --plan <plan-id> --receipt <receipt-id> [--validate]
  branchmint apply --run <run-id> [--worktree <path>]    (interactive, no commit/push)
  branchmint recover --run <run-id> --worktree <path>   (interactive, interrupted apply only)
  branchmint impact --plan <plan-id> (approved package usage review)
  branchmint repair-context --run <run-id>
  branchmint repair-propose --run <run-id> --patch <local-json>
  branchmint repair-preview --candidate <id>
  branchmint repair-validate --candidate <id> (interactive trusted tests)
  branchmint repair-apply --repair <id> [--worktree <path>] (interactive)
  branchmint repair-recover --repair <id> --worktree <path> (interactive)
  branchmint show --kind scans|plans|receipts|runs|repairCandidates|repairs --id <id> --json
  --state-dir <directory> is optional for isolated testing.

Public npm lookup explicitly sends package names to the public registry; only use on repositories whose package names can be disclosed. Scoped names require --allow-scope. No project scripts run during scan or lock preparation. --validate runs scripts of a trusted repository only; not a security sandbox.
`;
const booleans=new Set(['public-npm','working-tree','json','validate','help','replace','copy-global-notifications','disable-notifications','disable','now','auto-check','manual-check']);
function parse(args){
 const out={};for(let i=0;i<args.length;i++){const a=args[i];if(!a.startsWith('--'))throw new Error('Unexpected argument '+a);
 const key=a.slice(2);if(!/^[a-z-]+$/.test(key))throw new Error('Invalid option '+a);
 if(booleans.has(key)){if(key in out)throw new Error('Duplicate '+a);out[key]=true;continue}
 if(i+1>=args.length||args[i+1].startsWith('--'))throw new Error('Value required for '+a);const v=args[++i];
 if(['select','allow-scope','allow-branch'].includes(key))(out[key]??=[]).push(v);else{if(key in out)throw new Error('Duplicate '+a);out[key]=v}
 }return out
}
function allow(opts,keys){for(const k of Object.keys(opts))if(!['state-dir','json',...keys].includes(k))throw new Error('Unknown option --'+k)}
function req(o,k){if(!o[k])throw new Error('--'+k+' required');return o[k]}
function pretty(v){console.log(JSON.stringify(v,null,2))}
function recordLocalNotification(fn){try{const result=fn();if(result.status==='queued')console.warn('Local notification event queued (not sent): '+result.eventId)}catch{console.warn('Notification queue unavailable; dependency result is unchanged. Inspect local notification state.')}}
function printPlan(p){console.log('Plan '+p.id+'\nRepository: '+p.scope.repo+'\nBranch: '+p.scope.branch+'  commit: '+p.scope.commit);console.table(p.changes.map(x=>({category:x.category,package:x.name,current:x.from,exactTarget:x.target,type:x.type})));console.log('Only these direct dependency declarations may change. Transitive lock changes will be reported.')}
async function ask(question){if(!stdin.isTTY||!stdout.isTTY)throw new Error('Interactive terminal required. No --yes or model-provided approval.');const rl=readline.createInterface({input:stdin,output:stdout});try{return (await rl.question(question)).trim()}finally{rl.close()}}
async function askSecret(channel){
 if(!stdin.isTTY||!stdout.isTTY)throw new Error('Interactive terminal required for private connection setup.');
 const sink=new Writable({write(_chunk,_enc,cb){cb()}}),rl=readline.createInterface({input:stdin,output:sink,terminal:true,historySize:0});
 const controller=new AbortController();rl.once('SIGINT',()=>controller.abort());
 stdout.write(channel==='email'?'Enter SMTP JSON {host,port,user,password,from} (hidden): ':channel==='matrix'?'Enter Matrix JSON {homeserver,accessToken,unencryptedRoom:true} (hidden): ':'Enter provider webhook URL or access token (hidden): ');
 try{return await rl.question('',{signal:controller.signal})}catch{throw new Error('Connection setup cancelled.')}finally{rl.close();stdout.write('\n')}
}
function transportFactory(vault){const web=createHttpTransport(vault),mail=createSmtpTransport(vault);return request=>request.recipient.channel==='email'?mail(request):web(request)}
function supportsDelivery(channel){return channel==='email'||supportsHttpChannel(channel)}
function connectionRecipient(profile,ref){
 const matches=profile.notifications.settings.recipients.filter(r=>r.connectionRef===ref);
 if(matches.length!==1||!supportsDelivery(matches[0].channel))throw new Error('Choose one configured supported recipient reference.');
 return matches[0]
}
async function main(){
 const cmd=process.argv[2]||'help',o=parse(process.argv.slice(3));if(cmd==='help'||cmd==='--help'||o.help){console.log(USAGE);return}if(cmd==='--version'){console.log(VERSION);return}
 if(cmd==='branches'){allow(o,['repo']);pretty(listBranches(req(o,'repo')));return}
 const store=new Store(o['state-dir']);
 if(cmd==='projects'){allow(o,[]);pretty(new ProjectRegistry(store).list().map(displayProject));return}
 if(cmd==='scheduler-status'){allow(o,[]);pretty(new LocalScheduler(store).list());return}
 if(cmd==='scheduler-save'){
  allow(o,['project','branch','hours','disable']);const id=req(o,'project'),scheduler=new LocalScheduler(store);
  const profile=new ProjectRegistry(store).get(id),selected=selectProject(profile,o.branch);
  const interval=parseScanInterval(o.hours===undefined?24:Number(o.hours));
  if(!o.disable&&!profile.publicNpm)throw new Error('Public npm lookup must be authorized first.');
  pretty({project:id,branch:selected.branch,intervalHours:interval,enabled:!o.disable});console.log('Local scan only; no upgrades or messages sent.');
  const confirmation=await ask('Type SAVE SCHEDULE '+id+': ');pretty(scheduler.configure(id,{enabled:!o.disable,branch:selected.branch,intervalHours:interval,confirmation}));return
 }
 if(cmd==='scheduler-tick'||cmd==='scheduler-watch'){
  allow(o,cmd==='scheduler-tick'?['project','now']:[]);if(o.now&&!o.project)throw new Error('--now requires --project.');
  const scheduler=new LocalScheduler(store),ops={scope:repoScope,fresh:notificationSnapshotFresh,scan:scanRepo};
  if(cmd==='scheduler-tick'){pretty(o.project?await scheduler.run(o.project,ops,{manual:!!o.now}):await scheduler.tick(ops));return}
  console.log('Local scheduler running; Ctrl+C stops it. No OS service, no automatic upgrades or delivery.');
  let stopped=false;const stop=()=>{stopped=true};process.once('SIGINT',stop);process.once('SIGTERM',stop);
  try{while(!stopped){const results=await scheduler.tick(ops);for(const result of results)if(!['not_due','disabled'].includes(result.status))pretty(result);
   if(!stopped)await new Promise(resolve=>{const timer=setTimeout(done,60000);function done(){clearTimeout(timer);process.off('SIGINT',done);process.off('SIGTERM',done);resolve()}process.once('SIGINT',done);process.once('SIGTERM',done)});
  }}finally{process.off('SIGINT',stop);process.off('SIGTERM',stop)}return
 }
 if(cmd==='notifications-preview'){allow(o,['project']);pretty(new NotificationOutbox(store).preview(req(o,'project'),notificationSnapshotFresh));return}
 if(cmd==='auto-delivery-save'||cmd==='auto-delivery-status'){
  allow(o,cmd==='auto-delivery-save'?['project','disable']:['project']);const id=req(o,'project'),policy=new AutoDeliveryPolicy(store);
  if(cmd==='auto-delivery-status'){pretty({project:id,policy:policy.get(id)});return}
  const vault=o.disable?{fingerprint:()=>null}:createConnectionVault(store),shown=policy.preview(id,vault);
  if(!o.disable&&!shown.recipients.length)throw new Error('No eligible configured recipient connections.');
  pretty({project:id,enabled:!o.disable,recipients:shown.recipients.map(r=>({channel:r.channel,destination:r.destination,role:r.role})),pendingPreview:o.disable?null:new NotificationOutbox(store).preview(id,notificationSnapshotFresh)});
  console.log('Automatic delivery is separate from version checking. Only these exact configured recipient connections are authorized, including eligible pending events and future reports. Project or connection changes require new approval.');
  const phrase=(o.disable?'DISABLE':'ENABLE')+' AUTO DELIVERY '+id,confirmation=await ask('Type '+phrase+': ');
  pretty(policy.save(id,vault,{enabled:!o.disable,confirmation,expectedProjectDigest:shown.project.digest,expectedConfigDigest:shown.configDigest}));return
 }
 if(cmd==='worker-tick'||cmd==='worker-watch'){
  allow(o,[]);const vault=['win32','linux','darwin'].includes(process.platform)?createConnectionVault(store):{fingerprint:()=>null,resolve:()=>{throw new Error('OS vault unavailable.')}};
  const ops={scope:repoScope,fresh:notificationSnapshotFresh,scan:scanRepo},tick=()=>workerTick(store,ops,vault,transportFactory);
  if(cmd==='worker-tick'){pretty(await tick());return}
  console.log('BranchMint local worker: scans and separately authorized notifications. Ctrl+C stops it.');
  let stopped=false;const stop=()=>{stopped=true};process.once('SIGINT',stop);process.once('SIGTERM',stop);
  try{while(!stopped){const result=await tick();const scans=result.scans.filter(r=>!['not_due','disabled'].includes(r.status));if(scans.length||result.delivery.length)pretty({scans,delivery:result.delivery});
   if(!stopped)await new Promise(resolve=>{const timer=setTimeout(done,60000);function done(){clearTimeout(timer);process.off('SIGINT',done);process.off('SIGTERM',done);resolve()}process.once('SIGINT',done);process.once('SIGTERM',done)});
  }}finally{process.off('SIGINT',stop);process.off('SIGTERM',stop)}return
 }
 if(['startup-status','startup-enable','startup-disable'].includes(cmd)){
  allow(o,[]);const action=cmd.slice('startup-'.length),windows=process.platform==='win32',plan=windows?startupPlan(store.dir):unixStartupPlan(store.dir);
  const manage=confirmation=>windows?manageStartup(action,plan,confirmation):manageUnixStartup(plan,action,confirmation);
  if(action==='status'){pretty(manage(''));return}
  pretty({task:plan.name,node:plan.node,entry:plan.entry,stateDir:plan.stateDir,action,platform:process.platform});console.log('Signed-in user only, no elevation or password. Enabling starts the worker and runs after logon; automatic delivery requires separate project consent.');
  const confirmation=await ask('Type '+(action==='enable'?'ENABLE':'DISABLE')+' BRANCHMINT STARTUP: ');
  pretty(manage(confirmation));return
 }
 if(cmd==='connection-status'||cmd==='connection-save'||cmd==='connection-remove'||cmd==='delivery-send'){
  allow(o,cmd==='connection-save'?['project','ref','replace']:cmd==='connection-remove'?['project','ref']:['project']);
  const id=req(o,'project'),registry=new ProjectRegistry(store),profile=registry.get(id),binding=displayProject(profile).configDigest;
  const vault=createConnectionVault(store);
  if(cmd==='connection-status'){pretty(profile.notifications.settings.recipients.map(r=>({channel:r.channel,role:r.role,ref:r.connectionRef??null,supported:supportsDelivery(r.channel),configured:supportsDelivery(r.channel)&&vault.has(r)})));return}
  if(cmd==='connection-save'||cmd==='connection-remove'){
   const ref=req(o,'ref'),recipient=connectionRecipient(profile,ref);pretty({project:id,channel:recipient.channel,destination:recipient.destination,ref});
   if(cmd==='connection-remove'){const c=await ask('Type REMOVE CONNECTION '+ref+': ');if(displayProject(registry.get(id)).configDigest!==binding)throw new Error('Project changed; review again.');pretty(vault.remove(recipient,c));return}
   const phrase=(o.replace?'ROTATE':'SAVE')+' CONNECTION '+ref,c=await ask('Type '+phrase+': ');
   if(c!==phrase)throw new Error('Connection confirmation mismatch.');
   const secret=await askSecret(recipient.channel);
   if(displayProject(registry.get(id)).configDigest!==binding)throw new Error('Project changed; review again.');
   pretty(vault.save(recipient,secret,{confirmation:c,replace:!!o.replace}));return
  }
  const configured=profile.notifications.settings.recipients.filter(r=>supportsDelivery(r.channel)&&vault.has(r));
  if(!profile.notifications.settings.enabled||!configured.length)throw new Error('No enabled configured supported delivery recipients.');
  pretty({project:id,recipients:configured.map(r=>({channel:r.channel,destination:r.destination,role:r.role,ref:r.connectionRef})),preview:new NotificationOutbox(store).preview(id,notificationSnapshotFresh)});
  console.log('Only due current local events for these configured recipients may be sent. Provider acceptance is not proof of delivery. Unsupported/unconfigured channels are skipped.');
  const confirmation=await ask('Type DELIVER PROJECT '+id+': ');
  const transport=transportFactory(vault);
  pretty(await new NotificationDelivery(store).dispatch(id,notificationSnapshotFresh,transport,{confirmation,expectedProjectDigest:binding,recipientReady:r=>configured.some(c=>c.channel===r.channel&&c.destination===r.destination&&c.role===r.role&&c.connectionRef===r.connectionRef)&&vault.has(r)}));return
 }
 if(cmd==='delivery-status'){allow(o,['project']);pretty(new NotificationDelivery(store).list(req(o,'project')));return}
 if(cmd==='notifications-show'){allow(o,[]);pretty(new NotificationDefaults(store).get());return}
 if(cmd==='notifications-save'){allow(o,['config']);const settings=parseNotificationSettings(json(readSmall(req(o,'config')),'notification configuration'));pretty(settings);console.log('Local defaults only; no notifications are sent.');const answer=await ask('Type SAVE GLOBAL NOTIFICATIONS: ');pretty(new NotificationDefaults(store).save(settings,answer));return}
 if(cmd==='project-save'){
  allow(o,['id','name','repo','branch','allow-branch','public-npm','allow-scope','replace','copy-global-notifications','notifications-config','disable-notifications','auto-check','manual-check','check-hours']);
  const id=req(o,'id'),repo=req(o,'repo'),branch=req(o,'branch'),replace=!!o.replace;
  if(o['auto-check']&&o['manual-check'])throw new Error('Choose automatic or manual checking, not both.');
  if(o['check-hours']!==undefined&&!o['auto-check'])throw new Error('--check-hours requires --auto-check.');
  if(o['auto-check']&&!o['public-npm'])throw new Error('Automatic checks require explicit --public-npm authorization.');
  const schedule=o['auto-check']||o['manual-check']?{enabled:!!o['auto-check'],branch,intervalHours:parseScanInterval(o['check-hours']===undefined?24:Number(o['check-hours']))}:null;
  const choices=[o['copy-global-notifications'],o['notifications-config'],o['disable-notifications']].filter(Boolean);if(choices.length>1)throw new Error('Choose only one notification setup option.');
  const notifications=o['copy-global-notifications']?new NotificationDefaults(store).copy():o['notifications-config']?{source:'custom',settings:parseNotificationSettings(json(readSmall(o['notifications-config']),'project notifications'))}:o['disable-notifications']?noProjectNotifications():undefined;
  const input={id,name:o.name||id,repo,defaultBranch:branch,branches:[...new Set([branch,...(o['allow-branch']||[])])],publicNpm:!!o['public-npm'],allowedScopes:o['allow-scope']||[],...(notifications?{notifications}:{})};
  pretty({...input,checking:schedule??{enabled:false,intervalHours:24,branch,requiresExplicitSetup:true}});console.log('Store local project configuration only. No repository files modified; no notifications sent.');
  const answer=await ask('Type '+(replace?'REPLACE':'REGISTER')+' PROJECT '+id+': ');
  const saved=displayProject(new ProjectRegistry(store).save(input,listBranches,{replace,confirmation:answer}));
  if(!schedule){pretty(saved);return}
  // The interactive project confirmation above includes the displayed exact scan schedule.
  try{const checking=new LocalScheduler(store).configure(id,{...schedule,confirmation:'SAVE SCHEDULE '+id,expectedProjectDigest:saved.configDigest});pretty({...saved,checking})}
  catch{pretty(saved);throw new Error('Project was saved, but automatic checking setup did not complete. Review scheduler-status and configure scheduler-save again.')}
  return
 }
 if(cmd==='project-remove'){allow(o,['id']);const id=req(o,'id'),registry=new ProjectRegistry(store);pretty(displayProject(registry.get(id)));const answer=await ask('Type REMOVE PROJECT '+id+': ');pretty(registry.remove(id,answer));return}
 if(cmd==='scan'||cmd==='project-scan'){
  const registered=cmd==='project-scan';
  if(registered)allow(o,['project','branch','offline-catalog']);else allow(o,['repo','branch','public-npm','allow-scope','working-tree','offline-catalog']);
  if(!registered&&o['public-npm']&&o['offline-catalog'])throw new Error('Choose public registry OR offline catalog.');
  if(!registered&&!o['public-npm']&&!o['offline-catalog'])throw new Error('Select --public-npm or --offline-catalog explicitly.');
  const selected=registered?selectProject(new ProjectRegistry(store).get(req(o,'project')),o.branch):{repo:req(o,'repo'),branch:req(o,'branch'),publicLookup:!!o['public-npm'],allowedScopes:o['allow-scope']||[]};
  if(o['offline-catalog'])selected.publicLookup=false;
  let lookup;if(o['offline-catalog']){const raw=fs.readFileSync(o['offline-catalog']);if(raw.length>8*1024*1024)throw new Error('Catalog too large');const cat=JSON.parse(raw);lookup=n=>{if(!Object.hasOwn(cat,n))throw new Error('Not in offline catalog');return {...cat[n],source:'offline fixture'}}}
  const report=await scanRepo({...selected,workingTree:!!o['working-tree'],lookup});store.put('scans',report);
  if(registered&&report.registry==='public-npm')recordLocalNotification(()=>new NotificationOutbox(store).observeScan(report.id,notificationSnapshotFresh));
  if(o.json)pretty(report);else{console.log('Scan '+report.id+'\n'+report.scope.branch+' @ '+report.scope.commit+' | '+report.framework+' | '+report.mode);console.table(report.rows.map(x=>({id:x.id,current:x.locked||'unknown',declared:String(x.declared),wanted:x.wanted||'—',latest:x.latest||'—',recommended:x.recommended||'—',type:x.updateType||'—',status:x.status,registry:x.registryEvidence||'unverified',reasonCode:x.reasonCode||'-',actionable:x.actionable})));console.log(report.summary);for(const w of report.warnings)console.warn('Warning:',w)}return
 }
 if(cmd==='plan'){allow(o,['scan','select']);const scan=store.get('scans',req(o,'scan'));verifyProjectBinding(store,scan);const selections=(o.select||[]).map(s=>{const pos=s.lastIndexOf('=');return pos<0?{id:s}:{id:s.slice(0,pos),target:s.slice(pos+1)}});const plan=makePlan(scan,selections);store.put('plans',plan);if(o.json)pretty(plan);else printPlan(plan);return}
 if(cmd==='approve'){allow(o,['plan']);const plan=store.get('plans',req(o,'plan'));printPlan(plan);const answer=await ask('Type APPROVE '+plan.id.slice(0,12)+' to authorize isolated npm preparation: ');const receipt=approvePlan(store,plan,answer);pretty(receipt);return}
 if(cmd==='prepare'){allow(o,['plan','receipt','validate']);const plan=store.get('plans',req(o,'plan')),receipt=store.get('receipts',req(o,'receipt'));let checksConfirmation=null;if(o.validate){console.log('WARNING: project test/lint/typecheck/build scripts execute code under your OS account. Only continue for a repository you trust. An isolated copy is not a security sandbox.');checksConfirmation=await ask('Type RUN TRUSTED CHECKS '+plan.id.slice(0,12)+': ')}const run=preparePlan(store,plan,receipt,{validate:!!o.validate,checksConfirmation});pretty(run);if(run.status!=='prepared'){if(plan.project)recordLocalNotification(()=>new NotificationOutbox(store).recordRun(plan.id,run.id));process.exitCode=2}return}
 if(cmd==='apply'){allow(o,['run','worktree']);const run=store.get('runs',req(o,'run')),plan=store.get('plans',run.planId);if(run.status!=='prepared')throw new Error('Blocked run cannot apply.');printPlan(plan);console.log('Validation:',run.validation.state,'\nArtifact files:',run.artifactDir,'\nLock changes:',JSON.stringify(run.lockDelta,null,2));console.log('No source edits or commit/push. Only a clean checked-out selected branch.');const phrase=(run.validation.state==='passed'?'APPLY ':'APPLY UNVERIFIED ')+run.id.slice(0,12);const confirmation=await ask('Type '+phrase+': ');const result=applyRun(store,plan,run,{worktree:o.worktree||plan.scope.repo,confirmation});pretty(result);if(plan.project)recordLocalNotification(()=>new NotificationOutbox(store).recordRun(plan.id,run.id,getAppliedEvidence(store,plan,run)));return}
 if(cmd==='recover'){allow(o,['run','worktree']);const run=store.get('runs',req(o,'run')),plan=store.get('plans',run.planId),worktree=req(o,'worktree');console.log('Recover interrupted local update only. Restore exact original package.json/package-lock.json bytes, refusing unrelated or staged changes. No commit/push.');printPlan(plan);console.log('Recovery worktree:',worktree);const confirmation=await ask('Type RECOVER '+run.id.slice(0,12)+': ');pretty(recoverRun(store,plan,run,{worktree,confirmation}));return}
 if(cmd==='impact'){allow(o,['plan']);const plan=store.get('plans',req(o,'plan'));verifyProjectBinding(store,plan);pretty(inspectImpact(plan));return}
 if(cmd==='repair-context'){allow(o,['run']);pretty(compatibilityContext(store,req(o,'run')));return}
 if(cmd==='repair-propose'){allow(o,['run','patch']);let proposal;try{proposal=JSON.parse(readSmall(req(o,'patch')).toString('utf8'))}catch{throw new Error('Invalid bounded local repair JSON.')}const candidate=createRepairCandidate(store,req(o,'run'),proposal);pretty({candidateId:candidate.id,preview:repairDiff(store,candidate.id)});return}
 if(cmd==='repair-preview'){allow(o,['candidate']);pretty(repairDiff(store,req(o,'candidate')));return}
 if(cmd==='repair-validate'){allow(o,['candidate']);const candidate=req(o,'candidate');pretty(repairDiff(store,candidate));console.log('Trusted project checks execute repository code under your account. Confirm minimal migration scope and business logic review; source changes are isolated.');const confirmation=await ask('Type VALIDATE REPAIR '+candidate.slice(0,12)+': ');const result=validateRepair(store,candidate,confirmation);pretty(result);if(result.status!=='validated')process.exitCode=2;return}
 if(cmd==='repair-apply'){allow(o,['repair','worktree']);const id=req(o,'repair'),repair=store.get('repairs',id);pretty(repairDiff(store,repair.repairCandidateId));pretty({validation:repair.validation.state,approvedPackages:store.get('plans',repair.planId).changes});console.log('Only exact reviewed source and approved dependency/lock bytes applied to clean selected branch; no commit/push.');const confirmation=await ask('Type APPLY REPAIR '+id.slice(0,12)+': ');const applied=applyRepair(store,id,{worktree:o.worktree,confirmation});pretty(applied);if(store.get('plans',repair.planId).project)recordLocalNotification(()=>new NotificationOutbox(store).recordRepair(id,getRepairAppliedEvidence(store,id)));return}
 if(cmd==='repair-recover'){allow(o,['repair','worktree']);const id=req(o,'repair');console.log('Restore exact original dependency and source bytes of interrupted repair, refusing unrelated changes.');const confirmation=await ask('Type RECOVER REPAIR '+id.slice(0,12)+': ');pretty(recoverRepair(store,id,{worktree:req(o,'worktree'),confirmation}));return}
 if(cmd==='show'){allow(o,['kind','id']);pretty(store.get(req(o,'kind'),req(o,'id')));return}
 throw new Error('Unknown command '+cmd)
}
main().catch(e=>{console.error('Error: '+e.message);process.exitCode=1});
