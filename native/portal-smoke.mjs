// End-to-end portal smoke: synthetic local Git repository, no public npm, no real user state.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import {spawn,spawnSync,execFileSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
const here=fileURLToPath(new URL('.',import.meta.url));
const root=path.resolve(here,'..');
const temp=fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),'branchmint-portal-smoke-'));
const repo=path.join(temp,'fixture-repo'),state=path.join(temp,'isolated-state');
const exe=path.join(here,'target',process.argv.includes('--release')?'release':'debug',process.platform==='win32'?'branchmint-native.exe':'branchmint-native');
const assets=path.join(root,'apps','portal','dist');
const git=(...a)=>execFileSync('git',['-C',repo,...a],{stdio:'pipe',windowsHide:true});
let server;
try {
 fs.mkdirSync(repo);git('init','-b','main');git('config','user.name','Fixture');git('config','user.email','fixture@example.invalid');
 const m={name:'fixture',version:'1.0.0',dependencies:{'is-number':'^6.0.0'},devDependencies:{'is-buffer':'^2.0.5'}};
 const lock={name:'fixture',version:'1.0.0',lockfileVersion:3,packages:{'':{name:'fixture',version:'1.0.0',dependencies:m.dependencies,devDependencies:m.devDependencies},'node_modules/is-number':{version:'6.0.0',resolved:'https://registry.npmjs.org/is-number/-/is-number-6.0.0.tgz',integrity:'sha512-'+Buffer.alloc(64).toString('base64')},'node_modules/is-buffer':{version:'2.0.5',resolved:'https://registry.npmjs.org/is-buffer/-/is-buffer-2.0.5.tgz',integrity:'sha512-'+Buffer.alloc(64).toString('base64')}}};
 fs.writeFileSync(path.join(repo,'package.json'),JSON.stringify(m,null,2));fs.writeFileSync(path.join(repo,'package-lock.json'),JSON.stringify(lock,null,2));git('add','.');git('commit','-m','fixture');git('branch','feature');
 server=spawn(exe,['portal',state,assets],{cwd:root,windowsHide:true,stdio:['ignore','pipe','pipe']});
 let stdout='';
 const originUrl=await new Promise((resolve,reject)=>{
  const timer=setTimeout(()=>reject(Error('Portal startup timeout')),15000);
  server.stdout.on('data',b=>{stdout+=b.toString();const u=stdout.match(/http:\/\/127\.0\.0\.1:\d+\/#([a-f0-9]{64})/);if(u){clearTimeout(timer);resolve(u[0]);}});
  server.on('error',e=>{clearTimeout(timer);reject(e)});server.on('exit',code=>{clearTimeout(timer);reject(Error('Portal process exited '+code))});
 });
 const url=new URL(originUrl),origin=url.origin,token=url.hash.slice(1);
 const req=(body,auth=true,requestOrigin=origin)=>fetch(origin+'/api/action',{method:'POST',headers:{'Content-Type':'application/json','Origin':requestOrigin,...(auth?{'Authorization':'Bearer '+token}:{})},body:JSON.stringify(body)});
 const call=async body=>{const res=await req(body);const v=await res.json();assert.equal(res.status,200,JSON.stringify(v));return v.data};
 const page=await fetch(origin+'/');assert.equal(page.status,200);assert(page.headers.get('content-security-policy').includes("frame-ancestors 'none'"));assert((await page.text()).includes('BranchMint'));
 assert.equal((await req({action:'projects'},false)).status,403);
 assert.equal((await req({action:'projects'},true,'http://evil.invalid')).status,403);
 assert.deepEqual(await call({action:'projects'}),[]);
 const mixedId='f'.repeat(64);
 const mixedScope={project_id:'missing',branch:'main'};
 const mixedDenied=[
  {action:'mixed_npm_rows',...mixedScope,scan_id:mixedId},
  {action:'mixed_npm_review',...mixedScope,scan_id:mixedId,selections:[]},
  {action:'mixed_npm_preview',...mixedScope,intent_id:mixedId,confirmation:'DRAFT MIXED ffffffffffff'},
  {action:'mixed_npm_export',...mixedScope,draft_id:mixedId,confirmation:'EXPORT MIXED DRAFT ffffffffffff'}
 ];
 for(const body of mixedDenied){
  assert.equal((await req(body,false)).status,403);
  assert.equal((await req(body,true,'http://evil.invalid')).status,403);
  assert.equal((await req(body)).status,400);
  assert.equal((await req({...body,apply:true})).status,422);
 }
 console.log('Mixed draft HTTP authorization: unsigned, cross-origin, malformed and apply fields refused');

 const readiness=await call({action:'upgrade_readiness'});
 assert.equal(readiness.npm.state,'approval_available');
 for(const name of ['pnpm','yarn','bun'])assert.equal(readiness[name].state==='approval_available',process.platform==='linux'&&process.arch==='x64');
 for(const name of ['composer','nuget','yarnBerry'])assert.notEqual(readiness[name].state,'approval_available');
 assert.equal((await req({action:'upgrade_readiness'},false)).status,403);
 assert.equal((await req({action:'upgrade_runtime_preview',project_id:'fixture',intent_id:'missing'})).status,422);
 assert.equal((await req({action:'upgrade_runtime_preview',project_id:'fixture',branch:'main',intent_id:'missing'})).status,400);
 for(const adapter of ['pnpmV9','yarnClassic','yarnBerry','bunText','composerRoot']){
   const blocked=await req({action:'upgrade_draft',project_id:'fixture',branch:'main',scan_id:'missing',adapter,selections:[]});
   assert.equal(blocked.status,400);
   assert.match((await blocked.json()).error,/manager qualification/);
 }
 assert.equal((await req({action:'upgrade_reopen',project_id:'fixture',branch:'main',candidate_id:'missing'})).status,400);
 assert.equal((await req({action:'upgrade_recover',project_id:'fixture',branch:'main',receipt_id:'missing',confirmation:'RECOVER CANDIDATE missing'})).status,400);
 // Release checks are separate local permission, no network in this fixture.
 const update=await call({action:'plugin_release_status'});assert.equal(update.enabled,false);assert.equal(update.outcome,'never_checked');
 assert.equal((await req({action:'plugin_release_status'},false)).status,403);
 assert.equal((await req({action:'plugin_release_set',enabled:true,confirmation:'ENABLE PLUGIN RELEASE CHECK'},true,'http://evil.invalid')).status,403);
 assert.equal((await req({action:'plugin_release_check'})).status,400);
 assert.equal((await req({action:'plugin_release_set',enabled:true,confirmation:'wrong'})).status,400);
 const opted=await call({action:'plugin_release_set',enabled:true,confirmation:'ENABLE PLUGIN RELEASE CHECK'});assert.equal(opted.enabled,true);assert.equal(opted.outcome,'never_checked');assert.equal(opted.periodic,null);
 assert.equal((await call({action:'plugin_release_status'})).enabled,true);
 assert.equal((await req({action:'plugin_release_schedule',enabled:true,interval_hours:24,confirmation:'wrong'})).status,400);
 assert.equal((await req({action:'plugin_release_schedule',enabled:true,interval_hours:1,confirmation:'ENABLE PERIODIC PLUGIN RELEASE CHECK'})).status,400);
 const scheduled=await call({action:'plugin_release_schedule',enabled:true,interval_hours:24,confirmation:'ENABLE PERIODIC PLUGIN RELEASE CHECK'});assert.equal(scheduled.periodic.intervalHours,24);assert.equal(scheduled.outcome,'never_checked');
 assert.equal((await call({action:'plugin_release_status'})).periodic.intervalHours,24);
 assert.equal((await req({action:'plugin_release_acknowledge',version:'99.0.0'})).status,400);
 const stopped=await call({action:'plugin_release_schedule',enabled:false,interval_hours:24,confirmation:'DISABLE PERIODIC PLUGIN RELEASE CHECK'});assert.equal(stopped.enabled,true);assert.equal(stopped.periodic,null);
 await call({action:'plugin_release_set',enabled:false,confirmation:'DISABLE PLUGIN RELEASE CHECK'});
 assert.equal((await req({action:'plugin_release_check'})).status,400);
 const worker=JSON.parse(execFileSync(exe,['local',state,'worker-tick'],{cwd:root,encoding:'utf8',windowsHide:true}));
 assert.deepEqual(worker.scans,[]);assert.deepEqual(worker.deliveries,[]);assert.equal(worker.pluginRelease,undefined);


 const inspection=await call({action:'inspect',repo,branch:'feature'});assert.equal(inspection.status,'valid');assert.equal(inspection.currentBranch,'main');
 const missing=await call({action:'inspect',repo,branch:'not-a-branch'});assert.equal(missing.status,'branch_not_found');
 const draft=await call({action:'setup_draft',request:{projectId:'portal-fixture',name:'Portal Fixture',repo,workspace:null,branch:'feature',automaticCheck:false,intervalHours:3,publicNpm:false,allowedScopes:[],notifications:null,replace:false},notification_mode:'disabled',notification_settings:null});
 assert.equal((await req({action:'setup_confirm',draft_id:draft.draftId,confirmation:'wrong'})).status,400);
 const p=await call({action:'setup_confirm',draft_id:draft.draftId,confirmation:'CONFIGURE '+draft.draftId.slice(0,12)});
 assert.equal(p.project.defaultBranch,'feature');
 assert.equal((await call({action:'projects'})).length,1);
 const report=await call({action:'scan',project_id:'portal-fixture',branch:'feature'});
 assert.equal(report.stored.report.scope.branch,'feature');assert.equal(report.stored.report.rows.length,2);
 assert.equal((await call({action:'report',project_id:'portal-fixture',branch:'feature'})).scanId,report.scanId);
 const logs=await call({action:'history',project_id:'portal-fixture',branch:'feature'});
 assert.equal(logs.entries.length,1);assert.equal(logs.entries[0].source,'manual');assert.equal(logs.entries[0].status,'incomplete');assert.equal(logs.entries[0].metrics.total,2);
 const past=await call({action:'history_detail',project_id:'portal-fixture',branch:'feature',attempt_id:logs.entries[0].id});
 assert.equal(past.stored.report.scope.branch,'feature');assert.equal(past.stored.report.rows.length,2);
 assert.equal((await req({action:'history',project_id:'portal-fixture',branch:'main'})).status,400);
 assert.equal((await req({action:'plan',project_id:'portal-fixture',scan_id:report.scanId,selections:[{id:'dependencies:is-number',target:'7.0.0'}]})).status,400);
 assert.equal(git('branch','--show-current').toString().trim(),'main');assert.equal(git('status','--porcelain').toString().trim(),'');
 console.log('Portal HTTP smoke PASS: real Rust, origin/token, setup, exact branch, report, non-actionable approval rejection, opt-in plugin check/schedule gates and disabled worker');
 if(!process.argv.includes('--screenshots')){
  // Disposable fixture only. Dirty scan never initiates registry access or changes Git.
  git('checkout','feature');
  fs.appendFileSync(path.join(repo,'package.json'),'\n');
  const dirtyBefore=git('status','--porcelain').toString();
  assert(dirtyBefore.includes('package.json'));
  const working=await call({action:'scan',project_id:'portal-fixture',branch:'feature'});
  assert.equal(working.stored.report.mode,'working-tree');assert.equal(working.workingTreeDirty,true);
  assert(working.stored.report.rows.every(row=>!row.actionable));
  assert.equal(working.stored.report.warnings.filter(w=>w.startsWith('Working-tree')).length,1);
  assert.equal((await req({action:'plan',project_id:'portal-fixture',scan_id:working.scanId,selections:[{id:'dependencies:is-number',target:'7.0.0'}]})).status,400);
  const [item]=await call({action:'projects'});assert.match(item.bindingDigest,/^[a-f0-9]{64}$/);
  const removal={action:'project_remove',project_id:'portal-fixture',expected_digest:item.bindingDigest,confirmation:'REMOVE PROJECT portal-fixture'};
  assert.equal((await req(removal,false)).status,403);
  assert.equal((await req({...removal,expected_digest:'0'.repeat(64)})).status,400);
  assert.equal((await req({...removal,confirmation:'wrong'})).status,400);
  assert.deepEqual(await call(removal),{removed:true});
  assert.deepEqual(await call({action:'projects'}),[]);
  assert.equal((await req({action:'history',project_id:'portal-fixture',branch:'feature'})).status,400);
  assert.equal(git('status','--porcelain').toString(),dirtyBefore);
  assert.equal(git('branch','--show-current').toString().trim(),'feature');
  if(!process.argv.includes('--release'))assert.equal((await req({action:'startup_control',operation:'start',expected_name:'branchmint',confirmation:'START BRANCHMINT STARTUP'})).status,400);
  console.log('Portal UX regression PASS: read-only dirty report, removal auth/digest/consent, unchanged disposable checkout, inaccessible unregistered history');
  // Independent synthetic repository: PHP backend and Node frontend, no external lookup.
  const mixedRepo=path.join(temp,'mixed-fixture');
  fs.mkdirSync(mixedRepo);
  const mg=(...args)=>execFileSync('git',['-C',mixedRepo,...args],{stdio:'pipe',windowsHide:true});
  mg('init','-b','main');mg('config','user.name','Fixture');mg('config','user.email','fixture@example.invalid');
  fs.mkdirSync(path.join(mixedRepo,'backend'));fs.mkdirSync(path.join(mixedRepo,'frontend'));
  const phpManifest={name:'fixture/project',require:{php:'^8.2','fixture/example':'^1.0'}};
  const phpLock={packages:[{name:'fixture/example',version:'1.0.0',source:{type:'git',url:'https://github.com/fixture/example.git',reference:'a'.repeat(40)},dist:{type:'zip',url:'https://api.github.com/repos/fixture/example/zipball/'+'a'.repeat(40),reference:'a'.repeat(40)}}],'packages-dev':[]};
  fs.writeFileSync(path.join(mixedRepo,'backend','composer.json'),JSON.stringify(phpManifest));
  fs.writeFileSync(path.join(mixedRepo,'backend','composer.lock'),JSON.stringify(phpLock));
  fs.writeFileSync(path.join(mixedRepo,'frontend','package.json'),JSON.stringify(m));
  fs.writeFileSync(path.join(mixedRepo,'frontend','package-lock.json'),JSON.stringify(lock));
  mg('add','.');mg('commit','-m','mixed fixture');
  const mi=await call({action:'inspect',repo:mixedRepo,branch:'main'});
  assert.equal(mi.status,'valid');assert.equal(mi.hasRootNpm,false);assert.deepEqual(mi.nestedNpmRoots,['frontend']);
  assert(mi.composerCandidates.includes('fixture/example'));
  const cfg={action:'setup_draft',request:{projectId:'mixed-fixture',name:'Mixed Fixture',repo:mixedRepo,workspace:null,branch:'main',automaticCheck:false,intervalHours:24,publicNpm:false,allowedScopes:[],notifications:null,replace:false},notification_mode:'disabled',notification_settings:null};
  assert.equal((await req({...cfg,request:{...cfg.request,publicComposerPackages:['fixture/not-reviewed']}})).status,400);
  assert.equal((await req({...cfg,request:{...cfg.request,automaticCheck:true,publicNpm:true}})).status,400);
  const consentDraft=await call({...cfg,request:{...cfg.request,publicComposerPackages:['fixture/example'],publicNestedNpm:true}});
  assert.deepEqual(consentDraft.draft.input.publicComposerPackages,['fixture/example']);
  assert.equal(consentDraft.draft.input.publicNestedNpm,true);
  // No confirm or lookup for that draft. Verify offline registration and scan.
  const offline=await call(cfg);await call({action:'setup_confirm',draft_id:offline.draftId,confirmation:'CONFIGURE '+offline.draftId.slice(0,12)});
  const mixed=await call({action:'scan',project_id:'mixed-fixture',branch:'main'});
  const mr=mixed.stored.report;
  assert.equal(mr.rootNode,false);assert.equal(mr.rows.length,0);assert.equal(mr.composerReports[0].root,'backend');assert.equal(mr.nestedNpmReports[0].root,'frontend');
  assert(mr.composerReports[0].rows.every(r=>!r.actionable));assert(mr.nestedNpmReports[0].rows.every(r=>!r.actionable));
  assert.equal(mixed.complete,false);
  assert.equal((await req({action:'plan',project_id:'mixed-fixture',scan_id:mixed.scanId,selections:[{id:mr.composerReports[0].rows[0].id,target:'2.0.0'}]})).status,400);
  const mh=await call({action:'history',project_id:'mixed-fixture',branch:'main'});
  assert.equal(mh.entries[0].metrics.total,mr.composerReports[0].summary.total+mr.nestedNpmReports[0].summary.total);
  assert.equal(mg('status','--porcelain').toString().trim(),'');
  // Composer-only branch uses genuine root manifest/lock, not a fake package.json.
  mg('checkout','-b','composer-only');fs.renameSync(path.join(mixedRepo,'backend','composer.json'),path.join(mixedRepo,'composer.json'));fs.renameSync(path.join(mixedRepo,'backend','composer.lock'),path.join(mixedRepo,'composer.lock'));
  fs.unlinkSync(path.join(mixedRepo,'frontend','package.json'));fs.unlinkSync(path.join(mixedRepo,'frontend','package-lock.json'));
  mg('add','-A');mg('commit','-m','composer only fixture');
  const ci=await call({action:'inspect',repo:mixedRepo,branch:'composer-only'});assert.equal(ci.status,'valid');assert.equal(ci.hasRootNpm,false);
  const cd=await call({...cfg,request:{...cfg.request,projectId:'composer-fixture',name:'Composer only',branch:'composer-only'}});
  await call({action:'setup_confirm',draft_id:cd.draftId,confirmation:'CONFIGURE '+cd.draftId.slice(0,12)});
  const cr=await call({action:'scan',project_id:'composer-fixture',branch:'composer-only'});
  assert.equal(cr.stored.report.ecosystem,'composer');assert.equal(cr.stored.report.composerReports.length,1);
  assert.equal(cr.stored.report.rows.length,0);assert.equal(cr.complete,false);
  assert.equal(mg('status','--porcelain').toString().trim(),'');
  console.log('Mixed ecosystem HTTP regression PASS: nested PHP/Node, exact Packagist draft consent, offline registration/scan, report-only/aggregate history, Composer-only branch');
  // Yarn root, Bun child and NuGet child: separate read-only manager policies.
  const poly=path.join(temp,'polyglot-fixture');fs.mkdirSync(poly);
  const pg=(...args)=>execFileSync('git',['-C',poly,...args],{stdio:'pipe',windowsHide:true});
  pg('init','-b','main');pg('config','user.name','Fixture');pg('config','user.email','fixture@example.invalid');
  const sri='sha512-'+Buffer.alloc(64).toString('base64');
  fs.writeFileSync(path.join(poly,'package.json'),JSON.stringify({name:'yarn-fixture',dependencies:{'is-number':'^6.0.0'}}));
  fs.writeFileSync(path.join(poly,'yarn.lock'),'# yarn lockfile v1\n\n"is-number@^6.0.0":\n  version "6.0.0"\n  resolved "https://registry.yarnpkg.com/is-number/-/is-number-6.0.0.tgz#'+'a'.repeat(40)+'"\n  integrity '+sri+'\n');
  fs.mkdirSync(path.join(poly,'client'));fs.mkdirSync(path.join(poly,'api'));
  fs.writeFileSync(path.join(poly,'client','package.json'),JSON.stringify({name:'bun-fixture',dependencies:{'is-buffer':'^2.0.5'}}));
  fs.writeFileSync(path.join(poly,'client','bun.lock'),JSON.stringify({lockfileVersion:1,workspaces:{'':{dependencies:{'is-buffer':'^2.0.5'}}},packages:{'is-buffer':['is-buffer@2.0.5','',{},sri]}}));
  fs.writeFileSync(path.join(poly,'api','Fixture.csproj'),'<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>');
  fs.writeFileSync(path.join(poly,'api','packages.lock.json'),JSON.stringify({version:1,dependencies:{'net8.0':{'Fixture.Package':{type:'Direct',requested:'[1.0.0, )',resolved:'1.0.0',contentHash:Buffer.alloc(64).toString('base64')}}}}));
  pg('add','.');pg('commit','-m','alternative managers fixture');
  const pi=await call({action:'inspect',repo:poly,branch:'main'});
  assert.equal(pi.ecosystem,'yarn');assert.deepEqual(pi.yarnRoots,['.']);assert.deepEqual(pi.bunRoots,['client']);assert.deepEqual(pi.nugetRoots,['api/Fixture.csproj']);
  assert.deepEqual(pi.yarnCandidates,['is-number']);assert.deepEqual(pi.bunCandidates,['is-buffer']);assert.deepEqual(pi.nugetCandidates,['fixture.package']);
  const pcfg={...cfg,request:{...cfg.request,projectId:'poly-fixture',name:'Polyglot Fixture',repo:poly}};
  for(const bad of [{publicYarnPackages:['is-buffer']},{publicBunPackages:['is-number']},{publicNugetPackages:['Fixture.Package']},{publicNugetPackages:['fixture.other']},{publicYarnPackages:['@fixture']},{publicNpm:true},{publicNpm:true,automaticCheck:true}]){
   assert.equal((await req({...pcfg,request:{...pcfg.request,...bad}})).status,400);
  }
  const pd=await call({...pcfg,request:{...pcfg.request,publicYarnPackages:['is-number'],publicBunPackages:['is-buffer'],publicNugetPackages:['fixture.package']}});
  assert.deepEqual(pd.draft.input.publicYarnPackages,['is-number']);assert.deepEqual(pd.draft.input.publicBunPackages,['is-buffer']);assert.deepEqual(pd.draft.input.publicNugetPackages,['fixture.package']);
  // Never confirm or scan a network-authorized draft in this offline fixture.
  const po=await call(pcfg);
  await call({action:'setup_confirm',draft_id:po.draftId,confirmation:'CONFIGURE '+po.draftId.slice(0,12)});
  const pr=await call({action:'scan',project_id:'poly-fixture',branch:'main'}),pp=pr.stored.report;
  assert.equal(pp.ecosystem,'yarn');assert.equal(pp.rows[0].locked,'6.0.0');assert.equal(pp.rows[0].actionable,false);
  assert.equal(pp.nestedNpmReports[0].ecosystem,'bun');assert.equal(pp.nestedNpmReports[0].rows[0].locked,'2.0.5');assert.equal(pp.nestedNpmReports[0].rows[0].actionable,false);
  assert.equal(pp.nugetReports[0].root,'api/Fixture.csproj');assert.equal(pp.nugetReports[0].rows[0].locked,'1.0.0');assert.equal(pp.nugetReports[0].rows[0].actionable,false);
  assert.equal(pr.complete,false);
  assert.equal((await req({action:'plan',project_id:'poly-fixture',scan_id:pr.scanId,selections:[{id:pp.rows[0].id,target:'7.0.0'}]})).status,400);
  const ph=await call({action:'history',project_id:'poly-fixture',branch:'main'});assert.equal(ph.entries[0].metrics.total,3);
  assert.equal(pg('status','--porcelain').toString().trim(),'');
  pg('checkout','-b','nuget-only');
  for(const name of ['package.json','yarn.lock','client/package.json','client/bun.lock'])fs.unlinkSync(path.join(poly,name));
  pg('add','-A');pg('commit','-m','NuGet-only fixture');
  const ni=await call({action:'inspect',repo:poly,branch:'nuget-only'});assert.equal(ni.status,'valid');assert.equal(ni.hasRootNpm,false);assert.deepEqual(ni.nugetRoots,['api/Fixture.csproj']);
  const nd=await call({...pcfg,request:{...pcfg.request,projectId:'nuget-fixture',name:'NuGet Fixture',branch:'nuget-only'}});
  await call({action:'setup_confirm',draft_id:nd.draftId,confirmation:'CONFIGURE '+nd.draftId.slice(0,12)});
  const nr=await call({action:'scan',project_id:'nuget-fixture',branch:'nuget-only'});assert.equal(nr.stored.report.ecosystem,'nuget');assert.equal(nr.stored.report.rows.length,0);assert.equal(nr.stored.report.nugetReports.length,1);assert.equal(nr.complete,false);
  assert.equal(pg('status','--porcelain').toString().trim(),'');
  console.log('Yarn/Bun/NuGet HTTP regression PASS: exact isolated consent, root/child locked read-only reports, aggregate history, NuGet-only branch and unchanged fixtures');


 }
 if(process.argv.includes('--screenshots')){
  const {chromium}=await import('playwright-core');
  const chrome='C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe';
  const browser=await chromium.launch({executablePath:chrome,headless:true,args:['--disable-gpu','--disable-background-networking']});
  try{
   for(const [name,width,height,scheme,mobile] of [['portal-desktop-light.png',1440,1050,'light',false],['portal-desktop-dark.png',1440,1050,'dark',false],['portal-mobile.png',390,844,'light',true]]){
    const ctx=await browser.newContext({viewport:{width,height},deviceScaleFactor:1,colorScheme:scheme,isMobile:mobile,hasTouch:mobile});
    const p=await ctx.newPage(); const errors=[];p.on('pageerror',e=>errors.push(e.message));
    await p.goto(origin+'/?demo=1');await p.getByRole('heading',{name:'Studio Web.'}).waitFor();
    await p.getByRole('button',{name:'Patch',exact:false}).first().click();
    await p.getByText('4 of 10 packages').waitFor();await p.getByRole('button',{name:'All',exact:true}).click();
    await p.getByRole('heading',{name:'Dependency updates'}).waitFor();
    const dims=await p.evaluate(()=>({w:window.innerWidth,doc:document.documentElement.scrollWidth}));
    assert.equal(dims.w,width);assert(dims.doc<=width+1,JSON.stringify(dims));
    assert.equal(await p.locator('html').getAttribute('data-theme'),scheme);
    await p.evaluate(()=>window.scrollTo(0,0));await p.screenshot({path:path.join(here,'target',name),fullPage:false,animations:'disabled'});if(mobile){await p.getByRole('heading',{name:'Dependency updates'}).scrollIntoViewIfNeeded();await p.screenshot({path:path.join(here,'target','portal-mobile-packages.png'),animations:'disabled'});}
    assert.deepEqual(errors,[]);
    if(!mobile&&scheme==='light'){
      await p.getByRole('button',{name:'Check history'}).click();await p.getByRole('heading',{name:'Check history.'}).waitFor();
      await p.getByRole('button',{name:'View report'}).first().waitFor();
      await p.screenshot({path:path.join(here,'target','portal-history.png'),animations:'disabled'});
      await p.getByRole('button',{name:'View report'}).first().click();await p.getByRole('heading',{name:'Historical dependency report'}).waitFor();
      await p.screenshot({path:path.join(here,'target','portal-history-detail.png'),animations:'disabled'});
    }
    console.log('Rendered and exercised '+name+' ('+width+'px)');
    await ctx.close();
   }
   const ctx=await browser.newContext({viewport:{width:1440,height:1050},colorScheme:'light'});
   const p=await ctx.newPage();const errors=[];p.on('pageerror',e=>errors.push(e.message));
   await p.goto(originUrl);await p.getByRole('heading',{name:'Portal Fixture.'}).waitFor();
   assert.equal(await p.getByRole('combobox',{name:'Selected branch'}).inputValue(),'feature');
   await p.getByRole('button',{name:'Check updates',exact:true}).click();await p.getByText('Dependency report refreshed').waitFor();
   await p.getByRole('button',{name:'Dark theme',exact:false}).click();await p.waitForFunction(()=>document.documentElement.dataset.theme==='dark');
   await p.getByRole('button',{name:'Light theme',exact:false}).click();await p.waitForFunction(()=>document.documentElement.dataset.theme==='light');
   await p.screenshot({path:path.join(here,'target','portal-real-fixture.png'),animations:'disabled'});
   await p.getByRole('button',{name:'Check history'}).click();
   await p.getByRole('heading',{name:'Check history.'}).waitFor();
   await p.getByRole('button',{name:'View report'}).first().click();
   await p.getByRole('heading',{name:'Historical dependency report'}).waitFor();
   assert.equal(await p.getByRole('dialog').getByRole('button',{name:'Approve'}).count(),0);
   await p.getByRole('button',{name:'Close report'}).click();
   await p.getByRole('button',{name:'Overview'}).click();
   await p.getByRole('button',{name:'Add project',exact:true}).last().click();
   await p.getByPlaceholder('D:/projects/my-app').fill(repo);
   await p.getByRole('button',{name:'Validate',exact:true}).click();
   await p.getByText('Verified Git repository',{exact:false}).waitFor();
   await p.getByPlaceholder('My application').fill('Second Fixture');
   await p.getByRole('dialog').locator('select').first().selectOption('feature');
   await p.waitForFunction(()=>document.querySelector('.modal select')?.value==='feature'&&!document.querySelector('.modal select')?.disabled);
   await p.getByText('Allow public npm lookup',{exact:true}).click();
   await p.getByRole('dialog').screenshot({path:path.join(here,'target','portal-setup-repository.png'),animations:'disabled',mask:[p.getByPlaceholder('D:/projects/my-app')],maskColor:'#dfe8e5'});
   await p.getByRole('button',{name:'Continue',exact:true}).click();
   await p.getByText('Check automatically',{exact:true}).click();
   await p.getByText('Copy global notification preferences',{exact:true}).click();
   await p.getByRole('dialog').screenshot({path:path.join(here,'target','portal-setup-preferences.png'),animations:'disabled'});
   await p.getByRole('button',{name:'Review setup',exact:true}).click();
   await p.getByText('I reviewed the exact repository, branch and preferences.').waitFor();
   await p.getByRole('dialog').screenshot({path:path.join(here,'target','portal-setup-review.png'),animations:'disabled',mask:[p.getByRole('dialog').locator('dd').first()],maskColor:'#dfe8e5'});
   await p.getByText('I reviewed the exact repository, branch and preferences.').click();
   await p.getByRole('button',{name:'Save project',exact:true}).click();
   await p.getByRole('heading',{name:'Second Fixture.'}).waitFor();
   assert.equal((await call({action:'projects'})).length,2);
   await p.getByRole('button',{name:'Notifications',exact:true}).click();
   await p.getByRole('heading',{name:'Notifications.'}).waitFor();
   await p.screenshot({path:path.join(here,'target','portal-notifications.png'),animations:'disabled'});
   await p.getByRole('button',{name:'Global preferences'}).click();
   await p.getByRole('heading',{name:'Global notification preferences'}).waitFor();
   await p.getByText('Enable notification configuration',{exact:true}).click();
   await p.getByRole('button',{name:'Add recipient'}).click();
   await p.getByPlaceholder('name@example.com').fill('developer@example.invalid');
   await p.getByPlaceholder('e.g. work-mail').fill('demo-mail');
   await p.locator('.settings-panel').first().screenshot({path:path.join(here,'target','portal-global-notifications.png'),animations:'disabled'});
   await p.getByRole('heading',{name:'Background checker'}).waitFor();
   await p.locator('.startup-panel').screenshot({path:path.join(here,'target','portal-background-checker.png'),animations:'disabled'});
   assert.deepEqual(errors,[]);console.log('Browser interaction PASS: project wizard, actual Rust scan, theme switching');
   await ctx.close();
   if(process.argv.includes('--live-browser')){
    const liveRepo=path.join(temp,'live-fixture');fs.mkdirSync(liveRepo);
    const liveGit=(...args)=>execFileSync('git',['-C',liveRepo,...args],{stdio:'pipe',windowsHide:true});
    liveGit('init','-b','main');liveGit('config','user.name','Fixture');liveGit('config','user.email','fixture@example.invalid');
    const manifest={name:'live-portal-fixture',version:'1.0.0',private:true,dependencies:{'is-number':'6.0.0','is-buffer':'2.0.5'},scripts:{test:"node -e \"if(!require('is-number')(123)) process.exit(1)\""}};
    fs.writeFileSync(path.join(liveRepo,'package.json'),JSON.stringify(manifest,null,2)+'\n');
    const npmCli=[process.env.npm_execpath,path.join(path.dirname(process.execPath),'node_modules','npm','bin','npm-cli.js'),path.resolve(path.dirname(process.execPath),'../lib/node_modules/npm/bin/npm-cli.js')].find(p=>p&&fs.existsSync(p));
    assert(npmCli,'npm cli not found for disposable fixture');
    execFileSync(process.execPath,[npmCli,'install','--package-lock-only','--ignore-scripts','--no-audit','--no-fund','--registry=https://registry.npmjs.org','--fetch-retries=1','--fetch-timeout=30000'],{cwd:liveRepo,timeout:90000,stdio:'pipe',windowsHide:true});
    liveGit('add','.');liveGit('commit','-m','disposable live portal fixture');
    const d=await call({action:'setup_draft',request:{projectId:'live-portal-fixture',name:'Live Fixture',repo:liveRepo,workspace:null,branch:'main',automaticCheck:false,intervalHours:3,publicNpm:true,allowedScopes:[],notifications:null,replace:false},notification_mode:'disabled',notification_settings:null});
    await call({action:'setup_confirm',draft_id:d.draftId,confirmation:'CONFIGURE '+d.draftId.slice(0,12)});
    const liveCtx=await browser.newContext({viewport:{width:1440,height:1050},colorScheme:'dark'});
    const live=await liveCtx.newPage();await live.goto(originUrl);
    await live.getByRole('button',{name:/Live Fixture/}).click();
    await live.getByRole('heading',{name:'Live Fixture.'}).waitFor();
    await live.getByRole('button',{name:'Check updates',exact:true}).click();
    await live.getByText('Dependency report refreshed').waitFor({timeout:120000});
    const row=live.getByRole('row',{name:/is-number/});
    await row.getByRole('checkbox',{name:'Select is-number'}).check();
    await live.getByRole('button',{name:'Review selected'}).click();
    await live.getByRole('heading',{name:'Review selected updates'}).waitFor();
    await live.getByRole('dialog').screenshot({path:path.join(here,'target','portal-approval.png'),animations:'disabled'});
    await live.getByText('Approve only these exact versions',{exact:false}).click();
    await live.getByRole('button',{name:'Approve selected versions'}).click();
    await live.getByRole('heading',{name:'Approved. Prepare changes'}).waitFor();
    await live.getByRole('dialog').screenshot({path:path.join(here,'target','portal-prepare.png'),animations:'disabled'});
    await live.getByText('I authorize trusted project scripts',{exact:false}).click();
    await live.getByRole('button',{name:'Prepare & validate'}).click();
    await live.getByRole('heading',{name:'Compatibility check result'}).waitFor({timeout:180000});
    await live.getByText('Validation: passed',{exact:false}).waitFor();
    await live.getByRole('dialog').screenshot({path:path.join(here,'target','portal-validation.png'),animations:'disabled',mask:[live.getByRole('dialog').locator('input').first()],maskColor:'#334943'});
    const label=live.getByText(/Type APPLY [a-f0-9]{12} to confirm exact local changes/);
    const phrase=(await label.innerText()).match(/APPLY [a-f0-9]{12}/)[0];
    await live.getByRole('textbox',{name:/Type APPLY/}).fill(phrase);
    await live.getByRole('button',{name:'Apply locally',exact:true}).click();
    await live.getByRole('heading',{name:'Changes applied locally'}).waitFor({timeout:30000});
    await live.getByRole('dialog').screenshot({path:path.join(here,'target','portal-applied.png'),animations:'disabled'});
    const updated=JSON.parse(fs.readFileSync(path.join(liveRepo,'package.json'),'utf8'));
    assert.equal(updated.dependencies['is-number'],'7.0.0');
    assert.equal(updated.dependencies['is-buffer'],'2.0.5');
    assert.equal(liveGit('status','--porcelain').toString().trim().split(/\r?\n/).map(x=>x.trim()).sort().join(','),'M package-lock.json,M package.json');
    await live.getByRole('button',{name:'Close',exact:true}).last().click();
    await live.getByText('Dependency report refreshed').waitFor({timeout:120000});
    const working=await call({action:'scan',project_id:'live-portal-fixture',branch:'main'});
    assert.match(working.scanId,/^[a-f0-9]{64}$/);assert.equal(working.stored.report.mode,'working-tree');assert.equal(working.workingTreeDirty,true);
    assert.equal(working.stored.report.rows.find(r=>r.name==='is-number').locked,'7.0.0');
    assert.equal(working.stored.report.rows.find(r=>r.name==='is-number').actionable,false);
    console.log('Live browser approval/prepare/validate/apply PASS: only selected dependency updated; working-tree report read-only');
    await liveCtx.close();
   }

  } finally {await browser.close();}
 }

}finally{
 if(server&&!server.killed){server.kill();await new Promise(resolve=>{if(server.exitCode!==null||server.signalCode!==null)return resolve();server.once('exit',resolve);setTimeout(resolve,1500)})}
 const real=fs.realpathSync(temp),base=fs.realpathSync(os.tmpdir());
 assert.equal(path.dirname(real),base);assert(path.basename(real).startsWith('branchmint-portal-smoke-'));
 fs.rmSync(real,{recursive:true,force:true,maxRetries:4,retryDelay:300});
}
