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
 console.log('Portal HTTP smoke PASS: real Rust, origin/token, setup, exact branch, report, non-actionable approval rejection');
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
