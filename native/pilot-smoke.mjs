/** Run an actual native package, not a source checkout. No real repos or network. */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import {spawn,execFileSync} from 'node:child_process';
import {Client} from '@modelcontextprotocol/sdk/client/index.js';
import {StdioClientTransport} from '@modelcontextprotocol/sdk/client/stdio.js';
import crypto from 'node:crypto';
const desktop=process.argv[3]?fs.realpathSync(process.argv[3]):null;
const pkg=fs.realpathSync(process.argv[2]),platform=process.platform==='win32'?'windows':process.platform==='darwin'?'macos':'linux';
const name='branchmint-'+platform+'-'+process.arch+(process.platform==='win32'?'.exe':'');
const binary=path.join(pkg,'bin',name),assets=path.join(desktop??pkg,'apps','portal','dist');
const portalBinary=desktop?path.join(desktop,'server','branchmint'+(platform==='windows'?'.exe':'')):binary;
assert.equal(crypto.createHash('sha256').update(fs.readFileSync(binary)).digest('hex'),fs.readFileSync(binary+'.sha256','utf8').trim());
const version=JSON.parse(fs.readFileSync(path.join(pkg,'.claude-plugin','plugin.json'),'utf8')).version;
const localCatalog=JSON.parse(fs.readFileSync(path.join(pkg,'.claude-plugin','marketplace.json'),'utf8'));
assert.equal(localCatalog.name,'codesmith');
assert.deepEqual(localCatalog.plugins,[{name:'branchmint',source:'./',description:'Local-first branch-aware dependency maintenance',version}]);

assert.equal(execFileSync(binary,['--version'],{encoding:'utf8',windowsHide:true}).trim(),'BranchMint '+version);
for(const legal of ['LICENSE','THIRD-PARTY-NOTICES.md']){assert(fs.statSync(path.join(pkg,legal)).size>0);if(desktop)assert.deepEqual(fs.readFileSync(path.join(desktop,legal)),fs.readFileSync(path.join(pkg,legal)));}
const codexManifest=JSON.parse(fs.readFileSync(path.join(pkg,'.codex-plugin','plugin.json'),'utf8'));
for(const ref of [codexManifest.interface.logo,codexManifest.interface.composerIcon]){
 assert.equal(ref,'./assets/branchmint-logo.svg');
 const target=fs.realpathSync(path.join(pkg,ref));assert.equal(path.dirname(target),path.join(pkg,'assets'));
 assert(fs.readFileSync(target,'utf8').startsWith('<svg'));
}
if(desktop){const m=JSON.parse(fs.readFileSync(path.join(desktop,'manifest.json'),'utf8'));assert.equal(m.icon,'icon.png');assert.deepEqual(fs.readFileSync(path.join(desktop,m.icon)),fs.readFileSync(path.join(pkg,'assets','branchmint-logo.png')));}
const installedManifest=JSON.parse(fs.readFileSync(path.join(pkg,'mcp.json'),'utf8'));assert.equal(installedManifest.mcpServers.branchmint.command,'./bin/'+name);assert.deepEqual(installedManifest.mcpServers.branchmint.args,['host-mcp']);
const temp=fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),'branchmint-pilot-smoke-'));
const repo=path.join(temp,'repo'),localApp=path.join(temp,'local-appdata'),home=path.join(temp,'home'),xdg=path.join(temp,'xdg'),outside=path.join(temp,'outside');
const defaultParent=platform==='windows'?path.join(localApp,'CodeSmith','BranchMint'):platform==='macos'?path.join(home,'Library','Application Support','CodeSmith','BranchMint'):path.join(xdg,'branchmint');
const state=path.join(defaultParent,'native-state');
let server,client,hostClient;
const git=(...a)=>execFileSync('git',['-C',repo,...a],{stdio:'pipe',windowsHide:true});
try{
 fs.mkdirSync(path.dirname(state),{recursive:true});fs.mkdirSync(repo);fs.mkdirSync(outside);git('init','-b','main');git('config','user.name','Fixture');git('config','user.email','fixture@example.invalid');
 const manifest={name:'fixture',private:true,version:'1.0.0',dependencies:{'is-number':'6.0.0'}};
 const lock={name:'fixture',version:'1.0.0',lockfileVersion:3,packages:{'':{name:'fixture',version:'1.0.0',dependencies:manifest.dependencies},'node_modules/is-number':{version:'6.0.0',resolved:'https://registry.npmjs.org/is-number/-/is-number-6.0.0.tgz',integrity:'sha512-'+Buffer.alloc(64).toString('base64')}}};
 fs.writeFileSync(path.join(repo,'package.json'),JSON.stringify(manifest));fs.writeFileSync(path.join(repo,'package-lock.json'),JSON.stringify(lock));git('add','.');git('commit','-m','fixture');git('branch','testing');
 server=spawn(portalBinary,['portal',state,assets],{cwd:repo,windowsHide:true,stdio:['ignore','pipe','pipe']});
 const url=await new Promise((resolve,reject)=>{let s='';const timer=setTimeout(()=>reject(Error('Packaged portal did not start')),15000);server.stdout.on('data',b=>{s+=b.toString();const m=s.match(/http:\/\/127\.0\.0\.1:\d+\/#([a-f0-9]{64})/);if(m){clearTimeout(timer);resolve(new URL(m[0]))}});server.once('error',e=>{clearTimeout(timer);reject(e)});server.once('exit',c=>{clearTimeout(timer);reject(Error('Packaged portal exited '+c))})});
 assert((await (await fetch(url.origin+'/')).text()).includes('BranchMint'));
 const call=async body=>{const r=await fetch(url.origin+'/api/action',{method:'POST',headers:{'Content-Type':'application/json','Origin':url.origin,'Authorization':'Bearer '+url.hash.slice(1)},body:JSON.stringify(body)});const json=await r.json();assert.equal(r.status,200,JSON.stringify(json));return json.data};
 assert.deepEqual(await call({action:'projects'}),[]);
 const d=await call({action:'setup_draft',request:{projectId:'pilot-fixture',name:'Pilot Fixture',repo,workspace:null,branch:'testing',automaticCheck:false,intervalHours:3,publicNpm:false,allowedScopes:[],notifications:null,replace:false},notification_mode:'disabled',notification_settings:null});
 assert.equal((await call({action:'setup_review',draft_id:d.draftId})).draft.inspection.selectedBranch,'testing');
 await call({action:'setup_confirm',draft_id:d.draftId,confirmation:'CONFIGURE '+d.draftId.slice(0,12)});
 const scan=await call({action:'scan',project_id:'pilot-fixture',branch:'testing'});
 assert.equal(scan.stored.report.scope.branch,'testing');assert.equal(scan.stored.report.rows.length,1);
 assert.equal((await call({action:'history',project_id:'pilot-fixture',branch:'testing'})).entries.length,1);
 assert.deepEqual(await call({action:'connection_status',project_id:'pilot-fixture'}),[]);
 client=new Client({name:'branchmint-private-pilot',version:'1.0.0'});
 let command=binary,args=['mcp',state,'--workspace',repo,'--project','pilot-fixture'],env;
 if(desktop){
  const m=JSON.parse(fs.readFileSync(path.join(desktop,'manifest.json'),'utf8'));
  const replacements={'__dirname':desktop,'user_config.repo_path':repo,'user_config.project_id':'pilot-fixture'};
  const substitute=s=>s.replace(/\$\{([^}]+)\}/g,(_,key)=>{assert(key in replacements);return replacements[key]});
  command=substitute(m.server.mcp_config.command);args=m.server.mcp_config.args.map(substitute);
  assert.equal(crypto.createHash('sha256').update(fs.readFileSync(command)).digest('hex'),fs.readFileSync(command+'.sha256','utf8').trim());
  env={LOCALAPPDATA:localApp,HOME:home,XDG_STATE_HOME:xdg};
 }
 await client.connect(new StdioClientTransport({command,args,env,cwd:repo,stderr:'pipe'}));
 const tools=(await client.listTools()).tools.map(x=>x.name);
 assert.equal(tools.length,13);assert(tools.includes('open_branchmint'));assert(tools.includes('get_check_history'));assert(!tools.some(x=>/apply|approve|send/.test(x)));
 const h=await client.callTool({name:'get_check_history',arguments:{projectId:'pilot-fixture',branch:'testing'}});
 assert(!h.isError);assert.equal(JSON.parse(h.content[0].text).entries.length,1);
 const blocked=await client.callTool({name:'inspect_workspace',arguments:{repo:outside}});assert(blocked.isError);
 // Test the package's actual host launcher and no-restart adoption of a locally confirmed project.
 hostClient=new Client({name:'branchmint-easy-onboarding',version:'1.0.0'});
 await hostClient.connect(new StdioClientTransport({command:binary,args:['host-mcp'],env:{LOCALAPPDATA:localApp,HOME:home,XDG_STATE_HOME:xdg,CLAUDE_PROJECT_DIR:repo},cwd:repo,stderr:'pipe'}));
 const hostTools=(await hostClient.listTools()).tools.map(x=>x.name);
 assert(hostTools.includes('open_branchmint'));
 const listed=await hostClient.callTool({name:'list_projects',arguments:{}});
 assert(!listed.isError);assert.equal(JSON.parse(listed.content[0].text).projects[0].id,'pilot-fixture');
 const drafted=await hostClient.callTool({name:'draft_project_setup',arguments:{projectId:'chat-fixture',name:'Chat Fixture',repo,branch:'main',automaticCheck:false,intervalHours:24,publicNpm:false,allowedScopes:[],replace:false,notificationMode:'disabled'}});
 assert(!drafted.isError);const draftId=JSON.parse(drafted.content[0].text).draftId;
 const pre=await hostClient.callTool({name:'list_projects',arguments:{}});
 assert.equal(JSON.parse(pre.content[0].text).projects.length,1);
 assert.equal((await call({action:'setup_review',draft_id:draftId})).draft.inspection.selectedBranch,'main');
 await call({action:'setup_confirm',draft_id:draftId,confirmation:'CONFIGURE '+draftId.slice(0,12)});
 const post=await hostClient.callTool({name:'list_projects',arguments:{}});
 assert(JSON.parse(post.content[0].text).projects.some(p=>p.id==='chat-fixture'));
 const denied=await hostClient.callTool({name:'inspect_workspace',arguments:{repo:outside}});assert(denied.isError);

 assert.equal(git('branch','--show-current').toString().trim(),'main');assert.equal(git('status','--porcelain').toString().trim(),'');
 console.log('Packaged native executable checksum/version, real HTTP portal, exact branch, persisted history, SDK 13 tools and scope rejection PASS'+(desktop?' (resolved Desktop manifest launch with shared default state)':''));
}finally{
 if(hostClient)await hostClient.close();
 if(client)await client.close();
 if(server&&!server.killed){server.kill();await new Promise(resolve=>{if(server.exitCode!==null||server.signalCode!==null)return resolve();server.once('exit',resolve);setTimeout(resolve,1500)})}
 const real=fs.realpathSync(temp),base=fs.realpathSync(os.tmpdir());
 assert.equal(path.dirname(real),base);assert(path.basename(real).startsWith('branchmint-pilot-smoke-'));fs.rmSync(real,{recursive:true,force:true,maxRetries:4,retryDelay:300});
}
