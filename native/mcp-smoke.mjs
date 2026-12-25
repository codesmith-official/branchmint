// Exercise the native stdio server with the existing official JS client.
import assert from 'node:assert/strict';
import {Client} from '@modelcontextprotocol/sdk/client/index.js';
import {StdioClientTransport} from '@modelcontextprotocol/sdk/client/stdio.js';
const [binary,state,repo,outside]=process.argv.slice(2);
const transport=new StdioClientTransport({command:binary,args:['mcp',state,'--workspace',repo,'--project','fixture'],env:process.env,stderr:'pipe'});
const client=new Client({name:'native-parity',version:'1.0.0'});
try {
 await client.connect(transport);
 const tools=(await client.listTools()).tools.map(x=>x.name).sort();
 assert.deepEqual(tools,['create_repair_candidate','create_update_plan','draft_project_setup','get_check_history','get_compatibility_context','get_latest_report','get_scan_page','inspect_update_impact','inspect_workspace','list_local_branches','list_projects','open_branchmint','scan_dependencies']);
 async function call(name,args,error=false) {
   const res=await client.callTool({name,arguments:args});
   assert.equal(Boolean(res.isError),error,JSON.stringify(res));
   return error?res:JSON.parse(res.content[0].text);
 }
 const projects=await call('list_projects',{});
 assert.equal(projects.projects.length,1);
 assert.deepEqual(projects.projects[0].branches,['feature']);
 assert.equal((await call('inspect_workspace',{})).selectedBranch,'main');
 assert.equal((await call('inspect_workspace',{branch:'testing'})).status,'branch_not_found');
 await call('inspect_workspace',{repo:outside},true);
 assert.equal((await call('get_latest_report',{projectId:'fixture'})).status,'no_cached_report');
 await call('scan_dependencies',{projectId:'fixture',branch:'main'},true);
 await call('scan_dependencies',{projectId:'unknown'},true);
 const scan=await call('scan_dependencies',{projectId:'fixture',limit:1});
 assert.equal(scan.branch,'feature');
 assert.equal(scan.complete,false);
 assert.equal(scan.rows.length,1);
 assert.equal(scan.group,'root-node');
 assert.equal(scan.summary.total,2);
 assert.equal(scan.overallSummary.total,9);
 assert.deepEqual(scan.groups.map(g=>g.id).sort(),['root-node','composer:.','nested-node:frontend','nested-node:yarn','nested-node:bun','nested-node:pnpm','nuget:dotnet/App.csproj'].sort());
 assert.ok(scan.groups.filter(g=>g.id!=='root-node').every(g=>g.reportOnly));
 const php=await call('get_scan_page',{scanId:scan.scanId,group:'composer:.',offset:0,limit:1});
 assert.equal(php.rows[0].name,'laravel/framework');
 assert.equal(php.rows[0].locked,'v11.1.0');
 assert.equal(php.rows[0].latest,null);
 assert.equal(php.rows[0].actionable,false);
 assert.equal(php.groupComplete,false);
 const nested=await call('get_scan_page',{scanId:scan.scanId,group:'nested-node:frontend',offset:0,limit:1});
 assert.equal(nested.rows[0].locked,'6.0.0');
 assert.equal(nested.rows[0].actionable,false);
 assert.equal(nested.groupComplete,false);
 const dot=await call('get_scan_page',{scanId:scan.scanId,group:'nuget:dotnet/App.csproj',offset:0,limit:1});
  assert.equal(dot.rows[0].locked,'1.0.0');
  assert.equal(dot.rows[0].actionable,false);
  assert.equal(dot.rows[0].latest,null);
  for(const manager of ['yarn','bun','pnpm']){
    const page=await call('get_scan_page',{scanId:scan.scanId,group:`nested-node:${manager}`,offset:0,limit:1});
    assert.equal(page.rows[0].locked,'6.0.0');
    assert.equal(page.rows[0].actionable,false);
    assert.equal(page.rows[0].latest,null);
  }
 await call('get_scan_page',{scanId:scan.scanId,group:'unknown'},true);
 await call('create_update_plan',{scanId:scan.scanId,selections:[{id:php.rows[0].id,target:'v12.0.0'}]},true);
 await call('create_update_plan',{scanId:scan.scanId,selections:[{id:nested.rows[0].id,target:'7.0.0'}]},true);
 await call('create_update_plan',{scanId:scan.scanId,selections:[{id:dot.rows[0].id,target:'1.1.0'}]},true);
 const next=await call('get_scan_page',{scanId:scan.scanId,offset:1,limit:1});
 assert.equal(next.rows.length,1);
 assert.equal(next.nextOffset,null);
 const cached=await call('get_latest_report',{projectId:'fixture',branch:'feature'});
 assert.equal(cached.scanId,scan.scanId);
 const history=await call('get_check_history',{projectId:'fixture',branch:'feature'});
 assert.equal(history.entries.length,1);assert.equal(history.entries[0].scanId,scan.scanId);assert.equal(history.entries[0].status,'incomplete');assert.equal(history.entries[0].source,'chat');
 await call('get_check_history',{projectId:'fixture',branch:'main'},true);
 await call('create_update_plan',{scanId:scan.scanId,selections:[{id:scan.rows[0].id,target:'7.0.0'}]},true);
 const draft=await call('draft_project_setup',{projectId:'new-fixture',name:'New fixture',branch:'feature',automaticCheck:false,intervalHours:3,publicNpm:false});
 assert.equal(draft.requiresLocalConfirmation,true);
 assert.equal(draft.inspection.selectedBranch,'feature');
 const custom=await call('draft_project_setup',{projectId:'notifications-fixture',name:'Notification fixture',branch:'feature',automaticCheck:false,intervalHours:3,publicNpm:false,notificationMode:'custom',notificationSettings:{enabled:true,recipients:[{channel:'email',destination:'fixture@example.invalid',role:'developer',connectionRef:'fixture'}],frequency:'on_change',managerDigest:'none',events:{updates:true,applied:true,failures:false}}});
 assert.equal(custom.requiresLocalConfirmation,true);
 assert.equal((await call('list_projects',{})).projects.length,1);
 console.log('Native MCP SDK stdio scope/pagination/setup/plan gates PASS');
} finally { await client.close(); }
