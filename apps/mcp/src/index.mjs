#!/usr/bin/env node
import fs from 'node:fs';
import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StdioServerTransport } from '@modelcontextprotocol/sdk/server/stdio.js';
import { z } from 'zod';
import { VERSION,Store,listBranches,scanRepo,makePlan,scanPage,ProjectRegistry,selectProject,verifyProjectBinding } from '../../../packages/core/src/index.mjs';
import {inspectImpact,compatibilityContext,createRepairCandidate,repairDiff} from '../../../packages/runner/src/index.mjs';
// Owner configuration, never tool-supplied repository paths, controls access.
const split=value=>[...new Set((value||'').split(',').map(x=>x.trim()).filter(Boolean))];
const repo=process.env.BRANCHMINT_REPO,projectIds=split(process.env.BRANCHMINT_PROJECT_IDS);
if((!repo&&!projectIds.length)||(repo&&projectIds.length)){
 console.error('Configure exactly one of BRANCHMINT_REPO or BRANCHMINT_PROJECT_IDS.');process.exit(1);
}
const store=new Store(process.env.BRANCHMINT_STATE_DIR);
const projects=projectIds.length?new ProjectRegistry(store):null;
const root=repo?fs.realpathSync.native(repo):null;
if(root&&listBranches(root).repo!==root){console.error('BRANCHMINT_REPO must be the repository root.');process.exit(1)}
const publicLookup=process.env.BRANCHMINT_PUBLIC_NPM==='1';
const allowedScopes=split(process.env.BRANCHMINT_PUBLIC_SCOPES);
const restrictedBranches=split(process.env.BRANCHMINT_BRANCHES);
const projectId=z.string().regex(/^[a-z0-9][a-z0-9-]{0,63}$/).optional();
function allowedProject(id){
 if(!projects||!id||!projectIds.includes(id))throw new Error('Choose an explicitly authorized project ID.');
 const profile=projects.get(id);
 if(listBranches(profile.repo).repo!==profile.repo)throw new Error('Saved repository root changed.');
 return profile;
}
function selection(id,branch){
 if(projects){
  const profile=allowedProject(id),selected=selectProject(profile,branch);
  if(restrictedBranches.length&&!restrictedBranches.includes(selected.branch))throw new Error('Branch is outside the host-configured allowlist.');
  return {...selected,publicLookup:publicLookup&&selected.publicLookup,allowedScopes:selected.allowedScopes.filter(s=>allowedScopes.includes(s))};
 }
 if(id)throw new Error('This host uses a single repository; project ID is not authorized.');
 if(!branch)throw new Error('Choose an exact local branch.');
 if(restrictedBranches.length&&!restrictedBranches.includes(branch))throw new Error('Branch is outside the user-configured allowlist.');
 return {repo:root,branch,publicLookup,allowedScopes};
}
const server=new McpServer({name:'branchmint',version:VERSION});
const response=obj=>({content:[{type:'text',text:JSON.stringify(obj)}]});
const wrap=fn=>async args=>{try{return response(await fn(args))}catch(e){return {isError:true,content:[{type:'text',text:e.message}]}}};
const readOnly={readOnlyHint:true,destructiveHint:false,idempotentHint:true,openWorldHint:false};
function safeReport(report,id){
 const selected=selection(id,report.scope.branch);
 if(report.scope.repo!==selected.repo||(projects?report.project?.id!==id:!!report.project))throw new Error('Artifact is from an unauthorized project or repository.');
 verifyProjectBinding(store,report);
 if((report.registry==='public-npm'&&!selected.publicLookup)||report.allowedScopes.some(s=>!selected.allowedScopes.includes(s)))throw new Error('Artifact is outside current host registry permissions; rescan.');
 return report;
}
if(projects)server.registerTool('list_projects',{
 description:'List only owner-allowlisted local project IDs, paths and authorized branches. Notification recipients and settings are not exposed.',
 inputSchema:{},annotations:readOnly
},wrap(()=>projectIds.map(id=>{
 const p=allowedProject(id);
 return {id:p.id,name:p.name,repo:p.repo,defaultBranch:p.defaultBranch,branches:p.branches.filter(b=>!restrictedBranches.length||restrictedBranches.includes(b)),publicLookup:publicLookup&&p.publicNpm};
})));
server.registerTool('list_local_branches',{
 description:'List local branches of the explicitly authorized project. Provide projectId in multi-project mode. Does not modify the repository.',
 inputSchema:{projectId},annotations:readOnly
},wrap(({projectId:id})=>{
 if(projects){const p=allowedProject(id),l=listBranches(p.repo);return {...l,projectId:p.id,branches:l.branches.filter(b=>p.branches.includes(b)&&(!restrictedBranches.length||restrictedBranches.includes(b)))}}
 if(id)throw new Error('Project ID not authorized in single-repository mode.');
 const l=listBranches(root);return {...l,branches:l.branches.filter(b=>!restrictedBranches.length||restrictedBranches.includes(b))};
}));
server.registerTool('scan_dependencies',{
 description:'Read dependencies for one authorized local project and branch. In multi-project mode select projectId, with default branch if omitted. Public lookup requires both host and project authorization; scoped names require allowlists. No repository edits.',
 inputSchema:{projectId,branch:z.string().min(1).max(240).optional(),workingTree:z.boolean().optional(),limit:z.number().int().min(1).max(200).optional()},annotations:{...readOnly,openWorldHint:publicLookup}
},wrap(async ({projectId:id,branch,workingTree=false,limit=50})=>{
 const selected=selection(id,branch),report=await scanRepo({...selected,workingTree});store.put('scans',report);return scanPage(report,0,limit);
}));
server.registerTool('get_scan_page',{
 description:'Read another page of a saved scan for this authorized project. Use the original projectId in multi-project mode.',
 inputSchema:{projectId,scanId:z.string().regex(/^[a-f0-9]{64}$/),offset:z.number().int().min(0).max(1000).optional(),limit:z.number().int().min(1).max(200).optional()},annotations:readOnly
},wrap(({projectId:id,scanId,offset=0,limit=50})=>scanPage(safeReport(store.get('scans',scanId),id),offset,limit)));
server.registerTool('create_update_plan',{
 description:'Save an exact dependency-version plan for chosen actionable rows. In multi-project mode provide the original projectId. Cannot approve, install, apply or push.',
 inputSchema:{projectId,scanId:z.string().regex(/^[a-f0-9]{64}$/),selections:z.array(z.object({id:z.string().min(1).max(500),target:z.string().min(1).max(100).optional()})).min(1).max(100)},annotations:{readOnlyHint:false,destructiveHint:false,idempotentHint:false,openWorldHint:false}
},wrap(({projectId:id,scanId,selections})=>{
 const report=safeReport(store.get('scans',scanId),id),plan=makePlan(report,selections);store.put('plans',plan);
 return {plan,approval:'Ask the user to run the trusted interactive CLI approve command; this MCP tool cannot approve or execute.'};
}));
server.registerTool('inspect_update_impact',{
 description:'Inspect direct source usage paths for each package in an exact authorized update plan. No source text or changes; compare official migration guidance in the coding host.',
 inputSchema:{projectId,planId:z.string().regex(/^[a-f0-9]{64}$/)},annotations:readOnly
},wrap(({projectId:id,planId})=>inspectImpact(safeReport(store.get('plans',planId),id))));
server.registerTool('get_compatibility_context',{
 description:'Read bounded impact paths/hashes and failed check names for an authorized prepared run. No raw source or diagnostic text, no edits.',
 inputSchema:{projectId,runId:z.string().regex(/^[a-f0-9]{64}$/)},annotations:readOnly
},wrap(({projectId:id,runId})=>{const run=store.get('runs',runId);safeReport(store.get('plans',run.planId),id);return compatibilityContext(store,runId)}));
server.registerTool('create_repair_candidate',{
 description:'Save a minimal source candidate for exact approved package migration after a failed updated check. No repository edit, validation execution, approval, apply or push. User must review and validate via interactive CLI.',
 inputSchema:{projectId,runId:z.string().regex(/^[a-f0-9]{64}$/),edits:z.array(z.strictObject({path:z.string().min(1).max(500),package:z.string().min(1).max(214),beforeHash:z.string().regex(/^[a-f0-9]{64}$/),replacement:z.string().min(1).max(131072),reason:z.string().min(1).max(400)})).min(1).max(5)},
 annotations:{readOnlyHint:false,destructiveHint:false,idempotentHint:false,openWorldHint:false}
},wrap(({projectId:id,runId,edits})=>{const run=store.get('runs',runId);safeReport(store.get('plans',run.planId),id);const candidate=createRepairCandidate(store,runId,edits);return {candidateId:candidate.id,preview:repairDiff(store,candidate.id),approval:'Ask user to review exact diff and run interactive repair-validate; no repository edits made.'}}));
await server.connect(new StdioServerTransport());
