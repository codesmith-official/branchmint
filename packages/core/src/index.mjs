import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { execFileSync } from 'node:child_process';
import semver from 'semver';
import {validateArtifact,validateSelections} from './contracts.mjs';
import {PUBLIC,WRITABLE_CATEGORIES,isPackage,indexRegistryEvidence,isPublicLockEntry} from './registry-policy.mjs';
export {PUBLIC,isPackage,isPublicLockEntry,indexRegistryEvidence,WRITABLE_CATEGORIES} from './registry-policy.mjs';
import {LIMIT,canonical,hash,idFor,json,readSmall,Store,signature} from './artifact-store.mjs';
import {verifyProjectBinding} from './project-registry.mjs';
export {ProjectRegistry,displayProject,selectProject,verifyProjectBinding} from './project-registry.mjs';
export {NotificationDefaults,parseNotificationSettings,noProjectNotifications} from './notification-settings.mjs';
export {NotificationOutbox} from './notification-outbox.mjs';
export {NotificationDelivery} from './notification-delivery.mjs';
export {createHttpTransport,supportsHttpChannel,providerEndpoint} from './notification-http.mjs';
export {WindowsConnectionVault} from './windows-connection-vault.mjs';
export {AutoDeliveryPolicy,workerTick} from './auto-delivery.mjs';
export {startupPlan,manageStartup} from './windows-startup.mjs';
export {unixStartupPlan,manageUnixStartup} from './unix-startup.mjs';
export {NativeConnectionVault,createConnectionVault} from './native-connection-vault.mjs';
export {createSmtpTransport,smtpConnection,smtpOptions} from './notification-smtp.mjs';
export {resolvePublicIpv4,publicIpv4,pinnedOptions} from './public-network.mjs';
export {LocalScheduler,parseScanInterval} from './local-scheduler.mjs';
export {renderChannelPreview} from './notification-preview.mjs';
export {LIMIT,canonical,hash,idFor,json,readSmall,assertRealDirectory,Store,signature} from './artifact-store.mjs';
export {validateArtifact,validateSelections,scanPage} from './contracts.mjs';
export const VERSION='0.1.0-alpha.11';
export const DIRECT=['dependencies','devDependencies','optionalDependencies','peerDependencies'];
export const own=(o,k)=>o!=null&&Object.hasOwn(o,k)?o[k]:undefined;
export const fail=(message)=>{throw new Error(message)};
export const now=()=>new Date().toISOString();
function safeEnv(){const e={...process.env};for(const k of Object.keys(e))if(/^GIT_/i.test(k)||k==='NODE_OPTIONS')delete e[k];return e}
export function git(cwd,args,{binary=false,optional=false,maxBuffer=LIMIT}={}){
 try{return execFileSync('git',['-C',cwd,'-c','core.fsmonitor=false','-c','core.untrackedCache=false',...args],{encoding:binary?null:'utf8',maxBuffer,timeout:30000,env:safeEnv(),stdio:['ignore','pipe','pipe']})}
 catch(e){if(optional)return null;fail('Git '+args[0]+' failed: '+String(e.stderr||e.message).slice(0,600))}
}
function parseBranch(branch){if(typeof branch!=='string'||branch.length>240||branch.startsWith('-')||branch.startsWith('refs/')||branch.includes('\0')||!branch)fail('Choose an exact local branch name.');return branch}
export function repoScope(repo,branch){
 if(typeof repo!=='string'||!repo)fail('--repo required');const real=fs.realpathSync.native(repo);
 const root=fs.realpathSync.native(git(real,['rev-parse','--show-toplevel']).trim());
 if(real!==root)fail('Choose the repository root: '+root);
 parseBranch(branch);git(root,['check-ref-format','refs/heads/'+branch]);const ref='refs/heads/'+branch;
 const commit=git(root,['rev-parse','--verify','--end-of-options',ref+'^{commit}']).trim();
 if(!/^[a-f0-9]{40,64}$/.test(commit))fail('Invalid resolved commit');
 const checkedOut=git(root,['symbolic-ref','--quiet','--short','HEAD'],{optional:true})?.trim()||null;
 const dirty=!!git(root,['status','--porcelain','--untracked-files=normal']).trim();
 const remote=git(root,['config','--get','branch.'+branch+'.remote'],{optional:true})?.trim()||null;
 return {repo:root,branch,ref,commit,checkedOut,dirty,upstreamRemote:remote};
}
// For availability notifications, local committed branch state must still be current.
// A dirty checkout of the selected branch (including linked worktrees) may already
// have a local dependency update; do not generate a stale notification.
export function notificationSnapshotFresh(expected){
 try{
  const scope=repoScope(expected.repo,expected.branch);if(scope.commit!==expected.commit)return false;
  const raw=git(scope.repo,['worktree','list','--porcelain','-z']),selected=[];let worktree=null;
  for(const field of raw.split('\0')){if(field.startsWith('worktree '))worktree=field.slice(9);else if(field==='branch '+scope.ref){if(!worktree)return false;selected.push(worktree)}else if(!field)worktree=null}
  if(scope.checkedOut===scope.branch&&!selected.length)return false;
  return selected.every(dir=>{const active=repoScope(dir,expected.branch);return active.checkedOut===expected.branch&&active.commit===expected.commit&&!active.dirty&&fs.realpathSync.native(git(active.repo,['rev-parse','--path-format=absolute','--git-common-dir']).trim())===fs.realpathSync.native(git(scope.repo,['rev-parse','--path-format=absolute','--git-common-dir']).trim())});
 }catch{return false}
}
export function listBranches(repo){const root=fs.realpathSync.native(git(fs.realpathSync.native(repo),['rev-parse','--show-toplevel']).trim());return {repo:root,branches:git(root,['for-each-ref','--format=%(refname:lstrip=2)','refs/heads/']).trim().split(/\r?\n/).filter(Boolean),checkedOut:git(root,['symbolic-ref','--quiet','--short','HEAD'],{optional:true})?.trim()||null}}
function blob(scope,name){const spec=scope.commit+':'+name;const type=git(scope.repo,['cat-file','-t',spec],{optional:true})?.trim();if(type!=='blob')return null;const size=Number(git(scope.repo,['cat-file','-s',spec]).trim());if(!Number.isSafeInteger(size)||size>LIMIT)fail('Oversized Git file: '+name);return git(scope.repo,['cat-file','blob',spec],{binary:true})}
function workingFile(scope,name){const f=path.join(scope.repo,name);try{return readSmall(f)}catch(e){if(e.code==='ENOENT')return null;throw e}}
function hasSnapshotPath(scope,name,workingTree){
 if(!workingTree)return !!git(scope.repo,['cat-file','-t',scope.commit+':'+name],{optional:true});
 try{fs.lstatSync(path.join(scope.repo,name));return true}catch(e){if(e.code==='ENOENT')return false;throw e}
}
function manifestContext(scope,workingTree=false){
 if(workingTree&&scope.checkedOut!==scope.branch)fail('Working-tree mode is only available for the currently checked-out branch.');
 const getter=name=>workingTree?workingFile(scope,name):blob(scope,name);
 const manifestRaw=getter('package.json');if(!manifestRaw)fail('No root package.json found on selected snapshot.');
 const lockRaw=getter('package-lock.json'),shrinkwrap=getter('npm-shrinkwrap.json'),yarn=getter('yarn.lock'),pnpm=getter('pnpm-lock.yaml'),bun=getter('bun.lock')||getter('bun.lockb'),npmrc=hasSnapshotPath(scope,'.npmrc',workingTree);
 const manifest=json(manifestRaw,'package.json'),lock=lockRaw?json(lockRaw,'package-lock.json'):null;
 const explicit=typeof manifest.packageManager==='string'?manifest.packageManager.split('@')[0]:null;
 const ecosystem=shrinkwrap?'npm-shrinkwrap':pnpm?'pnpm':yarn?'yarn':bun?'bun':explicit||'npm';
 const warnings=[];
 if(!lock)warnings.push('No committed npm lockfile; resolved versions cannot be inferred.');
 if(lock&&![2,3].includes(lock.lockfileVersion))warnings.push('Only npm lockfile v2/v3 supported for preparing changes.');
 if(manifest.workspaces)warnings.push('Monorepo/workspaces: root scan only; preparing upgrades disabled.');
 if(npmrc)warnings.push('Project .npmrc detected; public network lookup and prepare are disabled to protect registry configuration.');
 if(ecosystem!=='npm')warnings.push('Detected '+ecosystem+'; the JavaScript reference prepares npm lockfile v2/v3 only. Check the native local portal for eligible manager upgrades.');
 if(shrinkwrap||yarn||pnpm||bun)warnings.push('Conflicting/unsupported package manager lock detected; prepare disabled.');
 if(scope.dirty&&!workingTree)warnings.push('Current working tree has changes. This scan reads the selected committed branch, not unsaved files.');
 if(workingTree)warnings.push('Working-tree scan: read-only, no approval/prepare until changes are committed.');
 return {manifest,lock,manifestRaw,lockRaw,ecosystem,warnings,workspaces:!!manifest.workspaces,customConfig:!!npmrc,extraLock:!!(shrinkwrap||yarn||pnpm||bun),sourceDigests:{manifest:hash(manifestRaw),lock:lockRaw?hash(lockRaw):null},registryIndex:indexRegistryEvidence(lock),publicTree:!!lock?.packages&&Object.entries(lock.packages).every(([key,meta])=>!key||(isPublicLockEntry(key,meta)&&!!safeVersion(own(meta,'version'))))};
}
export function depsObject(m,kind){const d=own(m,kind);return d&&typeof d==='object'&&!Array.isArray(d)?d:{}}
export function framework(m){const names=new Set(DIRECT.flatMap(k=>Object.keys(depsObject(m,k))));return names.has('next')?'Next.js':names.has('react')?'React':names.has('vue')?'Vue':names.has('@angular/core')?'Angular':names.has('svelte')?'Svelte':names.has('express')?'Express':'Node.js/npm'}
export function safeVersion(v){return typeof v==='string'&&v.length<=100&&semver.valid(v)?v:null}
export function stable(v){return safeVersion(v)&&!semver.prerelease(v)}
export function cleanRange(v){return typeof v==='string'&&v.length<=160?semver.validRange(v):null}
export function rootLocked(lock,name){const entry=own(lock?.packages,'node_modules/'+name);return safeVersion(own(entry,'version'))}
function validDependencyShape(m,k){const d=own(m,k);return d===undefined||!!d&&typeof d==='object'&&!Array.isArray(d)&&Object.entries(d).every(([name,spec])=>isPackage(name)&&typeof spec==='string')}
export function lockMatches(m,lock){
 const root=own(lock?.packages,'');if(!root||typeof root!=='object'||Array.isArray(root))return false;
 return DIRECT.every(k=>validDependencyShape(m,k)&&validDependencyShape(root,k)&&canonical(depsObject(m,k))===canonical(depsObject(root,k)));
}
export function overrideEntries(obj,prefix=[],out=[],depth=0){
 if(depth>12||out.length>500)fail('Override tree exceeds safety limits; no partial approval allowed.');
 if(obj===undefined)return out;
 if(!obj||typeof obj!=='object'||Array.isArray(obj))fail('Malformed overrides object.');
 for(const [key,value] of Object.entries(obj)){
  if(typeof value==='string'){const parent=prefix.at(-1);const effective=key==='.'?parent:key;const name=effective?.replace(/(?<=.)@[^@]*$/,'')||null;out.push({id:'override:'+JSON.stringify([...prefix,key]),category:'overrides',name,declared:value,overridePath:[...prefix,key]});}
  else if(value&&typeof value==='object'&&!Array.isArray(value))overrideEntries(value,[...prefix,key],out,depth+1);
  else fail('Malformed override value.');
  if(out.length>500)fail('Override tree exceeds safety limits; no partial approval allowed.');
 }return out
}
function lockedOccurrences(lock,name){if(!isPackage(name))return [];const v=new Set();for(const [key,meta] of Object.entries(lock?.packages||{}))if(key==='node_modules/'+name||key.endsWith('/node_modules/'+name)){const s=safeVersion(own(meta,'version'));if(s)v.add(s)}return [...v].sort(semver.compare)}
function dependencyRows(ctx){const out=[];const evidence=name=>ctx.customConfig?'custom_config':ctx.registryIndex.get(name)||'unknown';for(const k of DIRECT){for(const [name,declared] of Object.entries(depsObject(ctx.manifest,k)))out.push({id:k+':'+name,category:k,name,declared,locked:rootLocked(ctx.lock,name),overridePath:null,registryEvidence:evidence(name)})}
 for(const row of overrideEntries(ctx.manifest.overrides)){const versions=lockedOccurrences(ctx.lock,row.name);out.push({...row,locked:versions.length===1?versions[0]:null,observedVersions:versions,registryEvidence:evidence(row.name)})}
 if(out.length>1000)fail('More than 1000 root entries; alpha safety limit.');return out
}
async function fetchMetadata(name,{signal}={}){
 if(!isPackage(name))fail('Unsupported package name');
 const url=new URL(encodeURIComponent(name),PUBLIC);
 const res=await fetch(url,{headers:{accept:'application/vnd.npm.install-v1+json'},signal:signal||AbortSignal.timeout(20000),redirect:'error'});
 if(!res.ok){const e=new Error('Registry HTTP '+res.status);e.status=res.status;throw e}
 const reader=res.body?.getReader();if(!reader)throw new Error('Empty registry response');let chunks=[],length=0;
 try{while(true){const {value,done}=await reader.read();if(done)break;length+=value.byteLength;if(length>LIMIT){await reader.cancel();throw new Error('Registry metadata too large')}chunks.push(Buffer.from(value))}}finally{reader.releaseLock()}
 const data=json(Buffer.concat(chunks),'registry metadata');return {versions:Object.keys(data.versions||{}),latest:own(data['dist-tags'],'latest'),metadata:data.versions||{},source:'npm public registry'}
}
export async function publicRegistryMetadata(name,{signal}={}){
 let err;for(let n=0;n<2;n++){try{return await fetchMetadata(name,{signal})}catch(e){err=e;if(signal?.aborted||(e.status&&e.status<500&&e.status!==429))break;if(n===0)await new Promise(r=>setTimeout(r,350))}}
 throw err;
}
function eligibility(row,ctx,workingTree){
 if(workingTree)return {code:'working_tree',message:'Working-tree scan is read-only'};
 if(ctx.ecosystem!=='npm'||ctx.extraLock||ctx.workspaces||ctx.customConfig||!ctx.lock||![2,3].includes(ctx.lock.lockfileVersion))return {code:'layout_blocked',message:'Unsupported npm project layout/configuration'};
 if(!lockMatches(ctx.manifest,ctx.lock))return {code:'lock_mismatch',message:'Manifest and lockfile root declarations disagree'};
 if(!ctx.publicTree)return {code:'registry_provenance',message:'Lock contains non-public or unverified package entries; preparation blocked'};
 if(!WRITABLE_CATEGORIES.includes(row.category))return {code:'report_only',message:'Report-only category in alpha'};
 if(!row.locked||!cleanRange(row.declared)||!semver.satisfies(row.locked,row.declared))return {code:'unresolved_lock',message:'Unresolved or inconsistent direct dependency'};
 if(row.registryEvidence!=='public_npm')return {code:'registry_provenance',message:'Package does not have unambiguous public npm lock provenance'};
 const locations=DIRECT.filter(k=>own(depsObject(ctx.manifest,k),row.name)!==undefined);
 if(locations.length!==1)return {code:'duplicate_declaration',message:'Multiple direct declarations need explicit group support'};
 return null
}
function enrich(row,ctx,workingTree,lookup){
 const range=cleanRange(row.declared),blocked=eligibility(row,ctx,workingTree);
 const base={...row,range:range||null,latest:null,wanted:null,recommended:null,updateType:null,actionable:false,reason:blocked?.message||null,reasonCode:blocked?.code||null,status:'unknown'};
 if(!isPackage(row.name)||!range)return {...base,status:'unsupported',reasonCode:'unsupported_spec',reason:'Non-registry spec or unsupported range (alias, URL, workspace or reference)'};
 if(!row.locked)return {...base,status:'unknown',reasonCode:'unresolved_lock',reason:row.category==='overrides'?'Override resolution ambiguous or absent; report-only':'No single resolved lockfile version'};
 if(!lookup||lookup.error)return {...base,status:'lookup_failed',reasonCode:lookup?.code||'metadata_failed',reason:lookup?.error||'Registry lookup was not permitted'};
 const vers=(Array.isArray(lookup.versions)?lookup.versions:[]).filter(stable);
 // A dist-tag alone is not evidence that a release exists in this catalog.
 const latest=stable(lookup.latest)&&vers.includes(lookup.latest)?lookup.latest:null;
 const wanted=semver.maxSatisfying(vers,range);
 const target=wanted&&semver.gt(wanted,row.locked)?wanted:latest&&semver.gt(latest,row.locked)?latest:null;
 const latestUpdate=latest&&semver.gt(latest,row.locked)?latest:null;
 const complete=!!latest&&vers.includes(row.locked);
 const status=!complete?'unknown':target?'update_available':'up_to_date';
 const updateType=target?semver.diff(row.locked,target):null;
 // Allow exact approved wanted or latest releases; mark eligibility separately from availability.
 const allowedTargets=complete?[...new Set([wanted,latestUpdate].filter(v=>v&&semver.gt(v,row.locked)))]:[];
 return {...base,latest,wanted,recommended:target,updateType,status,allowedTargets,actionable:!!(allowedTargets.length&&!blocked),reason:blocked?.message||(!complete?'Current release or stable latest tag absent from version metadata; rescan.':null),reasonCode:blocked?.code||(!complete?'metadata_incomplete':null),registrySource:lookup.source||'configured lookup'}
}
async function limitedMap(items,n,fn){const result=new Map();let i=0;await Promise.all(Array.from({length:Math.min(n,items.length)},async()=>{while(i<items.length){const v=items[i++];try{result.set(v,await fn(v))}catch(e){result.set(v,{error:'Registry metadata lookup failed; retry or use an offline catalog.',code:'metadata_failed'})}}}));return result}
export async function scanRepo({repo,branch,workingTree=false,lookup,publicLookup=false,allowedScopes=[],project}){
 const scope=repoScope(repo,branch),ctx=manifestContext(scope,workingTree),rows=dependencyRows(ctx);
 const allowed=name=>!name.startsWith('@')||allowedScopes.includes(name.split('/')[0]);
 if(!lookup&&publicLookup)lookup=publicRegistryMetadata;
 const names=[...new Set(rows.filter(r=>isPackage(r.name)&&cleanRange(r.declared)&&r.locked).map(r=>r.name))];
 const cache=await limitedMap(names,6,async n=>{if(!lookup)return {error:'No registry lookup authorized',code:'registry_not_authorized'};if(publicLookup&&(ctx.customConfig||ctx.registryIndex.get(n)!=='public_npm'))return {error:'Public lookup withheld: package origin is private, mixed, custom or unverified.',code:'registry_provenance'};if(publicLookup&&!allowed(n))return {error:'Scoped package skipped; authorize this public scope explicitly',code:'scope_not_allowed'};return lookup(n)});
 const enriched=rows.map(r=>enrich(r,ctx,workingTree,cache.get(r.name)));
 const warnings=[...ctx.warnings];if(enriched.some(r=>['lookup_failed','unknown','unsupported'].includes(r.status)))warnings.push('Scan incomplete: some packages were unresolved, unsupported or not checked; do not infer all are current.');
 const payload={schema:1,toolVersion:VERSION,createdAt:now(),mode:workingTree?'working-tree':'committed',registry:publicLookup?'public-npm':lookup?'fixture/catalog':'not-authorized',allowedScopes,scope,...(project?{project}:{}),framework:framework(ctx.manifest),ecosystem:ctx.ecosystem,sourceDigests:ctx.sourceDigests,warnings,rows:enriched,summary:{total:enriched.length,updates:enriched.filter(r=>r.status==='update_available').length,actionable:enriched.filter(r=>r.actionable).length,unchecked:enriched.filter(r=>['lookup_failed','unknown','unsupported'].includes(r.status)).length}}
 return validateArtifact('scans',{...payload,id:idFor(payload)});
}
function contentId(obj){const {id,...body}=obj;return idFor(body)}
export function makePlan(report,selections){
 if(!report||report.id!==contentId(report))fail('Scan integrity mismatch');report=validateArtifact('scans',report);if(report.mode!=='committed')fail('Commit the selected branch before planning an upgrade.');
 if(report.schema!==1||!Array.isArray(report.rows))fail('Invalid scan schema.');
 selections=validateSelections(selections);
 const seen=new Set(),changes=[];
 for(const sel of selections){const row=report.rows.find(r=>r.id===sel.id);if(!row||!row.actionable||(report.registry==='public-npm'&&row.registryEvidence!=='public_npm'))fail('Not actionable: '+sel.id+' (rescan if registry evidence is missing)');if(seen.has(row.id))fail('Duplicate selection: '+row.id);seen.add(row.id);const target=sel.target||row.recommended;if(!row.allowedTargets.includes(target))fail('Target not present in scan: '+row.name+' '+target);changes.push({id:row.id,category:row.category,name:row.name,from:row.locked,declared:row.declared,target,type:semver.diff(row.locked,target)})}
 const body={schema:1,toolVersion:VERSION,createdAt:now(),scanId:report.id,registry:report.registry,allowedScopes:report.allowedScopes||[],scope:report.scope,...(report.project?{project:report.project}:{}),sourceDigests:report.sourceDigests,changes:changes.sort((a,b)=>a.id.localeCompare(b.id))};return validateArtifact('plans',{...body,id:idFor(body)})
}
export function checkPlanFresh(plan){
 if(!plan||plan.id!==contentId(plan))fail('Plan integrity mismatch');plan=validateArtifact('plans',plan);const scope=repoScope(plan.scope.repo,plan.scope.branch);if(scope.commit!==plan.scope.commit)fail('Selected branch moved since scan; rescan and reapprove.');
 const ctx=manifestContext(scope);if(canonical(ctx.sourceDigests)!==canonical(plan.sourceDigests))fail('Source manifest/lock changed; rescan.');
 if(!ctx.lock||ctx.ecosystem!=='npm'||ctx.workspaces||ctx.extraLock||ctx.customConfig||![2,3].includes(ctx.lock.lockfileVersion)||!lockMatches(ctx.manifest,ctx.lock)||!ctx.publicTree)fail('Unsupported or inconsistent npm project or non-public lock entries.');
 if(plan.schema!==1||!Array.isArray(plan.changes)||plan.changes.length<1||plan.changes.length>100||!Array.isArray(plan.allowedScopes))fail('Invalid plan schema.');
 const seen=new Set();
 for(const x of plan.changes){
  if(!x||!WRITABLE_CATEGORIES.includes(x.category)||!isPackage(x.name)||x.id!==x.category+':'+x.name||seen.has(x.id)||!stable(x.from)||!stable(x.target)||!semver.gt(x.target,x.from)||!cleanRange(x.declared)||!semver.satisfies(x.from,x.declared)||own(depsObject(ctx.manifest,x.category),x.name)!==x.declared||rootLocked(ctx.lock,x.name)!==x.from||ctx.registryIndex.get(x.name)!=='public_npm'||DIRECT.filter(k=>own(depsObject(ctx.manifest,k),x.name)!==undefined).length!==1)fail('Plan rows no longer match source.');
  seen.add(x.id);
 }
 return {scope,ctx}
}
export function approvePlan(store,plan,confirmation){
 verifyProjectBinding(store,validateArtifact('plans',plan));checkPlanFresh(plan);if(confirmation!=='APPROVE '+plan.id.slice(0,12))fail('Approval phrase mismatch.');
 const issued=Date.now();const body={schema:1,planId:plan.id,commit:plan.scope.commit,branch:plan.scope.branch,issuedAt:new Date(issued).toISOString(),expiresAt:new Date(issued+30*60*1000).toISOString(),nonce:crypto.randomBytes(16).toString('hex')};const receipt={...body,signature:signature(store,body),id:idFor(body)};
 store.put('receipts',receipt);return receipt
}
export function verifyReceipt(store,plan,receipt){receipt=validateArtifact('receipts',receipt);const {id,signature:sig,...body}=receipt;if(id!==idFor(body)||!sig||!/^[a-f0-9]{64}$/.test(sig)||!crypto.timingSafeEqual(Buffer.from(sig,'hex'),Buffer.from(signature(store,body),'hex')))fail('Approval receipt invalid.');const issued=Date.parse(receipt.issuedAt),expires=Date.parse(receipt.expiresAt);if(receipt.schema!==1||receipt.planId!==plan.id||receipt.commit!==plan.scope.commit||receipt.branch!==plan.scope.branch||!Number.isFinite(issued)||!Number.isFinite(expires)||issued>Date.now()||expires-issued!==30*60*1000||expires<=Date.now())fail('Approval expired, malformed or wrong plan.');return true}
