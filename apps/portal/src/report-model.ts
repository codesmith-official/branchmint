import type {Inspection,ProjectItem,Report,Row,Plan} from './types';
import {validLocalNpmAvailability} from './local-npm-upgrade-model.ts';

export function summarizeRows(rows:Row[],ignored:Set<string>){
 const available=rows.filter(r=>r.status==='update_available'&&!ignored.has(r.id));
 const counts={patch:available.filter(r=>r.updateType==='patch').length,minor:available.filter(r=>r.updateType==='minor').length,major:available.filter(r=>r.updateType==='major').length,other:available.filter(r=>!['patch','minor','major'].includes(r.updateType||'')).length};
 return {available,counts,updates:available.length,checkedCurrent:rows.filter(r=>r.status==='up_to_date'&&!ignored.has(r.id)).length,unchecked:rows.filter(r=>['unknown','lookup_failed','unsupported'].includes(r.status)).length,eligible:available.filter(r=>r.actionable).length};
}
export function reportGroups(r:Report['stored']['report']){
 return [...(r.composerReports||[]),...(r.nestedNpmReports||[]),...(r.nugetReports||[])];
}
export function hasRootNpm(r:Report['stored']['report']){
 return r.rootNode??true;
}
export function rootLookupAllowed(inspection:Inspection|null){
 return !!inspection&&inspection.hasRootNpm!==false&&['npm','pnpm'].includes(inspection.ecosystem||'');
}
export function exactConsent(candidates:string[],selected:string[]){
 return [...new Set(selected.filter(n=>candidates.includes(n)))];
}
export function isAlternateManager(ecosystem:string){
 return ['yarn','bun'].includes(ecosystem.toLowerCase());
}
export function reportTotals(r:Report['stored']['report'],ignored=new Set<string>()){
 const root=summarizeRows(r.rows,ignored);
 const groups=reportGroups(r);
 const updates=groups.reduce((n,g)=>n+g.summary.updates,0);
 const unchecked=groups.reduce((n,g)=>n+g.summary.unchecked,0);
 return {root,groups,updates:root.updates+updates,unchecked:root.unchecked+unchecked,addOnUpdates:updates,addOnUnchecked:unchecked,total:r.rows.length+groups.reduce((n,g)=>n+g.summary.total,0)};
}
export function matchWorkspace(profiles:ProjectItem[],inspection:Inspection){
 if(!inspection.selectedBranch||inspection.status!=='valid')return [];
 return profiles.filter(p=>p.profile.repo===inspection.repo&&p.profile.branches.includes(inspection.selectedBranch!));
}

// Explain read-only and incomplete independently. Historic Alpha.4 reports may
// contain the old duplicate warning strings; retain every unrelated warning.
const redundantWarnings=new Set([
 'Working-tree report is read-only. Commit local changes and rescan before approving.',
 'Working-tree scan: read-only, no approval/prepare until changes are committed.',
 'Working-tree scan is read-only. Resolve local changes yourself and recheck a clean checkout before approval.',
 'Current working tree has changes. This scan reads the selected committed branch, not unsaved files.',
 'Scan incomplete: some packages were unresolved, unsupported or not checked; do not infer all are current.',
 'pnpm v9: resolved versions and public update comparison supported; applying upgrades remains disabled.',
 'Yarn/Bun updates are report-only; package manager commands are not executed.',
]);
export function reportGate(report:Report|null){
 if(!report)return {fresh:false,canApprove:false,issues:[] as string[],warnings:[] as string[],working:false};
 const r=report.stored.report,working=r.mode==='working-tree',preview=report.stored.localNpmPreviewScan===true||report.localNpmAvailability?.previewOnly===true&&report.localNpmAvailability.canPrepare,dirty=report.workingTreeDirty||working||report.historicalWorkingTree===true||preview;
 const issues:string[]=[],rootExists=hasRootNpm(r),rootComplete=r.summary?!r.rootCoverageIncomplete&&r.summary.unchecked===0:report.complete;
 if(preview)issues.push('This committed-files report excludes uncommitted changes and cannot authorize ordinary approvals. '+(report.localNpmAvailability?.canPrepareDirtyApply?'Choose the separate local npm workflow to prepare exact updates with unrelated changes, or a permanently read-only preview.':'Preview-only plans cannot apply. Resolve local changes yourself, then run a fresh normal check for a new ordinary plan.'));
 else if(report.historicalWorkingTree)issues.push('This is your last saved read-only working-tree report. Your files may have changed since it was captured. Recheck the selected branch; only a fresh clean committed report can authorize updates.');
 else if(dirty)issues.push(working
  ?'This report reads your uncommitted working files. It is read-only. Finish or otherwise resolve the local changes yourself, then recheck a clean checkout.'
  :'Your current checkout has local changes. The selected committed branch was inspected, but approval requires a clean checkout. Resolve those changes yourself, then recheck.');
 if(report.stale&&!report.historicalWorkingTree)issues.push('The saved report no longer reflects the selected branch. Recheck before approval.');
 if(!rootComplete&&rootExists)issues.push(isAlternateManager(r.ecosystem)?'Some root packages were not checked or could not be resolved. Review the read-only root table and saved exact-name permissions; unknown packages are not current.':'Some root packages were not checked or could not be resolved. Review the Unchecked filter and saved public-lookup permissions; unknown packages are not current.');
 if(!report.complete&&rootComplete)issues.push('Overall coverage is incomplete. Review the read-only groups and coverage notes.'+(rootExists&&r.ecosystem==='npm'?' This does not independently block eligible root npm packages.':''));
 if(r.ecosystem==='pnpm'||isAlternateManager(r.ecosystem))issues.push('The report table is read-only. Use the separate Manager upgrade workflow if the exact root, platform and runtime are eligible. No automatic upgrades.');
 else if(r.ecosystem!=='npm')issues.push('This manager and nested roots remain report-only.');
 const fresh=!dirty&&!report.stale&&rootComplete;
 return {fresh,canApprove:fresh&&rootExists&&r.ecosystem==='npm',issues,warnings:[...new Set([...r.warnings.filter(w=>!redundantWarnings.has(w)),...(r.coverageWarnings||[])])],working};

}

export type OverviewScope={projectId:string;repo:string;branch:string;bindingDigest:string};
type OverviewRequest=(action:string,fields:Record<string,unknown>)=>Promise<unknown>;
type HistoryEntry={id:string;projectDigest:string;source:string;status:string;startedAtMs:number;finishedAtMs:number;scanId:string|null;commit:string|null;metrics:{actionable:number}|null};
const hex64=/^[a-f0-9]{64}$/;
const hexCommit=/^(?:[a-f0-9]{40}|[a-f0-9]{64})$/;
function record(v:unknown):v is Record<string,unknown>{return !!v&&typeof v==='object'&&!Array.isArray(v)}
function stamp(v:unknown):v is number{return typeof v==='number'&&Number.isSafeInteger(v)&&v>=0}
function historyEntry(v:unknown):v is HistoryEntry{
 return record(v)&&typeof v.id==='string'&&/^[a-f0-9]{32}$/.test(v.id)&&typeof v.projectDigest==='string'&&hex64.test(v.projectDigest)&&
 typeof v.source==='string'&&['manual','scheduled','chat','working-tree'].includes(v.source)&&
 typeof v.status==='string'&&['completed','incomplete','failed','deferred'].includes(v.status)&&stamp(v.startedAtMs)&&stamp(v.finishedAtMs)&&v.finishedAtMs>=v.startedAtMs&&
 (v.scanId===null||typeof v.scanId==='string'&&hex64.test(v.scanId))&&(v.commit===null||typeof v.commit==='string'&&hexCommit.test(v.commit))&&
 (v.scanId===null?v.commit===null&&v.metrics===null:v.commit!==null&&record(v.metrics)&&stamp(v.metrics.total)&&stamp(v.metrics.actionable)&&stamp(v.metrics.updates)&&stamp(v.metrics.unchecked)&&stamp(v.metrics.patch)&&stamp(v.metrics.minor)&&stamp(v.metrics.major)&&v.metrics.actionable<=v.metrics.total&&v.metrics.updates<=v.metrics.total&&v.metrics.unchecked<=v.metrics.total);
}
function strings(v:unknown):v is string[]{return Array.isArray(v)&&v.every(x=>typeof x==='string')}
function nullableString(v:unknown){return v===null||typeof v==='string'}
function safeSummary(v:unknown,readOnly=false):boolean{
 return record(v)&&stamp(v.total)&&stamp(v.updates)&&stamp(v.actionable)&&stamp(v.unchecked)&&
 v.updates<=v.total&&v.actionable<=v.total&&v.unchecked<=v.total&&(!readOnly||v.actionable===0);
}
function safeRow(v:unknown,readOnly=false):boolean{
 return record(v)&&typeof v.id==='string'&&typeof v.category==='string'&&typeof v.status==='string'&&['up_to_date','update_available','unknown','lookup_failed','unsupported'].includes(v.status)&&typeof v.actionable==='boolean'&&(!v.actionable||v.status==='update_available')&&(!readOnly||v.actionable===false)&&
 ['name','locked','wanted','latest','recommended','updateType','reason'].every(k=>nullableString(v[k]))&&
 (v.allowedTargets===undefined||strings(v.allowedTargets))&&(v.registryEvidence===undefined||typeof v.registryEvidence==='string');
}
function safeSections(r:Record<string,unknown>,readOnly=false):boolean{
 if(!safeSummary(r.summary,readOnly)||!record(r.summary)||!Array.isArray(r.rows)||!r.rows.every(row=>safeRow(row,readOnly))||r.summary.total!==r.rows.length||r.summary.actionable!==r.rows.filter(row=>row.actionable).length||r.summary.updates!==r.rows.filter(row=>row.status==="update_available").length||r.summary.unchecked!==r.rows.filter(row=>["unknown","lookup_failed","unsupported"].includes(row.status)).length||!strings(r.warnings)||
 (r.coverageWarnings!==undefined&&!strings(r.coverageWarnings))||(r.rootNode!==undefined&&typeof r.rootNode!=='boolean')||(r.rootCoverageIncomplete!==undefined&&typeof r.rootCoverageIncomplete!=='boolean'))return false;
 for(const groups of [r.composerReports,r.nestedNpmReports,r.nugetReports]){
  if(groups!==undefined&&(!Array.isArray(groups)||groups.some(g=>!record(g)||typeof g.root!=='string'||typeof g.framework!=='string'||typeof g.ecosystem!=='string'||typeof g.complete!=='boolean'||!strings(g.warnings)||!safeSummary(g.summary,true)||!record(g.summary)||!Array.isArray(g.rows)||!g.rows.every(row=>safeRow(row,true))||g.summary.total!==g.rows.length||g.summary.updates!==g.rows.filter(row=>row.status==="update_available").length||g.summary.unchecked!==(g.ecosystem==="nuget"?g.rows.length-g.summary.updates:g.rows.filter(row=>["unknown","lookup_failed","unsupported"].includes(row.status)).length))))return false;
 }
 return true;
}
function scopedStored(v:unknown,scope:OverviewScope,mode:string):v is Report['stored']{
 if(!record(v)||!stamp(v.createdAtMs)||!record(v.report)||(v.localNpmPreviewScan!==undefined&&typeof v.localNpmPreviewScan!=='boolean')||(mode==='working-tree'&&v.localNpmPreviewScan===true))return false;
 const r=v.report;
 return r.mode===mode&&record(r.project)&&r.project.id===scope.projectId&&r.project.digest===scope.bindingDigest&&record(r.scope)&&
 r.scope.repo===scope.repo&&r.scope.branch===scope.branch&&typeof r.scope.commit==='string'&&hexCommit.test(r.scope.commit)&&
 typeof r.scope.dirty==='boolean'&&(r.scope.checkedOut===undefined||nullableString(r.scope.checkedOut))&&typeof r.framework==='string'&&typeof r.ecosystem==='string'&&safeSections(r,mode==='working-tree');
}
export function reportMatchesOverviewScope(report:Report|null,scope:OverviewScope):boolean{
 if(!report||!hex64.test(scope.bindingDigest))return false;
 const r=report.stored.report;
 return r.project?.id===scope.projectId&&r.project.digest===scope.bindingDigest&&r.scope.repo===scope.repo&&r.scope.branch===scope.branch;
}
function safeCapabilities(v:Record<string,unknown>,scope:OverviewScope,stored:Report['stored']):boolean{
 if(v.localNpmAvailability!==undefined&&!validLocalNpmAvailability(v.localNpmAvailability))return false;
 const readiness=v.upgradeReadiness;
 if(readiness!==undefined&&(!record(readiness)||Object.values(readiness).some(x=>!record(x)||typeof x.state!=='string'||typeof x.reason!=='string'||['adapter','platform','expectedVersion'].some(k=>x[k]!==undefined&&typeof x[k]!=='string')||x.enabled!==undefined&&typeof x.enabled!=='boolean')))return false;
 const u=v.upgradeScope;
 return u===undefined||u===null||record(u)&&typeof u.eligible==='boolean'&&['reason','adapter','platform','expectedVersion','manifestPath','lockPath','root'].every(k=>typeof u[k]==='string')&&['packageManager','lockKind'].every(k=>nullableString(u[k]))&&
 u.scanId===v.scanId&&u.projectId===scope.projectId&&u.branch===scope.branch&&u.commit===stored.report.scope.commit;
}
function isReport(v:unknown,scope:OverviewScope,mode:'committed'|'working-tree'):v is Report{
 return record(v)&&typeof v.scanId==='string'&&hex64.test(v.scanId)&&scopedStored(v.stored,scope,mode)&&
 typeof v.stale==='boolean'&&typeof v.workingTreeDirty==='boolean'&&typeof v.complete==='boolean'&&strings(v.ignored)&&(v.historicalWorkingTree===undefined||v.historicalWorkingTree===false)&&
 (mode==='working-tree'?v.stored.report.scope.dirty===true&&v.workingTreeDirty===true&&v.ignored.length===0&&(v.upgradeScope===undefined||v.upgradeScope===null)&&v.upgradeReadiness===undefined&&(v.localNpmAvailability===undefined||validLocalNpmAvailability(v.localNpmAvailability)&&!v.localNpmAvailability.canPrepare):safeCapabilities(v,scope,v.stored));
}
function isCommitted(v:unknown,scope:OverviewScope,allowPreview=false):v is Report{return isReport(v,scope,'committed')&&(allowPreview||v.stored.localNpmPreviewScan!==true)}
export function verifiedScanResponse(v:unknown,scope:OverviewScope):Report{
 if(!isCommitted(v,scope)&&!isReport(v,scope,'working-tree'))throw Error('Scan response could not be verified. Recheck the selected branch.');
 return v;
}
// Matching includes the actual signed snapshot, not merely a project/branch
// name that can survive several newer scans in the same session.
export function verifiedLocalNpmPreviewResponse(v:unknown,scope:OverviewScope):Report{
 if(!isCommitted(v,scope,true)||v.stored.localNpmPreviewScan!==true||!validLocalNpmAvailability(v.localNpmAvailability)||!v.localNpmAvailability.previewOnly||!v.localNpmAvailability.canPrepare||v.stale!==true||v.workingTreeDirty!==true||v.stored.report.ecosystem!=='npm'||v.stored.report.rootNode===false||v.stored.report.scope.checkedOut!==scope.branch||!hex64.test(v.stored.report.sourceDigests?.manifest||'')||!hex64.test(v.stored.report.sourceDigests?.lock||''))throw Error('Committed preview could not be verified. Recheck the selected branch.');
 return v;
}
export function sameReportSnapshot(a:Report|null,b:Report|null):boolean{
 if(!a||!b)return false;
 const ar=a.stored.report,br=b.stored.report;
 return !!ar.project&&!!br.project&&hex64.test(ar.project.digest)&&hex64.test(br.project.digest)&&a.scanId===b.scanId&&a.stored.createdAtMs===b.stored.createdAtMs&&a.stored.localNpmPreviewScan===b.stored.localNpmPreviewScan&&ar.project?.id===br.project?.id&&ar.project?.digest===br.project?.digest&&
 ar.scope.repo===br.scope.repo&&ar.scope.branch===br.scope.branch&&ar.scope.commit===br.scope.commit&&ar.mode===br.mode&&
 a.historicalWorkingTree===b.historicalWorkingTree&&a.localNpmAvailability?.previewOnly===b.localNpmAvailability?.previewOnly&&a.localNpmAvailability?.canPrepare===b.localNpmAvailability?.canPrepare&&a.localNpmAvailability?.canPrepareDirtyApply===b.localNpmAvailability?.canPrepareDirtyApply&&a.stale===b.stale&&a.workingTreeDirty===b.workingTreeDirty&&a.complete===b.complete&&ar.scope.dirty===br.scope.dirty&&ar.scope.checkedOut===br.scope.checkedOut&&a.ignored.length===b.ignored.length&&a.ignored.every(id=>b.ignored.includes(id));
}
export function verifiedIgnored(v:unknown):string[]{
 if(!record(v)||!strings(v.ignored))throw Error('Ignore response could not be verified. Recheck the selected branch.');
 return v.ignored;
}
export function applyOverviewIgnore(current:Report|null,source:Report,ignored:string[]):Report|null{
 return current&&sameReportSnapshot(current,source)&&reportGate(current).fresh?{...current,ignored}:current;
}
export function verifiedPlanResponse(v:unknown,source:Report,selections:Record<string,string>):Plan{
 const r=source.stored.report;
 if(!reportGate(source).canApprove||!record(v)||typeof v.planId!=='string'||!hex64.test(v.planId)||!record(v.plan)||v.plan.scanId!==source.scanId||
 !record(v.plan.project)||v.plan.project.id!==r.project?.id||v.plan.project.digest!==r.project?.digest||
 !record(v.plan.scope)||v.plan.scope.repo!==r.scope.repo||v.plan.scope.branch!==r.scope.branch||v.plan.scope.commit!==r.scope.commit||
 !Array.isArray(v.plan.changes)||v.plan.changes.length!==Object.keys(selections).length||!v.plan.changes.length||
 v.plan.changes.some(c=>!record(c)||['id','category','name','from','target','updateType'].some(k=>typeof c[k]!=='string')||typeof c.id!=='string'||selections[c.id]!==c.target||!r.rows.some(row=>row.id===c.id&&row.actionable&&row.name===c.name&&row.category===c.category&&row.locked===c.from))||
 new Set(v.plan.changes.map(c=>c.id)).size!==v.plan.changes.length)throw Error('Plan response did not match the selected snapshot and versions. No approval is available.');
 return v as unknown as Plan;
}
// A single synchronous generation gate for each overview. Read reloads may
// supersede older operations; user actions are exclusive even before React
// has rendered the disabled controls. Late completions never grant state.
export function createOverviewOperations(){
 let scope='',generation=0,busy=false;
 type Ticket={scope:string;generation:number};
 const latest=(ticket:Ticket)=>scope===ticket.scope&&generation===ticket.generation;
 const current=(ticket:Ticket)=>busy&&latest(ticket);
 return {
  sync(key:string){if(scope!==key){scope=key;generation++;busy=false}},
  begin(key:string,replace=false):Ticket|null{if(scope!==key||busy&&!replace)return null;busy=true;return {scope,generation:++generation}},
  latest,current,
  finish(ticket:Ticket){if(!current(ticket))return false;busy=false;return true},
  invalidate(ticket?:Ticket){if(ticket&&!latest(ticket))return;generation++;busy=false}
 };
}
// Overview has two distinct sources. The committed report is the only approval
// cache. A newer signed working-tree history item is display-only, never a
// substitute authorization. A newer/tied committed report has precedence.
export async function loadOverviewReport(scope:OverviewScope,request:OverviewRequest):Promise<Report|null>{
 if(!scope.projectId||!scope.repo||!scope.branch||!hex64.test(scope.bindingDigest))throw Error('Current project binding is unavailable. Refresh before approving updates.');
 const fields={project_id:scope.projectId,branch:scope.branch};
 const current=await request('report',fields);
 if(current!==null&&!isCommitted(current,scope))throw Error('Committed report identity unavailable. Recheck the selected branch.');
 const history=await request('history',fields);
 if(!record(history)||!Array.isArray(history.entries)||history.entries.length>200||!history.entries.every(historyEntry))throw Error('Check history could not be verified. Recheck before approving updates.');
 const entries=history.entries as HistoryEntry[];
 if(new Set(entries.map(e=>e.id)).size!==entries.length)throw Error("Check history could not be verified. Recheck before approving updates.");
 const candidate=entries.filter(e=>e.projectDigest===scope.bindingDigest&&e.source==='working-tree'&&['completed','incomplete'].includes(e.status)&&e.scanId!==null&&e.commit!==null).sort((a,b)=>b.finishedAtMs-a.finishedAtMs)[0];
 if(!candidate||current&&candidate.finishedAtMs<=current.stored.createdAtMs)return current;
 const detail=await request('history_detail',{...fields,attempt_id:candidate.id});
 if(!record(detail)||!historyEntry(detail.entry)||detail.entry.id!==candidate.id||detail.entry.projectDigest!==candidate.projectDigest||detail.entry.source!==candidate.source||detail.entry.status!==candidate.status||detail.entry.scanId!==candidate.scanId||detail.entry.commit!==candidate.commit||detail.entry.startedAtMs!==candidate.startedAtMs||detail.entry.finishedAtMs!==candidate.finishedAtMs||
 !scopedStored(detail.stored,scope,'working-tree')||detail.stored.report.scope.commit!==candidate.commit||detail.stored.report.scope.dirty!==true||detail.stored.createdAtMs<candidate.startedAtMs||detail.stored.createdAtMs>candidate.finishedAtMs||candidate.metrics?.actionable!==0||detail.entry.metrics?.actionable!==0)throw Error('Saved working-tree report could not be verified. Recheck before approving updates.');
  // A clean scan could have completed while history/detail were read. Recheck
 // committed cache once before showing an older read-only snapshot.
 const newest=await request('report',fields);
 if(newest!==null&&!isCommitted(newest,scope))throw Error('Committed report identity changed. Recheck the selected branch.');
 if(current&&(!newest||newest.stored.createdAtMs<current.stored.createdAtMs))throw Error("Committed report changed unexpectedly. Recheck before approving updates.");
 const committed=newest;
 if(committed&&detail.stored.createdAtMs<=committed.stored.createdAtMs)return committed;
 return {scanId:candidate.scanId!,stored:detail.stored,stale:true,workingTreeDirty:true,complete:candidate.status==='completed',ignored:[],historicalWorkingTree:true};
}
