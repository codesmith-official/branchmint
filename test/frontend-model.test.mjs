import test from 'node:test';
import assert from 'node:assert/strict';
import {summarizeRows,matchWorkspace,reportGate,reportTotals,hasRootNpm,rootLookupAllowed,exactConsent,isAlternateManager,verifiedLocalNpmPreviewResponse,verifiedScanResponse,sameReportSnapshot,createOverviewOperations} from '../apps/portal/src/report-model.ts';

test('report status counts confirmed updates only, not unknown candidates or ignored rows',()=>{
 const rows=[{id:'a',status:'update_available',updateType:'patch',actionable:true},{id:'b',status:'unknown',updateType:'major',actionable:false},{id:'c',status:'lookup_failed',updateType:null,actionable:false},{id:'d',status:'up_to_date',updateType:null,actionable:false},{id:'e',status:'update_available',updateType:'minor',actionable:true},{id:'f',status:'update_available',updateType:'release',actionable:false},{id:'g',status:'unsupported',updateType:null,actionable:false}];
 const stats=summarizeRows(rows,new Set(['e']));
 assert.deepEqual(stats.counts,{patch:1,minor:0,major:0,other:1});assert.equal(stats.updates,2);assert.equal(stats.unchecked,3);assert.equal(stats.checkedCurrent,1);assert.equal(stats.eligible,1);
});
test('workspace selection never silently matches another branch or detached checkout',()=>{
 const profiles=[{profile:{id:'repo-main',repo:'C:/repo',branches:['main']}},{profile:{id:'repo-dev',repo:'C:/repo',branches:['development']}},{profile:{id:'other-dev',repo:'C:/other',branches:['development']}}];
 const inspect={repo:'C:/repo',selectedBranch:'development',status:'valid'};
 assert.deepEqual(matchWorkspace(profiles,inspect).map(p=>p.profile.id),['repo-dev']);
 assert.deepEqual(matchWorkspace(profiles,{...inspect,selectedBranch:'feature'}),[]);
 assert.deepEqual(matchWorkspace(profiles,{...inspect,selectedBranch:null}),[]);
 assert.deepEqual(matchWorkspace(profiles,{...inspect,status:'detached'}),[]);
 assert.equal(matchWorkspace([...profiles,profiles[1]],inspect).length,2);
});

test('dirty and incomplete reports disclose detected updates but never approve them',()=>{
 const rows=[...Array.from({length:30},(_,i)=>({id:'fixture-'+i,status:'update_available',updateType:i<15?'patch':i<29?'minor':'major',actionable:false})),...Array.from({length:6},(_,i)=>({id:'unknown-'+i,status:'unknown',actionable:false}))];
 const r={workingTreeDirty:true,stale:false,complete:false,stored:{report:{mode:'working-tree',ecosystem:'npm',warnings:['Working-tree report is read-only. Commit local changes and rescan before approving.','Working-tree scan is read-only. Resolve local changes yourself and recheck a clean checkout before approval.','Scan incomplete: some packages were unresolved, unsupported or not checked; do not infer all are current.','Local configuration requires review.','Local configuration requires review.']}}};
 const s=summarizeRows(rows,new Set());
 assert.deepEqual(s.counts,{patch:15,minor:14,major:1,other:0});
 assert.equal(s.updates,30);assert.equal(s.unchecked,6);assert.equal(s.eligible,0);
 const gate=reportGate(r);assert.equal(gate.canApprove,false);assert.equal(gate.issues.length,2);assert.deepEqual(gate.warnings,['Local configuration requires review.']);
 const clean={workingTreeDirty:false,stale:false,complete:true,stored:{report:{mode:'committed',ecosystem:'npm',warnings:[]}}};
 assert.equal(reportGate(clean).canApprove,true);
 assert.equal(reportGate({...clean,stale:true}).canApprove,false);
 assert.equal(reportGate({...clean,stored:{report:{...clean.stored.report,ecosystem:'pnpm'}}}).canApprove,false);
});
test('read-only roots contribute to overall totals but never root approval',()=>{
 const row={id:'a',status:'update_available',updateType:'patch',actionable:true};
 const group=(root,ecosystem,updates,unchecked)=>({root,ecosystem,rows:[],complete:unchecked===0,warnings:[],summary:{total:updates+unchecked,updates,unchecked,actionable:0}});
 const r={mode:'committed',rootNode:true,ecosystem:'npm',rows:[row],warnings:[],summary:{total:1,updates:1,unchecked:0,actionable:1},composerReports:[group('.','composer',2,1)],nestedNpmReports:[group('client','npm',1,1)],coverageWarnings:['Nested root coverage limited']};
 const report={workingTreeDirty:false,stale:false,complete:false,stored:{report:r}};
 const totals=reportTotals(r);
 assert.equal(totals.updates,4);assert.equal(totals.unchecked,2);assert.equal(totals.total,6);assert.equal(totals.root.eligible,1);
 assert.equal(reportGate(report).canApprove,true);
 assert.equal(reportGate(report).warnings.includes('Nested root coverage limited'),true);
 assert.equal(reportGate({...report,workingTreeDirty:true}).canApprove,false);
 assert.equal(reportGate({...report,stale:true}).canApprove,false);
 assert.equal(reportGate({...report,stored:{report:{...r,summary:{...r.summary,unchecked:1}}}}).canApprove,false);
 const composerOnly={...r,rootNode:false,ecosystem:'composer',rows:[],summary:{total:0,updates:0,unchecked:0,actionable:0}};
 assert.equal(hasRootNpm(composerOnly),false);
 assert.equal(reportGate({...report,stored:{report:composerOnly}}).canApprove,false);
 assert.equal(reportTotals(composerOnly).updates,3);
});

test('alternate managers require separate exact-name authorization and cannot use root npm approval',()=>{
 const inspect={status:'valid',hasRootNpm:true};
 for(const ecosystem of ['yarn','bun','nuget','composer']){
  assert.equal(rootLookupAllowed({...inspect,ecosystem}),false);
 }
 assert.equal(rootLookupAllowed({...inspect,ecosystem:'npm'}),true);
 assert.equal(rootLookupAllowed({...inspect,ecosystem:'pnpm'}),true);
 assert.equal(rootLookupAllowed({...inspect,ecosystem:'npm',hasRootNpm:false}),false);
 assert.equal(rootLookupAllowed(null),false);
 assert.deepEqual(exactConsent(['react','lodash'],['react','react','unlisted','@scope','*']),['react']);
 assert.deepEqual(exactConsent(['lodash'],['react']),[]);
 const r={mode:'committed',rootNode:true,ecosystem:'yarn',rows:[{id:'x',status:'update_available',actionable:true}],warnings:[],summary:{total:1,updates:1,unchecked:0,actionable:1},nugetReports:[{root:'App.csproj',ecosystem:'nuget',summary:{total:4,updates:2,unchecked:2,actionable:0}}]};
 const report={workingTreeDirty:false,stale:false,complete:false,stored:{report:r}};
 assert.equal(isAlternateManager('yarn'),true);assert.equal(isAlternateManager('bun'),true);
 assert.equal(reportGate(report).canApprove,false);
 assert.equal(reportGate({...report,stored:{report:{...r,ecosystem:'bun'}}}).canApprove,false);
 const totals=reportTotals(r);
 assert.equal(totals.updates,3);assert.equal(totals.unchecked,2);assert.equal(totals.total,5);
});

 test('alternate manager reports point to separately approved local workflow without claiming direct chat approval',()=>{
 for(const ecosystem of ['pnpm','yarn','bun']) { const r={workingTreeDirty:false,stale:false,complete:true,stored:{report:{mode:'committed',ecosystem,warnings:['Yarn/Bun updates are report-only; package manager commands are not executed.','pnpm v9: resolved versions and public update comparison supported; applying upgrades remains disabled.','Unrelated recorded warning'],summary:{unchecked:0}}}};const g=reportGate(r);assert.equal(g.canApprove,false);assert(g.issues.some(s=>s.includes('Manager upgrade workflow')&&s.includes('No automatic upgrades')));assert.deepEqual(g.warnings,['Unrelated recorded warning']); }
 });

test('explicit committed preview must be signed and scoped; no normal approval even if clean',()=>{
 const digest='a'.repeat(64),commit='b'.repeat(40),scope={projectId:'p',repo:'/fixture',branch:'main',bindingDigest:digest};
 const row={id:'dependencies:x',category:'dependencies',name:'x',declared:'1.0.0',locked:'1.0.0',latest:null,wanted:null,recommended:null,updateType:null,status:'unknown',actionable:false,reason:'Unchecked'};
 const v={scanId:digest,stale:true,workingTreeDirty:true,complete:false,ignored:[],localNpmAvailability:{canPrepare:true,previewOnly:true,reason:'Preview only'},stored:{createdAtMs:1,localNpmPreviewScan:true,report:{mode:'committed',ecosystem:'npm',framework:'Node.js',project:{id:'p',digest},sourceDigests:{manifest:digest,lock:digest},scope:{repo:'/fixture',branch:'main',checkedOut:'main',commit,dirty:false},rows:[row],summary:{total:1,updates:0,unchecked:1,actionable:0},warnings:[]}}};
 assert.equal(verifiedLocalNpmPreviewResponse(v,scope),v);assert(!reportGate(v).canApprove);assert(!reportGate(v).fresh);
 assert.throws(()=>verifiedLocalNpmPreviewResponse({...v,stored:{...v.stored,localNpmPreviewScan:false}},scope));
 assert.throws(()=>verifiedLocalNpmPreviewResponse({...v,localNpmAvailability:{canPrepare:true,previewOnly:false,reason:'Normal'}},scope));
 assert.throws(()=>verifiedLocalNpmPreviewResponse({...v,stale:false},scope));assert.throws(()=>verifiedLocalNpmPreviewResponse({...v,workingTreeDirty:false},scope));
 assert.throws(()=>verifiedScanResponse(v,scope));assert.throws(()=>verifiedLocalNpmPreviewResponse(v,{...scope,branch:'other'}));
 const changed={...v,stored:{...v.stored,localNpmPreviewScan:false}};assert(!sameReportSnapshot(v,changed));
 const operations=createOverviewOperations();operations.sync('main');const ticket=operations.begin('main');assert(operations.current(ticket));operations.sync('other');assert(!operations.current(ticket));assert(!operations.finish(ticket));
});

test('dirty-allowed committed report is still blocked from ordinary approval and scope generation changes',()=>{
 const digest='a'.repeat(64),commit='b'.repeat(40),scope={projectId:'p',repo:'/fixture',branch:'main',bindingDigest:digest};
 const row={id:'dependencies:x',category:'dependencies',name:'x',declared:'1.0.0',locked:'1.0.0',latest:null,wanted:null,recommended:null,updateType:null,status:'unknown',actionable:false,reason:'Unchecked'};
 const v={scanId:digest,stale:true,workingTreeDirty:true,complete:false,ignored:[],localNpmAvailability:{canPrepare:true,previewOnly:true,canPrepareDirtyApply:true,reason:'Dirty update available'},stored:{createdAtMs:1,localNpmPreviewScan:true,report:{mode:'committed',ecosystem:'npm',framework:'Node.js',project:{id:'p',digest},sourceDigests:{manifest:digest,lock:digest},scope:{repo:'/fixture',branch:'main',checkedOut:'main',commit,dirty:true},rows:[row],summary:{total:1,updates:0,unchecked:1,actionable:0},warnings:[]}}};
 assert.equal(verifiedLocalNpmPreviewResponse(v,scope),v);assert(!reportGate(v).canApprove);assert.throws(()=>verifiedScanResponse(v,scope));
 const changed={...v,localNpmAvailability:{...v.localNpmAvailability,canPrepareDirtyApply:false}};assert(!sameReportSnapshot(v,changed));
 assert.throws(()=>verifiedLocalNpmPreviewResponse({...v,localNpmAvailability:{...v.localNpmAvailability,canPrepareDirtyApply:'true'}},scope));
});
