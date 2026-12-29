import test from 'node:test';
import assert from 'node:assert/strict';
import {forward,localNpmEligible,localNpmGate,laneEligible,localSelectionLimit,validLocalSelections,nextLocalVersionBatch,localApplyAllowed,localApplyPhrase,localVersionReviewPhrase,localPlanPhrase,localAuthorizationPhrase,localPreparePhrase,localRows,validProfile,exactPlan,exactRun,readyToApply,exactStatus,recoveryAllowed,recoveryPhrase,readLocalRun,saveLocalRun,exactVersionReview,exactVersionResult,prefillRecommendedTargets,localReviewReason} from '../apps/portal/src/local-npm-upgrade-model.ts';
const id='a'.repeat(64),commit='b'.repeat(40),scope={repo:'/fixture',branch:'main',checkedOut:'main',commit,dirty:false};
const row={id:'dependencies:@demo/pkg',category:'dependencies',name:'@demo/pkg',declared:'^1.0.0',locked:'1.1.0'};
const report={scanId:id,stale:false,workingTreeDirty:false,localNpmAvailability:{canPrepare:true,previewOnly:false,reason:'Ready'},stored:{report:{mode:'committed',ecosystem:'npm',rootNode:true,scope,project:{id:'p',digest:id},sourceDigests:{manifest:id,lock:id},rows:[row]}}};
const selections=[{id:row.id,target:'2.0.0'}];
const profile={defaultRegistry:'https://registry.npmjs.org/',scopedRegistries:{'@demo':'https://private.example.invalid/npm/'},credentialRegistries:['https://private.example.invalid/npm/'],credentialEnvironment:['NPM_TOKEN'],fingerprint:id,runtimeNode:'/fixture/node',runtimeCli:'/fixture/npm-cli.js',runtimeFingerprint:id};
const plan={planId:id,plan:{scope,scanId:id,project:{id:'p',digest:id},sourceDigests:{manifest:id,lock:id},localNpm:profile,changes:[{id:row.id,name:row.name,category:row.category,from:row.locked,target:'2.0.0'}]}};
test('local npm is manual exact clean checked-out branch only',()=>{
 assert(localNpmEligible(report,'p','main'));assert(!localNpmEligible({...report,stale:true},'p','main'));assert(!localNpmEligible(report,'other','main'));assert(!localNpmEligible(report,'p','dev'));
 assert(!localNpmEligible({...report,stored:{report:{...report.stored.report,scope:{...scope,checkedOut:'dev'}}}},'p','main'));
 assert.equal(localRows([row,{...row,category:'peerDependencies'},{...row,locked:'latest'}]).length,1);
 assert(forward('1.2.9','1.10.0'));assert(!forward('2.0.0','2.0.0'));assert(!forward('2.0.0','1.9.9'));assert(!forward('1.0.0','2.0.0-rc.1'));assert(!forward('1.0.0','^2.0.0'));
});
test('registry review rejects credential-bearing links and mismatched selected plans',()=>{
 assert(validProfile(profile));assert(!validProfile({...profile,runtimeFingerprint:undefined}));assert.equal(localReviewReason(new Error('Only canonical npm v3 lockfile format is supported')),'Only canonical npm v3 lockfile format is supported');assert.equal(localReviewReason(new Error('token=never-share')),null);assert(!validProfile({...profile,defaultRegistry:'https://user:token@private.example.invalid/'}));assert(!validProfile({...profile,scopedRegistries:{'@demo':'https://private.example.invalid/?token=x'}}));assert(!validProfile({...profile,credentialEnvironment:['NPM_TOKEN=secret']}));
 assert(exactPlan(plan,report,'p','main',selections));assert(!exactPlan(plan,report,'other','main',selections));assert(!exactPlan(plan,report,'p','main',[{id:row.id,target:'3.0.0'}]));assert(!exactPlan({...plan,plan:{...plan.plan,changes:[{...plan.plan.changes[0],from:'1.0.0'}]}},report,'p','main',selections));
});
test('apply requires exact verified plan binding and passing frozen artifact hashes',()=>{
 const run={runId:id,run:{planId:id,status:'prepared',validation:{state:'passed',baseline:{checks:[]},updated:{checks:[]}},artifacts:{manifest:id,lock:id},lockDelta:[{path:'node_modules/@demo/pkg',before:'1.1.0',after:'2.0.0',metadataChanged:true}]}};
 assert(exactRun(run,id));assert(!exactRun(run,'c'.repeat(64)));assert(readyToApply(run));assert(!readyToApply({...run,run:{...run.run,validation:{state:'failed'}}}));assert(!readyToApply({...run,run:{...run.run,artifacts:null}}));assert(!readyToApply({...run,run:{...run.run,lockDelta:[]}}));assert(!exactRun({...run,run:{...run.run,lockDelta:[{}]}},id));
});

test('signed local recovery status is explicit and session references isolated by branch/project',()=>{
 const status={status:'recovery_required',runId:id,planId:'b'.repeat(64),recoveryAvailable:true};
 assert(exactStatus(status,id,status.planId));assert(recoveryAllowed(status,id));assert.equal(recoveryPhrase(id),'RECOVER '+id.slice(0,12));
 assert(!exactStatus(status,'c'.repeat(64)));assert(!exactStatus(status,id,'c'.repeat(64)));
 assert(!recoveryAllowed({...status,recoveryAvailable:false},id));assert(exactStatus({...status,recoveryAvailable:false},id));
 assert(!exactStatus({...status,status:'prepared'},id));assert(!recoveryAllowed(null,id));
 const saved=new Map(),store={getItem:k=>saved.get(k),setItem:(k,v)=>saved.set(k,v),removeItem:k=>saved.delete(k)};
 saveLocalRun(store,'p','main',id);assert.equal(readLocalRun(store,'p','main'),id);assert.equal(readLocalRun(store,'other','main'),'');assert.equal(readLocalRun(store,'p','dev'),'');
 assert.deepEqual([...saved.values()],[id]);saveLocalRun(store,'p','main','not-a-valid-id');assert.equal(readLocalRun(store,'p','main'),id);
 saveLocalRun(store,'p','main','');assert.equal(readLocalRun(store,'p','main'),'');
});

test('local version lookup review binds only exact selected rows and explicit phrase',()=>{
 const review={lookupId:id,profile,rows:[row],confirmation:'CHECK LOCAL NPM VERSIONS '+id.slice(0,12)};
 assert(exactVersionReview(review,[row],[row.id]));
 assert(!exactVersionReview({...review,confirmation:'CHECK LOCAL NPM VERSIONS wrong'},[row],[row.id]));
 assert(!exactVersionReview({...review,rows:[{...row,locked:'1.0.0'}]},[row],[row.id]));
 assert(!exactVersionReview({...review,rows:[{...row,name:'different'}]},[row],[row.id]));
 assert(!exactVersionReview(review,[row],[]));
 assert(!exactVersionReview(review,[row],[row.id,row.id]));
 const versions={lookupId:id,rows:[{id:row.id,locked:row.locked,versions:['1.2.0','2.0.0'],recommended:'2.0.0',status:'checked'}]};
 assert(exactVersionResult(versions,review));
 assert(!exactVersionResult({...versions,lookupId:'b'.repeat(64)},review));
 assert(!exactVersionResult({...versions,rows:[{...versions.rows[0],versions:['1.0.0','2.0.0']}]},review));
 assert(!exactVersionResult({...versions,rows:[{...versions.rows[0],versions:['2.0.0','2.0.0']}]},review));
 assert(!exactVersionResult({...versions,rows:[{...versions.rows[0],recommended:'3.0.0'}]},review));
 assert(!exactVersionResult({...versions,rows:[{...versions.rows[0],status:'unavailable'}]},review));
 assert(exactVersionResult({...versions,rows:[{...versions.rows[0],status:'unavailable',versions:[],recommended:null}]},review));
});

test('status-only gates explain historical, wrong branch, stale, dirty, unsupported and malformed reports',()=>{
 const hist={...report,historicalWorkingTree:true,stale:true,workingTreeDirty:true,stored:{...report.stored,report:{...report.stored.report,mode:'working-tree',scope:{...scope,dirty:true}}}};
 assert.match(localNpmGate(hist,'p','main').reason,/working-tree report is read-only/);assert(localNpmGate(hist,'p','main').canRequestPreview);assert(!localNpmEligible(hist,'p','main'));
 const other={...report,stored:{report:{...report.stored.report,scope:{...scope,checkedOut:'dev'}}}};assert.match(localNpmGate(other,'p','main').reason,/not checked out/);assert(!localNpmGate(other,'p','main').canRequestPreview);
 const stale={...report,stale:true,localNpmAvailability:{canPrepare:false,previewOnly:false,reason:'Fresh report required'}};assert.equal(localNpmGate(stale,'p','main').reason,'Fresh report required');assert(!localNpmEligible(stale,'p','main'));
 const dirty={...report,workingTreeDirty:true,localNpmAvailability:{canPrepare:false,previewOnly:true,reason:'Unrelated local changes; preview committed files'}};assert(localNpmGate(dirty,'p','main').canRequestPreview);assert(!localNpmEligible(dirty,'p','main'));
 const unsupported={...report,localNpmAvailability:{canPrepare:false,previewOnly:false,reason:'Only canonical npm v3 lockfile format is supported'}};assert.match(localNpmGate(unsupported,'p','main').reason,/npm v3/);
 assert.match(localNpmGate({...report,localNpmAvailability:null},'p','main').reason,/could not be verified/);
 assert.match(localNpmGate(null,'p','main').reason,/Check updates first/);
});
test('signed committed preview requires distinct consent and permanently refuses apply even after a clean checkout',()=>{
 const dirty={...report,stale:true,workingTreeDirty:true,stored:{...report.stored,localNpmPreviewScan:true,report:{...report.stored.report,scope:{...scope,dirty:true}}},localNpmAvailability:{canPrepare:true,previewOnly:true,reason:'Preview only'}};
 const p={...plan,plan:{...plan.plan,localNpmPreviewOnly:true}};
 assert(localNpmGate(dirty,'p','main').canPrepare);assert(localNpmGate(dirty,'p','main').previewOnly);assert(!localNpmGate(dirty,'p','main').canApply);
 assert(exactPlan(p,dirty,'p','main',selections));assert(!exactPlan(plan,dirty,'p','main',selections));assert(!exactPlan(p,report,'p','main',selections));
 assert(!localNpmEligible({...dirty,stored:{...dirty.stored,localNpmPreviewScan:false}},'p','main'));
 const cleanPreview={...dirty,stored:{...dirty.stored,report:{...dirty.stored.report,scope}}};
 assert(localNpmGate(cleanPreview,'p','main').canPrepare);assert(!localNpmGate(cleanPreview,'p','main').canApply);
 assert(!localNpmEligible({...dirty,stale:false},'p','main'));assert(!localNpmEligible({...dirty,workingTreeDirty:false},'p','main'));
 assert(!localNpmEligible({...dirty,localNpmAvailability:{canPrepare:true,previewOnly:false,reason:'Normal'}},'p','main'));
 assert(!localNpmEligible({...report,stale:true},'p','main'));
 assert.equal(localPlanPhrase(true),'REVIEW COMMITTED NPM PREVIEW');assert.equal(localAuthorizationPhrase(id,true),'AUTHORIZE LOCAL NPM PREVIEW '+id.slice(0,12));assert.equal(localPreparePhrase(id,true),'RUN LOCAL NPM PREVIEW AND TRUSTED CHECKS '+id.slice(0,12));
 const run={runId:id,run:{planId:id,status:'preview_prepared',validation:{state:'passed'},artifacts:{manifest:id,lock:id},lockDelta:[{path:'node_modules/@demo/pkg',before:'1.1.0',after:'2.0.0',metadataChanged:true}]}};
 assert(exactRun(run,id,true));assert(!exactRun(run,id,false));assert(!readyToApply(run));assert(!readyToApply({...run,run:{...run.run,status:'prepared'}},true));
 const status={status:'preview_prepared',runId:id,planId:id,recoveryAvailable:false,canApply:false,previewOnly:true,allowUnrelatedDirty:false};
 assert(exactStatus(status,id));assert(!recoveryAllowed(status,id));assert(!exactStatus({...status,canApply:true},id));assert(!exactStatus({...status,recoveryAvailable:true},id));
});

test('unrelated-dirty application requires distinct signed lane, precise current status and final phrase',()=>{
 const dirty={...report,stale:true,workingTreeDirty:true,stored:{...report.stored,localNpmPreviewScan:true,report:{...report.stored.report,scope:{...scope,dirty:true}}},localNpmAvailability:{canPrepare:true,previewOnly:true,canPrepareDirtyApply:true,reason:'Pair unchanged; explicit local update allowed'}};
 const gate=localNpmGate(dirty,'p','main');
 assert(laneEligible(gate,'dirty'));assert(laneEligible(gate,'preview'));assert(!laneEligible(gate,'normal'));assert(!gate.canApply);
 const dirtyPlan={...plan,plan:{...plan.plan,localNpmAllowUnrelatedDirty:true}};
 const previewPlan={...plan,plan:{...plan.plan,localNpmPreviewOnly:true}};
 assert(exactPlan(dirtyPlan,dirty,'p','main',selections,'dirty'));assert(!exactPlan(dirtyPlan,dirty,'p','main',selections,'preview'));assert(!exactPlan(dirtyPlan,report,'p','main',selections,'dirty'));
 assert(!exactPlan({...dirtyPlan,plan:{...dirtyPlan.plan,localNpmPreviewOnly:true}},dirty,'p','main',selections,'dirty'));
 assert(!exactPlan(previewPlan,dirty,'p','main',selections,'dirty'));assert(!exactPlan(plan,dirty,'p','main',selections,'dirty'));
 assert(!laneEligible(localNpmGate({...dirty,localNpmAvailability:{...dirty.localNpmAvailability,canPrepareDirtyApply:false}},'p','main'),'dirty'));
 assert(!laneEligible(localNpmGate({...dirty,stored:{...dirty.stored,localNpmPreviewScan:false}},'p','main'),'dirty'));
 assert(!laneEligible(localNpmGate({...dirty,stored:{...dirty.stored,report:{...dirty.stored.report,scope}}},'p','main'),'dirty'));
 const run={runId:id,run:{planId:id,status:'prepared',validation:{state:'passed'},artifacts:{manifest:id,lock:id},lockDelta:[{path:'node_modules/@demo/pkg',before:'1.1.0',after:'2.0.0',metadataChanged:true}]}};
 const status={status:'prepared',runId:id,planId:id,canApply:true,recoveryAvailable:false,allowUnrelatedDirty:true,previewOnly:false};
 assert(localApplyAllowed(gate,'dirty',dirtyPlan,run,status));
 assert(!localApplyAllowed(gate,'dirty',dirtyPlan,run,null));assert(!localApplyAllowed(gate,'dirty',dirtyPlan,run,{...status,canApply:false}));
 assert(!localApplyAllowed(gate,'dirty',dirtyPlan,run,{...status,allowUnrelatedDirty:false}));assert(!localApplyAllowed(gate,'dirty',dirtyPlan,run,{...status,planId:'c'.repeat(64)}));
 assert(!localApplyAllowed(gate,'preview',previewPlan,run,status));assert(!localApplyAllowed(gate,'dirty',previewPlan,run,status));
 assert(!localApplyAllowed(localNpmGate(report,'p','main'),'normal',dirtyPlan,run,status));
 assert.equal(localPlanPhrase(false,true),'REVIEW COMMITTED NPM DIRTY APPLY');
 assert.equal(localAuthorizationPhrase(id,false,true),'AUTHORIZE LOCAL NPM DIRTY APPLY '+id.slice(0,12));
 assert.equal(localPreparePhrase(id,false,true),'RUN LOCAL NPM DIRTY APPLY AND TRUSTED CHECKS '+id.slice(0,12));
 assert.equal(localApplyPhrase(id,true),'APPLY COMMITTED NPM '+id.slice(0,12));assert.equal(recoveryPhrase(id,true),'RECOVER COMMITTED NPM '+id.slice(0,12));
 assert(recoveryAllowed({...status,status:'recovery_required',canApply:false,recoveryAvailable:true},id));
});

test('dirty-lane local version lookup binds explicit receipt phrase and result marker only',()=>{
 const dirtyReview={lookupId:id,profile,rows:[row],confirmation:'CHECK COMMITTED NPM DIRTY VERSIONS '+id.slice(0,12),committedDirtyLookup:true};
 assert.equal(localVersionReviewPhrase(true),'REVIEW COMMITTED NPM DIRTY VERSIONS');
 assert(exactVersionReview(dirtyReview,[row],[row.id],true));
 assert(!exactVersionReview(dirtyReview,[row],[row.id],false));
 assert(!exactVersionReview({...dirtyReview,committedDirtyLookup:false},[row],[row.id],true));
 assert(!exactVersionReview({...dirtyReview,confirmation:'CHECK LOCAL NPM VERSIONS '+id.slice(0,12)},[row],[row.id],true));
 const result={lookupId:id,committedDirtyLookup:true,rows:[{id:row.id,locked:row.locked,versions:['1.2.0','2.0.0'],recommended:'2.0.0',status:'checked'}]};
 assert(exactVersionResult(result,dirtyReview));
 assert(!exactVersionResult({...result,committedDirtyLookup:false},dirtyReview));
 assert(!exactVersionResult({...result,committedDirtyLookup:undefined},dirtyReview));
 const normal={...dirtyReview,confirmation:'CHECK LOCAL NPM VERSIONS '+id.slice(0,12),committedDirtyLookup:undefined};
 assert(exactVersionReview(normal,[row],[row.id]));assert(!exactVersionResult(result,normal));
 assert(exactVersionResult({...result,committedDirtyLookup:undefined},normal));
});

test('verified lookup prefills only selected blank targets and never overwrites choices',()=>{
 const result={lookupId:id,rows:[
  {id:'blank',locked:'1.0.0',status:'checked',versions:['2.0.0'],recommended:'2.0.0'},
  {id:'chosen',locked:'1.0.0',status:'checked',versions:['2.0.0'],recommended:'2.0.0'},
  {id:'unavailable',locked:'1.0.0',status:'unavailable',versions:[],recommended:null},
  {id:'unselected',locked:'1.0.0',status:'checked',versions:['2.0.0'],recommended:'2.0.0'}
 ]};
 assert.deepEqual(prefillRecommendedTargets({blank:'',chosen:'1.2.0',unavailable:''},result),{blank:'2.0.0',chosen:'1.2.0',unavailable:''});
});

test('dirty lane supports 32 selected updates in two explicit 20-name maximum lookup batches',()=>{
 const rows=Array.from({length:32},(_,i)=>({...row,id:'dependency:'+i,name:'pkg-'+i}));
 const blank=rows.map(r=>({id:r.id,target:''}));
 assert.equal(localSelectionLimit('dirty'),100);assert.equal(localSelectionLimit('normal'),20);assert.equal(localSelectionLimit('preview'),20);
 assert.equal(nextLocalVersionBatch(blank,'dirty',new Set()).length,20);
 assert.deepEqual(nextLocalVersionBatch(blank,'normal',new Set()),[]);
 assert.deepEqual(nextLocalVersionBatch(blank,'preview',new Set()),[]);
 assert(!validLocalSelections(rows,blank,'dirty'));
 const firstIds=nextLocalVersionBatch(blank,'dirty',new Set());
 const firstResult={lookupId:id,committedDirtyLookup:true,rows:firstIds.map((id,i)=>({id,locked:'1.1.0',status:i===0?'unavailable':'checked',versions:i===0?[]:['2.0.0'],recommended:i===0?null:'2.0.0'}))};
 let targets=Object.fromEntries(blank.map(s=>[s.id,s.target]));
 // One explicitly entered target after review is retained.
 targets[firstIds[1]]='1.2.0';
 targets=prefillRecommendedTargets(targets,firstResult);
 assert.equal(targets[firstIds[0]],'');assert.equal(targets[firstIds[1]],'1.2.0');assert.equal(targets[firstIds[2]],'2.0.0');
 const selected=rows.map(r=>({id:r.id,target:targets[r.id]})),attempted=new Set(firstIds);
 const secondIds=nextLocalVersionBatch(selected,'dirty',attempted);
 assert.equal(secondIds.length,12);assert(!secondIds.includes(firstIds[0]));
 const secondReview={lookupId:id,profile,rows:rows.filter(r=>secondIds.includes(r.id)),confirmation:'CHECK COMMITTED NPM DIRTY VERSIONS '+id.slice(0,12),committedDirtyLookup:true};
 assert(exactVersionReview(secondReview,rows,secondIds,true));
 assert(!exactVersionReview(secondReview,rows,[...secondIds.slice(0,11),firstIds[0]],true));
 const secondResult={lookupId:id,committedDirtyLookup:true,rows:secondIds.map(id=>({id,locked:'1.1.0',status:'checked',versions:['2.0.0'],recommended:'2.0.0'}))};
 targets=prefillRecommendedTargets(targets,secondResult);
 assert.equal(targets[firstIds[1]],'1.2.0');
 assert(!validLocalSelections(rows,rows.map(r=>({id:r.id,target:targets[r.id]})),'dirty'));
 assert.deepEqual(nextLocalVersionBatch(rows.map(r=>({id:r.id,target:targets[r.id]})),'dirty',new Set([...firstIds,...secondIds])),[]);
 targets[firstIds[0]]='1.2.0'; // explicit manual target for unavailable row
 const exact=rows.map(r=>({id:r.id,target:targets[r.id]}));
 assert(validLocalSelections(rows,exact,'dirty'));assert(!validLocalSelections(rows,exact,'normal'));assert(!validLocalSelections(rows,exact,'preview'));
 const excessive=Array.from({length:101},(_,i)=>({...row,id:'extra:'+i}));
 assert(!validLocalSelections(excessive,excessive.map(r=>({id:r.id,target:'2.0.0'})),'dirty'));
});
