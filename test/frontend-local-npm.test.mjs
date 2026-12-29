import test from 'node:test';
import assert from 'node:assert/strict';
import {forward,localNpmEligible,localRows,validProfile,exactPlan,exactRun,readyToApply,exactStatus,recoveryAllowed,recoveryPhrase,readLocalRun,saveLocalRun,exactVersionReview,exactVersionResult,localReviewReason} from '../apps/portal/src/local-npm-upgrade-model.ts';
const id='a'.repeat(64),commit='b'.repeat(40),scope={repo:'/fixture',branch:'main',checkedOut:'main',commit,dirty:false};
const row={id:'dependencies:@demo/pkg',category:'dependencies',name:'@demo/pkg',declared:'^1.0.0',locked:'1.1.0'};
const report={scanId:id,stale:false,workingTreeDirty:false,stored:{report:{mode:'committed',ecosystem:'npm',rootNode:true,scope,project:{id:'p'},rows:[row]}}};
const selections=[{id:row.id,target:'2.0.0'}];
const profile={defaultRegistry:'https://registry.npmjs.org/',scopedRegistries:{'@demo':'https://private.example.invalid/npm/'},credentialRegistries:['https://private.example.invalid/npm/'],credentialEnvironment:['NPM_TOKEN'],fingerprint:id,runtimeNode:'/fixture/node',runtimeCli:'/fixture/npm-cli.js',runtimeFingerprint:id};
const plan={planId:id,plan:{scope,scanId:id,project:{id:'p'},sourceDigests:{manifest:id,lock:id},localNpm:profile,changes:[{id:row.id,name:row.name,category:row.category,from:row.locked,target:'2.0.0'}]}};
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
