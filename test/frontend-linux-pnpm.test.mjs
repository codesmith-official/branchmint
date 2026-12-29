import test from 'node:test';
import assert from 'node:assert/strict';
import {upgradeEligibility,canApproveCandidate,canApplyCandidate,qualifiedManagers} from '../apps/portal/src/alternate-upgrade-model.ts';
const row={id:'dependencies:is-number',category:'dependencies',name:'is-number',declared:'6.0.0',locked:'6.0.0',recommended:'7.0.0',status:'update_available',registryEvidence:'implicit_pnpm'};
function fixture(manager='pnpm',version='9.18.0',platform='linux') {
 const ecosystem=manager==='yarnBerry'?'yarn':manager,c=qualifiedManagers[manager],scope={repo:'/fixture',branch:'main',checkedOut:'main',commit:'abcdef',dirty:false};
 return {scanId:'abc123',stored:{report:{scope,mode:'committed',ecosystem,rootNode:true,summary:{total:1,unchecked:0},rows:[{...row,registryEvidence:'implicit_'+ecosystem}]}},complete:true,stale:false,workingTreeDirty:false,ignored:[],upgradeReadiness:{[manager]:{state:'approval_available',enabled:true,adapter:c.adapter,platform,expectedVersion:platform==='linux'&&manager==='pnpm'?'9.x':c.version,reason:'Fixture qualified'}},upgradeScope:{eligible:true,adapter:c.adapter,platform,expectedVersion:version,packageManager:ecosystem+'@'+version,manifestPath:c.manifest,lockPath:c.lock,lockKind:c.lockKind,projectId:'fixture',root:'.',scanId:'abc123',branch:'main',commit:'abcdef'}};
}
function gate(r){return upgradeEligibility(r,'main',true,'fixture')}
test('Linux enables exact stable root pnpm v9 and qualified exact Yarn/Bun pins only when backend readiness and scope agree',()=>{
 for(const v of ['9.0.0','9.15.9','9.18.0']) { const g=gate(fixture('pnpm',v));assert.equal(g.allowed,true);assert.equal(g.expectedVersion,v);assert.equal(g.platform,'linux'); }
 for(const v of ['9.x','9.1','9.01.1','9.1.1-beta','10.0.0','^9.2.3'])assert.equal(gate(fixture('pnpm',v)).allowed,false);
 const r=fixture();assert.equal(gate({...r,upgradeReadiness:{pnpm:{...r.upgradeReadiness.pnpm,enabled:false}}}).allowed,false);
 for(const s of [{platform:'windows'},{packageManager:'pnpm@9.17.0'},{branch:'dev'},{scanId:'foreign'},{projectId:'foreign'},{root:'child'}])assert.equal(gate({...r,upgradeScope:{...r.upgradeScope,...s}}).allowed,false);
 assert.equal(gate({...r,stale:true}).allowed,false);assert.equal(gate({...r,workingTreeDirty:true}).allowed,false);
 assert.equal(gate(fixture('yarn','1.22.22','linux')).allowed,true);assert.equal(gate(fixture('bun','1.5.0','linux')).allowed,true);
 assert.equal(gate(fixture('yarn','4.19.0','linux')).allowed,false);assert.equal(gate(fixture('bun','1.5.1','linux')).allowed,false);
 for(const manager of ['yarn','bun']){const r=fixture(manager,qualifiedManagers[manager].version);assert.equal(gate({...r,upgradeScope:{...r.upgradeScope,lockKind:'unsupported'}}).allowed,false);}
});
test('Windows remains report-only; candidate runtime must match exact report scope',()=>{
 for(const manager of ['pnpm','yarn','bun'])assert.equal(gate(fixture(manager,qualifiedManagers[manager].version,'windows')).allowed,false);
 assert.equal(gate(fixture('pnpm','9.18.0','windows')).allowed,false);
 const r=fixture(),g=gate(r),c={canApprove:true,canApply:true,status:'validated',validationId:'validation',validation:{baselinePassed:true,updatedPassed:true,runtimeVersion:'9.18.0'},review:{target:{adapter:'pnpmV9',root:'.',manifestPath:'package.json',lockPath:'pnpm-lock.yaml'},scope:r.stored.report.scope}};
 assert(canApproveCandidate(c,g,r));assert(canApplyCandidate(c,g,r));
 assert(!canApplyCandidate({...c,validation:{...c.validation,runtimeVersion:'9.15.9'}},g,r));
 assert(!canApproveCandidate(c,gate({...r,stale:true}),r));
});

test('Berry requires independent explicit readiness plus exact Linux v4.19.0 lock scope; no Classic inference',()=>{
 const r=fixture('yarnBerry','4.19.0');assert(gate(r).allowed);assert.equal(gate(r).manager,'yarnBerry');
 assert(!gate({...r,upgradeReadiness:{yarn:fixture('yarn','1.22.22').upgradeReadiness.yarn}}).allowed);
 assert(!gate({...r,upgradeReadiness:{yarnBerry:{...r.upgradeReadiness.yarnBerry,enabled:false,state:'qualification_pending'}}}).allowed);
 assert(!gate({...r,upgradeScope:{...r.upgradeScope,adapter:'yarnClassic'}}).allowed);
 for(const v of ['4.18.0','4.19.1','4.x'])assert(!gate(fixture('yarnBerry',v)).allowed);
 for(const platform of ['windows','macos'])assert(!gate(fixture('yarnBerry','4.19.0',platform)).allowed);
 const c={canApprove:true,canApply:true,status:'validated',validationId:'validation',validation:{baselinePassed:true,updatedPassed:true,runtimeVersion:'4.19.0'},review:{target:{adapter:'yarnBerry',root:'.',manifestPath:'package.json',lockPath:'yarn.lock'},scope:r.stored.report.scope}};
 assert(canApproveCandidate(c,gate(r),r));assert(canApplyCandidate(c,gate(r),r));assert(!canApplyCandidate({...c,review:{...c.review,target:{...c.review.target,adapter:'yarnClassic'}}},gate(r),r));
});
