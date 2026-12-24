import test from 'node:test';
import assert from 'node:assert/strict';
import {summarizeRows,matchWorkspace} from '../apps/portal/src/report-model.ts';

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
