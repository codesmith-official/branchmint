import {test} from 'node:test';
import assert from 'node:assert/strict';
import {publicLiveCommands,publicNugetLiveCommand} from '../native/live-test-plan.mjs';

test('live native selection runs only named public fixtures and Linux framework matrix',()=>{
 const expected=['registry::tests::live_public_package','registry::tests::live_large_public_package','resolution::tests::live_native_preparation','resolution::tests::live_native_compatibility_repair'];
 for(const platform of ['win32','darwin','linux']){
  const args=publicLiveCommands(platform);
  assert.equal(args.length,platform==='linux'?5:4);
  assert.deepEqual(args.slice(0,4).map(x=>x[x.indexOf('--lib')+1]),expected);
  for(const entry of args.slice(0,4)){assert(entry.includes('--ignored'));assert(entry.includes('--exact'));assert(entry.includes('--lib'))}
  if(platform==='linux')assert.deepEqual(args[4],['test','--locked','-j','2','--test','framework_matrix','--','--ignored','--nocapture','--test-threads=1']);
  assert(!args.flat().some(x=>/cloud|synthetic_exact_release_client|BRANCHMINT_APPROVED/.test(x)));
 }
 assert.deepEqual(publicNugetLiveCommand(),['test','--locked','-j','2','--test','runtime_nuget_fixture','live_public_newtonsoft_gzip_registration_and_report','--','--ignored','--exact','--test-threads=1']);
});
