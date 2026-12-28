// Explicit synthetic public-registry fixtures only. Separately qualified cloud
// runtimes need their specific approval and fixture setup; never set those guards here.
export function publicLiveCommands(platform){
 const base=['test','--locked','-j','2'];
 const tail=['--','--ignored','--exact','--test-threads=1'];
 const lib=['registry::tests::live_public_package','registry::tests::live_large_public_package','resolution::tests::live_native_preparation','resolution::tests::live_native_compatibility_repair'];
 const commands=lib.map(name=>[...base,'--lib',name,...tail]);
 if(platform==='linux')commands.push([...base,'--test','framework_matrix','--','--ignored','--nocapture','--test-threads=1']);
 return commands;
}
export function publicNugetLiveCommand(){
 return ['test','--locked','-j','2','--test','runtime_nuget_fixture','live_public_newtonsoft_gzip_registration_and_report','--','--ignored','--exact','--test-threads=1'];
}
