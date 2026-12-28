// Development commands only; no installs, execution-policy modifications, or global state changes.
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import crypto from 'node:crypto';
import {execFileSync,spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {publicLiveCommands,publicNugetLiveCommand} from './live-test-plan.mjs';
const root=fileURLToPath(new URL('.',import.meta.url));
const env={...process.env};
for(const k of Object.keys(env))if(/^GIT_/i.test(k)||k==='NODE_OPTIONS')delete env[k];
const win=process.platform==='win32';
const bin=path.join(os.homedir(),'.cargo','bin');
const cargo=win&&fs.existsSync(path.join(bin,'cargo.exe'))?path.join(bin,'cargo.exe'):'cargo';
const rustc=win&&fs.existsSync(path.join(bin,'rustc.exe'))?path.join(bin,'rustc.exe'):'rustc';
const toolchain=[];
const dlltool=win&&env.LOCALAPPDATA?path.join(env.LOCALAPPDATA,'BranchMintBuild','llvm','llvm-dlltool.exe'):null;
if(dlltool&&fs.existsSync(dlltool)){
 toolchain.push('+stable-x86_64-pc-windows-gnu');
 const sysroot=execFileSync(rustc,[...toolchain,'--print','sysroot'],{env,encoding:'utf8',windowsHide:true}).trim();
 const base=path.join(sysroot,'lib','rustlib','x86_64-pc-windows-gnu','bin');
 const digest=file=>crypto.createHash('sha256').update(fs.readFileSync(file)).digest('hex');
 if(digest(dlltool)!==digest(path.join(base,'llvm-ar.exe')))throw Error('Development LLVM dlltool differs from installed official LLVM tool');
 const pathKey=Object.keys(env).find(x=>x.toLowerCase()==='path')||'PATH';
 env[pathKey]=[base,path.join(base,'gcc-ld'),path.join(base,'self-contained'),bin,env[pathKey]||''].join(path.delimiter);
 env.CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER=path.join(base,'gcc-ld','ld.lld.exe');
 env.CARGO_ENCODED_RUSTFLAGS=['-C','dlltool='+dlltool,'-C','linker-flavor=ld'].join(String.fromCharCode(31));
 env.CARGO_ENCODED_RUSTDOCFLAGS=env.CARGO_ENCODED_RUSTFLAGS;
}
const run=(args)=>{console.log('[Native] cargo '+[...toolchain,...args].join(' '));const r=spawnSync(cargo,[...toolchain,...args],{cwd:root,env,stdio:'inherit',windowsHide:true});if(r.error||r.status!==0)throw Error('Native check failed: '+args.join(' '));};
if(process.argv.includes('--release'))run(['build','--release','--locked','-j','2']);
else {
 run(['fmt','--','--check']);
 run(['clippy','--locked','--all-targets','-j','2','--','-D','warnings']);
 if(process.argv.includes('--onboarding')) {
  run(['test','--locked','-j','2','--lib','delivery::tests::durable_delivery_dedup_and_timed_retry']);
  run(['test','--locked','-j','2','--lib','portal::tests']);
  run(['test','--locked','-j','2','--test','scanner','native_mcp_official_sdk_stdio_scope_and_chat_setup']);
 } else run(['test','--locked','-j','2']);
 if(process.argv.includes('--live')){
  for(const args of publicLiveCommands(process.platform))run(args);
  console.log('[Native] Separate cloud-runtime qualification and exact-client consent fixtures were not selected; use their explicitly approved runtime setup.');
  if(process.platform!=='linux')console.log('[Native] Framework matrix requires GitHub-hosted Linux; not selected on this host.');
  if(!process.argv.includes('--live-nuget'))console.log('[Native] Separate public NuGet live probe not selected (--live-nuget).');
 }
 if(process.argv.includes('--live-nuget'))run(publicNugetLiveCommand());
}
console.log('Native checks PASS');
