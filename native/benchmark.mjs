// Local startup smoke benchmark; not a claim about full scans, memory or network speed.
import fs from 'node:fs';
import path from 'node:path';
import {execFileSync} from 'node:child_process';
import {performance} from 'node:perf_hooks';
import {fileURLToPath} from 'node:url';
const here=fileURLToPath(new URL('.',import.meta.url));
const exe=path.join(here,'target','release',process.platform==='win32'?'branchmint-native.exe':'branchmint-native');
const legacy=path.join(here,'..','src','cli.mjs');
function median(command,args){
 const samples=[];
 for(let i=0;i<6;i++){
  const start=performance.now();execFileSync(command,args,{stdio:'ignore',windowsHide:true,timeout:10000});
  if(i)samples.push(performance.now()-start);
 }
 samples.sort((a,b)=>a-b);
 return Math.round(samples[2]);
}
console.log(JSON.stringify({releaseExecutableBytes:fs.statSync(exe).size,nativeHelpStartupMedianMs:median(exe,['--help']),jsHelpStartupMedianMs:median(process.execPath,[legacy,'--help']),samplesPerRuntime:5,scope:'Local process startup + help only; warmup excluded; not full scan or memory benchmark.'},null,2));
