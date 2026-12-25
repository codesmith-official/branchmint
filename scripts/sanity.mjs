import fs from 'node:fs';
import path from 'node:path';
import {execFileSync,spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';

const root=fileURLToPath(new URL('..',import.meta.url));
const push=process.argv.includes('--push');
const live=push||process.argv.includes('--live');
// Git hooks may export GIT_DIR/GIT_INDEX_FILE: never let fixture commands inherit them.
const childEnv={...process.env};for(const key of Object.keys(childEnv))if(/^GIT_/i.test(key)||key==='NODE_OPTIONS')delete childEnv[key];
function run(command,args,opts={}){
 console.log('\n[Sanity] '+command+' '+args.join(' '));
 const result=spawnSync(command,args,{cwd:root,env:childEnv,stdio:'inherit',windowsHide:true,...opts});
 if(result.error||result.status!==0)throw new Error('Check failed: '+command+' '+args.join(' '));
}
function git(...args){return execFileSync('git',args,{cwd:root,env:childEnv,encoding:'utf8',maxBuffer:16*1024*1024,stdio:['ignore','pipe','pipe']})}
function verifyFiles(){
 const names=[...new Set(git('ls-files','--cached','--others','--exclude-standard','-z').split('\0').filter(Boolean))];
 const forbidden=/(^|\/)(node_modules|\.branchmint[^/]*|\.git)(\/|$)|(^|\/)\.env(?:\.|$)|\.(?:pem|p12|pfx|key)$/i;
 const secretPatterns=[/-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----/,/\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{30,}\b/,/\bgithub_pat_[A-Za-z0-9_]{30,}\b/,/\bxox[baprs]-[A-Za-z0-9-]{20,}\b/,/\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/];
 for(const name of names){
  const full=path.join(root,name);
  if(forbidden.test(name)&&!name.endsWith('/.env.example')&&name!=='.env.example')throw new Error('Forbidden repository artifact: '+name);
  if(!fs.existsSync(full))continue;
  const stat=fs.lstatSync(full);
  if(!stat.isFile()||stat.isSymbolicLink())throw new Error('Unexpected non-regular repository file: '+name);
  if(stat.size>8*1024*1024)throw new Error('Oversized repository file: '+name);
  // A small high-confidence screen; not an exhaustive secret scanner. Never print matched values.
  if(/\.(?:mjs|cjs|js|ts|mts|json|md|ya?ml|txt|html|css|rs|toml|ps1|sh)$/.test(name)||name.startsWith('.githooks/')){
   const value=fs.readFileSync(full,'utf8');if(secretPatterns.some(pattern=>pattern.test(value)))throw new Error('Possible credential in '+name);
  }
  if(/\.(?:mjs|cjs|js)$/.test(name))run(process.execPath,['--check',full]);
  if(name.endsWith('.json'))JSON.parse(fs.readFileSync(full,'utf8'));
 }
 console.log('[Sanity] Checked '+names.length+' repository paths and high-confidence credential patterns.');
}
try{
 if(push&&git('status','--porcelain','--untracked-files=all').trim())throw new Error('Pre-push requires a clean working tree.');
 run('git',['diff','--check']);
 run('git',['diff','--cached','--check']);
 verifyFiles();
 run(process.execPath,[path.join(root,'node_modules','typescript','bin','tsc'),'--project','tsconfig.json','--noEmit']);
 run(process.execPath,[path.join(root,'node_modules','typescript','bin','tsc'),'--project','apps/portal/tsconfig.json','--noEmit']);
 run(process.execPath,[path.join(root,'node_modules','vite','bin','vite.js'),'build'],{cwd:path.join(root,'apps','portal')});
 run(process.execPath,[path.join(root,'scripts','test.mjs')]);
 if(live)run(process.execPath,['--test','integration/live.mjs']);
 // Native migration is gated in the same pre-push check as the JS reference.
 run(process.execPath,[path.join(root,'native','check.mjs'),...(live?['--live']:[])]);
 run(process.execPath,[path.join(root,'native','parity-scanner.mjs')]);
 run(process.execPath,[path.join(root,'native','portal-smoke.mjs')]);
 if(push&&git('status','--porcelain','--untracked-files=all').trim())throw new Error('Tests changed repository state.');
 console.log('\n[Sanity] PASS'+(live?' (including live public npm fixture)':''));
}catch(error){console.error('\n[Sanity] BLOCKED: '+error.message);process.exitCode=1}
