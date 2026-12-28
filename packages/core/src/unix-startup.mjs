// @ts-check
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {assertRealDirectory,readSmall,idFor} from './artifact-store.mjs';

/** @param {string} v */
function xml(v){if(/[\x00-\x1f]/.test(v))throw new Error('Invalid startup path.');return v.replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;').replace(/'/g,'&apos;')}
/** @param {string} v */
function unitQuote(v){if(/[\x00-\x1f]/.test(v))throw new Error('Invalid startup path.');return '"'+v.replace(/\\/g,'\\\\').replace(/"/g,'\\"').replace(/%/g,'%%').replace(/\$/g,'$$$$')+'"'}
/** WorkingDirectory is a literal path, never an ExecStart token. @param {string} v */
function unitDirectory(v){if(/[\x00-\x1f]/.test(v)||/\s$/.test(v)||v.endsWith('\\'))throw new Error('Ambiguous systemd working directory.');return v.replace(/%/g,'%%')}
/** @param {string} file */
function regular(file){const f=fs.realpathSync.native(file);if(!fs.statSync(f).isFile())throw new Error('Invalid worker executable or entrypoint.');return f}
/** @param {string} stateDir @param {{platform?:'linux'|'darwin',home?:string,uid?:number,node?:string,entry?:string}} [options] */
export function unixStartupPlan(stateDir,options={}){
 const platform=options.platform??process.platform;if(platform!=='linux'&&platform!=='darwin')throw new Error('User startup is not supported on this OS.');
 const home=assertRealDirectory(fs.realpathSync.native(options.home??os.homedir())),state=assertRealDirectory(fs.realpathSync.native(stateDir));
 const node=regular(options.node??process.execPath),entry=regular(options.entry??fileURLToPath(new URL('../../../src/cli.mjs',import.meta.url))),uid=options.uid??process.getuid?.();
 if(!Number.isInteger(uid)||uid===undefined||uid<=0)throw new Error('Startup requires a non-root signed-in user.');
 const suffix=idFor({state,entry}).slice(0,16),args=[node,entry,'worker-watch','--state-dir',state],workingDir=path.dirname(entry);
 if(platform==='darwin'){
  const label='com.codesmith.branchmint.'+suffix,dir=path.join(home,'Library','LaunchAgents'),file=path.join(dir,label+'.plist');
  const content='<?xml version="1.0" encoding="UTF-8"?>\n<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n<plist version="1.0"><dict>\n<key>Label</key><string>'+xml(label)+'</string>\n<key>ProgramArguments</key><array>'+args.map(v=>'<string>'+xml(v)+'</string>').join('')+'</array>\n<key>WorkingDirectory</key><string>'+xml(workingDir)+'</string>\n<key>RunAtLoad</key><true/>\n<key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>\n<key>ThrottleInterval</key><integer>30</integer>\n</dict></plist>\n';
  return {platform,name:label,home,uid,dir,file,content,node,entry,stateDir:state};
 }
 const name='branchmint-'+suffix+'.service',dir=path.join(home,'.config','systemd','user'),file=path.join(dir,name);
 const content='[Unit]\nDescription=BranchMint local worker\n\n[Service]\nType=simple\nExecStart='+args.map(unitQuote).join(' ')+'\nWorkingDirectory='+unitDirectory(workingDir)+'\nRestart=on-failure\nRestartSec=30\nNoNewPrivileges=true\n\n[Install]\nWantedBy=default.target\n';
 return {platform,name,home,uid,dir,file,content,node,entry,stateDir:state};
}
/** @typedef {ReturnType<typeof unixStartupPlan>} Plan */
/** @typedef {'status'|'enable'|'disable'} Action */
/** @typedef {{status:number|null,stdout:string,stderr:string,error?:boolean}} Result */
/** @typedef {(command:string,args:string[])=>Result} Executor */
/** @type {Executor} */
const execute=(command,args)=>{const r=spawnSync(command,args,{encoding:'utf8',timeout:20000,maxBuffer:65536,stdio:['ignore','pipe','pipe']});return {status:r.status,stdout:r.stdout??'',stderr:r.stderr??'',error:!!r.error}};
/** @param {Plan} plan @param {boolean} create */
function safeDir(plan,create){
 const relative=path.relative(plan.home,plan.dir);
 if(!relative||relative.startsWith('..')||path.isAbsolute(relative))throw new Error('Startup directory outside home.');
 let cursor=plan.home;
 for(const part of relative.split(path.sep)){
  cursor=path.join(cursor,part);
  if(!fs.existsSync(cursor)){if(!create)return false;try{fs.mkdirSync(cursor,{mode:0o700})}catch(e){if(!(e instanceof Error&&'code'in e&&e.code==='EEXIST'))throw e}}
  assertRealDirectory(cursor);
 }
 return true;
}
/** @param {Plan} p */
function match(p){return safeDir(p,false)&&fs.existsSync(p.file)?readSmall(p.file).equals(Buffer.from(p.content,'utf8')):null}
/** @param {Result} r */
function requireOk(r){if(r.error||r.status!==0)throw new Error('User startup service operation failed; inspect startup-status. No elevation requested.')}
 /** @param {Plan} p @param {Executor} run */
function inspect(p,run){
 if(p.platform==='darwin'){
  const result=run('/bin/launchctl',['print','gui/'+p.uid+'/'+p.name]);
  if(!result.error&&result.status===0)return {active:true,enabled:true};
  if(!result.error&&/could not find (?:specified )?service/i.test(result.stderr+result.stdout))return {active:false,enabled:false};
  throw new Error('LaunchAgent status unavailable.');
 }
 const a=run('/usr/bin/systemctl',['--user','is-active',p.name]),e=run('/usr/bin/systemctl',['--user','is-enabled',p.name]);
 const missing=!e.error&&!e.stdout.trim()&&/unit file .* does not exist|no such file or directory/i.test(e.stderr)&&!/failed to connect to bus/i.test(e.stderr);
 if(a.error||e.error||!['active','inactive','failed','unknown','activating','deactivating'].includes(a.stdout.trim())||(!missing&&!['enabled','disabled','not-found','static'].includes(e.stdout.trim())))throw new Error('systemd user service status unavailable.');
 return {active:['active','activating','deactivating'].includes(a.stdout.trim()),enabled:e.stdout.trim()==='enabled'};
}
/** @param {Plan} p @param {Action} action @param {string} confirmation @param {Executor} [run] */
export function manageUnixStartup(p,action,confirmation,run=execute){
 if(action!=='status'&&confirmation!==(action==='enable'?'ENABLE':'DISABLE')+' BRANCHMINT STARTUP')throw new Error('Startup confirmation mismatch.');
 let matches=match(p);
 if(matches===false)throw new Error('Existing startup file conflicts with BranchMint; no changes made.');
 const info=inspect(p,run);
 if(matches===null&&(info.active||info.enabled))throw new Error('Orphaned startup service requires inspection; no changes made.');
 if(action==='status')return {task:p.name,configured:matches===true,matches:matches===true,state:info.active?'active':'inactive',enabled:info.enabled};
 if(action==='enable'){
  safeDir(p,true);
  if(matches===null){fs.writeFileSync(p.file,p.content,{mode:0o600,flag:'wx'});matches=match(p)}
  if(!matches)throw new Error('Startup file readback failed.');
  if(p.platform==='darwin'){if(!info.active)requireOk(run('/bin/launchctl',['bootstrap','gui/'+p.uid,p.file]));}
  else{requireOk(run('/usr/bin/systemctl',['--user','daemon-reload']));requireOk(run('/usr/bin/systemctl',['--user','enable','--now',p.name]));}
  const after=inspect(p,run);if(!after.active||!after.enabled)throw new Error('Startup service not verified; inspect startup-status.');
  return {task:p.name,configured:true,matches:true,state:'active',enabled:true};
 }
 if(matches){
  if(p.platform==='darwin'){if(info.active)requireOk(run('/bin/launchctl',['bootout','gui/'+p.uid+'/'+p.name]));}
  else{requireOk(run('/usr/bin/systemctl',['--user','disable','--now',p.name]));}
  const after=inspect(p,run);if(after.active||after.enabled)throw new Error('Startup service still active or enabled.');
  if(match(p)!==true)throw new Error('Startup file changed during removal.');fs.unlinkSync(p.file);
  if(p.platform==='linux')requireOk(run('/usr/bin/systemctl',['--user','daemon-reload']));
 }
 return {task:p.name,configured:false,matches:false,state:'removed',enabled:false};
}
