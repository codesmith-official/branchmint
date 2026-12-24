// @ts-check
import fs from 'node:fs';
import path from 'node:path';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {idFor,assertRealDirectory} from './artifact-store.mjs';

/** @param {string} value */
function quoteWin(value){
 if(/[\x00\r\n"]/.test(value))throw new Error('Invalid startup path.');
 return '"'+value.replace(/(\\+)$/,'$1$1')+'"';
}
/** @param {string} file */
function regular(file){const f=fs.realpathSync.native(file);if(!fs.statSync(f).isFile())throw new Error('Invalid worker executable or entrypoint.');return f}
/** @param {string} stateDir @param {{node?:string,entry?:string}} [paths] */
export function startupPlan(stateDir,paths={}){
 if(process.platform!=='win32')throw new Error('Native startup registration is currently supported on Windows only.');
 const state=assertRealDirectory(fs.realpathSync.native(stateDir)),node=regular(paths.node??process.execPath),entry=regular(paths.entry??fileURLToPath(new URL('../../../src/cli.mjs',import.meta.url)));
 if(!path.isAbsolute(state)||!path.isAbsolute(node)||!path.isAbsolute(entry))throw new Error('Startup paths must be absolute.');
 const name='BranchMint-'+idFor({state,entry}).slice(0,16),workingDir=path.dirname(entry),args=quoteWin(entry)+' worker-watch --state-dir '+quoteWin(state);
 const payload=Buffer.from(JSON.stringify({node,args,workingDir}),'utf8').toString('base64');
 const launch=`
$ErrorActionPreference='Stop'
$p=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('${payload}')) | ConvertFrom-Json
$child=Start-Process -FilePath $p.node -ArgumentList $p.args -WorkingDirectory $p.workingDir -WindowStyle Hidden -PassThru -Wait
exit $child.ExitCode
`;
 const execute=path.join(process.env.SystemRoot||'C:\\Windows','System32','WindowsPowerShell','v1.0','powershell.exe');
 return {name,node,entry,stateDir:state,workingDir,execute,arguments:'-NoLogo -NoProfile -NonInteractive -WindowStyle Hidden -EncodedCommand '+Buffer.from(launch,'utf16le').toString('base64')};
}
/** @typedef {ReturnType<typeof startupPlan>} StartupPlan */
/** @typedef {'status'|'enable'|'disable'} StartupAction */
export const TASK_SCRIPT=`
$ErrorActionPreference='Stop'
try{
 $p=[Console]::In.ReadToEnd() | ConvertFrom-Json
 $identity=[Security.Principal.WindowsIdentity]::GetCurrent(); $user=$identity.Name; $sid=$identity.User.Value
 function MatchesTask($task,$plan){
  if($null -eq $task){return $false}
  return (@($task.Actions).Count -eq 1 -and $task.Actions[0].Execute -eq $plan.execute -and $task.Actions[0].Arguments -ceq $plan.arguments -and $task.Actions[0].WorkingDirectory -eq $plan.workingDir -and $task.Principal.LogonType -eq 'Interactive' -and $task.Principal.RunLevel -eq 'Limited' -and ($task.Principal.UserId -eq $user -or $task.Principal.UserId -eq $sid) -and @($task.Triggers).Count -eq 1 -and $task.Triggers[0].CimClass.CimClassName -eq 'MSFT_TaskLogonTrigger' -and ($task.Triggers[0].UserId -eq $user -or $task.Triggers[0].UserId -eq $sid))
 }
 $existing=$null
 try{$existing=Get-ScheduledTask -TaskName $p.plan.name -TaskPath '\\' -ErrorAction Stop}catch{if($_.CategoryInfo.Category -ne 'ObjectNotFound'){throw}}
 $matches=$false
 if($null -ne $existing){
  $matches=MatchesTask $existing $p.plan
 }
 if($p.action -eq 'status'){
  [Console]::Out.Write((@{configured=($null -ne $existing);matches=$matches;state=if($existing){[string]$existing.State}else{'Missing'}} | ConvertTo-Json -Compress));exit 0
 }
 if($existing -and !$matches){throw 'Existing task does not match this installation; no change.'}
 if($p.action -eq 'enable'){
  if(!$existing){
   $action=New-ScheduledTaskAction -Execute $p.plan.execute -Argument $p.plan.arguments -WorkingDirectory $p.plan.workingDir
   $trigger=New-ScheduledTaskTrigger -AtLogOn -User $user
   $principal=New-ScheduledTaskPrincipal -UserId $user -LogonType Interactive -RunLevel Limited
   $settings=New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -StartWhenAvailable -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)
   Register-ScheduledTask -TaskName $p.plan.name -TaskPath '\\' -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Description 'BranchMint local worker; runs only as the signed-in user.' | Out-Null
  }
  $new=Get-ScheduledTask -TaskName $p.plan.name -TaskPath '\\'
  if(!(MatchesTask $new $p.plan)){throw 'Registered task did not match intended action.'}
  if($new.State -ne 'Running'){Start-ScheduledTask -TaskName $p.plan.name -TaskPath '\\'}
  [Console]::Out.Write((@{configured=$true;matches=$true;state='Start requested'} | ConvertTo-Json -Compress));exit 0
 }
 if($p.action -eq 'disable'){
  if($existing){if($existing.State -eq 'Running'){Stop-ScheduledTask -TaskName $p.plan.name -TaskPath '\\'};Unregister-ScheduledTask -TaskName $p.plan.name -TaskPath '\\' -Confirm:$false}
  [Console]::Out.Write((@{configured=$false;matches=$false;state='Removed'} | ConvertTo-Json -Compress));exit 0
 }
 throw 'Invalid operation'
}catch{exit 1}
`;
/** @param {StartupAction} action @param {StartupPlan} plan */
function invokeTask(action,plan){
 const result=spawnSync(plan.execute,['-NoLogo','-NoProfile','-NonInteractive','-EncodedCommand',Buffer.from(TASK_SCRIPT,'utf16le').toString('base64')],{input:JSON.stringify({action,plan}),encoding:'utf8',timeout:30000,maxBuffer:65536,windowsHide:true});
 if(result.error||result.status!==0)throw new Error('Windows startup task operation failed or conflicts with an existing task. No elevation requested; inspect startup-status.');
 try{const v=JSON.parse(result.stdout);if(typeof v.configured!=='boolean'||typeof v.matches!=='boolean'||typeof v.state!=='string')throw Error();return {configured:v.configured,matches:v.matches,state:v.state}}catch{throw new Error('Startup task result could not be verified.')}
}
/** Product CLI only: no startup task runs without explicit human confirmation.
 * @param {StartupAction} action @param {StartupPlan} plan @param {string} confirmation
 * @param {typeof invokeTask} [invoke]
 */
export function manageStartup(action,plan,confirmation,invoke=invokeTask){
 if(action!=='status'&&confirmation!==(action==='enable'?'ENABLE':'DISABLE')+' BRANCHMINT STARTUP')throw new Error('Startup confirmation mismatch.');
 const result=invoke(action,plan);
 if(action==='enable'&&(!result.configured||!result.matches))throw new Error('Startup configuration not verified.');
 if(action==='disable'&&result.configured)throw new Error('Startup removal not verified.');
 return {task:plan.name,...result};
}
