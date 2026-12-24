
$ErrorActionPreference='Stop'
try{
 $p=[Console]::In.ReadToEnd() | ConvertFrom-Json
 $identity=[Security.Principal.WindowsIdentity]::GetCurrent(); $user=$identity.Name; $sid=$identity.User.Value
 function MatchesTask($task,$plan){
  if($null -eq $task){return $false}
  return (@($task.Actions).Count -eq 1 -and $task.Actions[0].Execute -eq $plan.execute -and $task.Actions[0].Arguments -ceq $plan.arguments -and $task.Actions[0].WorkingDirectory -eq $plan.workingDir -and $task.Principal.LogonType -eq 'Interactive' -and $task.Principal.RunLevel -eq 'Limited' -and ($task.Principal.UserId -eq $user -or $task.Principal.UserId -eq $sid) -and @($task.Triggers).Count -eq 1 -and $task.Triggers[0].CimClass.CimClassName -eq 'MSFT_TaskLogonTrigger' -and ($task.Triggers[0].UserId -eq $user -or $task.Triggers[0].UserId -eq $sid))
 }
 $existing=$null
 try{$existing=Get-ScheduledTask -TaskName $p.plan.name -TaskPath '\' -ErrorAction Stop}catch{if($_.CategoryInfo.Category -ne 'ObjectNotFound'){throw}}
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
   Register-ScheduledTask -TaskName $p.plan.name -TaskPath '\' -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Description 'BranchMint local worker; runs only as the signed-in user.' | Out-Null
  }
  $new=Get-ScheduledTask -TaskName $p.plan.name -TaskPath '\'
  if(!(MatchesTask $new $p.plan)){throw 'Registered task did not match intended action.'}
  if($new.State -ne 'Running'){Start-ScheduledTask -TaskName $p.plan.name -TaskPath '\'}
  [Console]::Out.Write((@{configured=$true;matches=$true;state='Start requested'} | ConvertTo-Json -Compress));exit 0
 }
 if($p.action -eq 'disable'){
  if($existing){if($existing.State -eq 'Running'){Stop-ScheduledTask -TaskName $p.plan.name -TaskPath '\'};Unregister-ScheduledTask -TaskName $p.plan.name -TaskPath '\' -Confirm:$false}
  [Console]::Out.Write((@{configured=$false;matches=$false;state='Removed'} | ConvertTo-Json -Compress));exit 0
 }
 throw 'Invalid operation'
}catch{exit 1}
