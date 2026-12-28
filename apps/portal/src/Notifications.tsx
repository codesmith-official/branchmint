import {useEffect,useState} from 'react';
import {api} from './api';
import {Icon} from './Icon';
import {Button,Field,Toggle,err} from './ui';
import {channels,channelLabel,emptyNotifications,type Defaults,type NotificationSettings,type Recipient} from './types';
export function ChannelEditor({value,onChange}:{value:NotificationSettings;onChange:(s:NotificationSettings)=>void}){
 const replace=(i:number,v:Partial<Recipient>)=>onChange({...value,recipients:value.recipients.map((r,k)=>k===i?{...r,...v}:r)});
 return <div className="channel-editor"><Toggle title="Enable notification configuration" detail="Delivery requires a separate local connection and authorization." checked={value.enabled} onChange={enabled=>onChange({...value,enabled})}/>
 {value.enabled&&<><div className="form-grid"><Field label="Frequency"><select value={value.frequency} onChange={e=>onChange({...value,frequency:e.target.value})}><option value="on_change">When updates change</option><option value="daily_digest">Daily digest</option><option value="weekly_digest">Weekly digest</option></select></Field><Field label="Manager digest"><select value={value.managerDigest} onChange={e=>onChange({...value,managerDigest:e.target.value})}><option value="none">None</option><option value="daily">Daily</option><option value="weekly">Weekly</option></select></Field></div>
 <div className="labeled-section"><strong>Recipients</strong><button className="text-action" onClick={()=>onChange({...value,recipients:[...value.recipients,{channel:'email',destination:'',role:'developer'}]})}><Icon name="plus" size={15}/> Add recipient</button></div>
 {value.recipients.map((r,i)=><div className="recipient-card" key={i}><div className="form-grid"><Field label="Channel"><select value={r.channel} onChange={e=>replace(i,{channel:e.target.value})}>{channels.map(c=><option value={c} key={c}>{channelLabel(c)}</option>)}</select></Field><Field label="Role"><select value={r.role} onChange={e=>replace(i,{role:e.target.value as Recipient['role']})}><option value="developer">Developer</option><option value="manager">Manager</option></select></Field></div><Field label={r.channel==='email'?'Email address':'Destination label'}><input value={r.destination} placeholder={r.channel==='email'?'name@example.com':'Team channel name'} onChange={e=>replace(i,{destination:e.target.value})}/></Field><Field label="Connection reference (optional)" hint="No tokens or webhook URLs here."><input value={r.connectionRef||''} onChange={e=>replace(i,{connectionRef:e.target.value||undefined})} placeholder="e.g. work-mail"/></Field><button className="text-action danger-text" onClick={()=>onChange({...value,recipients:value.recipients.filter((_,k)=>k!==i)})}>Remove recipient</button></div>)}
 {value.recipients.length===0&&<p className="subtle">Add a developer or manager recipient to enable notifications.</p>}
 <div className="check-grid">{(['updates','applied','failures'] as const).map(k=><label className="checkbox-label" key={k}><input type="checkbox" checked={value.events[k]} onChange={e=>onChange({...value,events:{...value.events,[k]:e.target.checked}})}/>{{updates:'New updates',applied:'Applied changes',failures:'Failed checks'}[k]}</label>)}</div></>}
 </div>
}
export function GlobalSettings({demo}:{demo:boolean}){
 const [settings,setSettings]=useState<NotificationSettings>(emptyNotifications),[busy,setBusy]=useState(false),[message,setMessage]=useState(''),[review,setReview]=useState(false);
 useEffect(()=>{if(!demo)api<Defaults>('global_notifications').then(d=>setSettings(d.settings)).catch(e=>setMessage(err(e)))},[demo]);
 async function save(){setBusy(true);setMessage('');try{if(demo)throw new Error('Demo does not save settings.');await api('save_global_notifications',{settings,confirmation:'SAVE GLOBAL NOTIFICATIONS'});setMessage('Global defaults saved locally. Existing copied project preferences are unchanged.');setReview(false)}catch(e){setMessage(err(e))}finally{setBusy(false)}}
 return <section className="panel settings-panel"><div className="panel-heading"><div><h2>Global notification preferences</h2><p>Copy these defaults into new projects. Each project can customize them later.</p></div><span className="badge current"><Icon name="shield" size={13}/> Local settings</span></div><ChannelEditor value={settings} onChange={s=>{setSettings(s);setReview(false)}}/><label className="checkbox-label"><input type="checkbox" checked={review} onChange={e=>setReview(e.target.checked)}/> Review these global preferences before saving.</label><Button kind="primary" icon="check" disabled={!review||busy||demo} onClick={save}>Save global preferences</Button>{message&&<p role="status" className="subtle">{message}</p>}</section>
}

type StartupInfo={name:string;platform:string;executable:string;development:boolean;status:{configured:boolean;matches:boolean;state:string;enabled?:boolean|null;diagnostic?:string|null}};
type StartupAction='enable'|'disable'|'start'|'restart';
const startupActions:Record<StartupAction,{label:string;detail:string}>={
 enable:{label:'Enable at sign-in',detail:'Register the matching BranchMint user service and start it now. Existing authorized checks and notifications may run.'},
 disable:{label:'Disable startup',detail:'Stop the matching worker and remove its startup registration. Project settings and repositories remain unchanged.'},
 start:{label:'Start worker',detail:'Start the existing matching service now, without changing its sign-in setting. Previously authorized checks and notifications may run.'},
 restart:{label:'Restart worker',detail:'Restart only the matching BranchMint service. This may interrupt active checks or notifications; continue only when you are ready.'},
};
const startupDiagnostics:Record<string,string>={
 startup_repair_required:'This is the exact old BranchMint service. Confirm Start or Enable to repair its invalid working directory first.',
 service_bad_setting:'The service definition has an invalid setting. Do not start an unverified or conflicting definition.',
 service_definition_conflict:'The saved registration or loaded service does not match BranchMint. No service changes are available.',
 service_status_unavailable:'The user service manager could not report a trustworthy status. Check that you are signed in to a normal Linux desktop session, then check status again.',
 enabled_not_running:'Startup is enabled, but the worker is not running. Start the existing worker now; this does not change startup settings.',
 not_enabled:'The worker is inactive and startup is off. Start it once or enable startup at sign-in.',
 not_loaded:'The registration has not been loaded by the user service manager. Start or enable the matching service to reload it.',
 reload_required:'The user service manager needs to reload the matching registration before starting or restarting.',
 worker_exit:'The service reports that the worker exited with an error. Try starting it once, then check its status again.',
 start_limit:'systemd reports a start-limit failure. Wait for the retry limit to clear before trying again; do not repeatedly restart.',
 worker_timeout:'The service reports a timeout. Try starting once, then check status again.',
 worker_signal:'The service reports that the process was terminated. Check status before trying again.',
 worker_failed:'The user service reports a failure. Its exact cause has not been verified; try starting once and recheck.',
 worker_not_running:'The service is active but does not report a running worker. Review the restart action.',
 operation_failed:'The service operation did not complete successfully. Review the reported state before trying again.',
};
const startupStates:Record<string,string>={running:'Running',inactive:'Not running',failed:'Failed',activating:'Starting',deactivating:'Stopping',reloading:'Reloading',active_not_running:'Active, not running',removed:'Removed',unavailable:'Status unavailable',missing:'Not registered',ready:'Not running',disabled:'Disabled',active:'Loaded'};
export function StartupPanel({enabled}:{enabled:boolean}){
 const [info,setInfo]=useState<StartupInfo|null>(null),[busy,setBusy]=useState(false),[error,setError]=useState(''),[pending,setPending]=useState<StartupAction|null>(null);
 async function status(){setBusy(true);setError('');setPending(null);try{setInfo(await api<StartupInfo>('startup_status'))}catch(e){setInfo(null);setError(err(e))}finally{setBusy(false)}}
 useEffect(()=>{if(enabled)void status();else{setInfo(null);setPending(null)}},[enabled]);
 async function change(){
  if(!info||!pending||busy||!enabled)return;
  const action=pending;
  setBusy(true);setError('');setPending(null);
  try{
   const fields={expected_name:info.name,confirmation:action.toUpperCase()+' BRANCHMINT STARTUP'};
   const next=action==='start'||action==='restart'
    ?await api<StartupInfo['status']>('startup_control',{...fields,operation:action})
    :await api<StartupInfo['status']>('startup_configure',{...fields,enabled:action==='enable'});
   setInfo({...info,status:next});
  }catch(e){
   setError(err(e));
   try{setInfo(await api<StartupInfo>('startup_status'))}catch{setInfo(null)}
  }finally{setBusy(false)}
 }
 const s=info?.status, state=s?.state.toLowerCase()||'';
 const available=!!info&&!!s&&enabled&&!busy&&!info.development&&state!=='unavailable'&&(!s.configured||s.matches);
 const canStart=available&&info?.platform==='linux'&&s?.configured&&['inactive','failed'].includes(state);
 const canRestart=available&&info?.platform==='linux'&&s?.configured&&['running','active_not_running'].includes(state);
 const canEnable=available&&(!s?.configured||(info?.platform==='linux'&&s.enabled===false));
 const canDisable=available&&s?.configured;
 const statusText=startupStates[state]||s?.state;
 const detail=s?.diagnostic?startupDiagnostics[s.diagnostic]||'The service status needs review. Check status before making changes.':null;
 return <section className="panel settings-panel startup-panel">
  <div className="panel-heading"><div><h2>Background checker</h2><p>Check whether the worker is actually running and whether startup is enabled separately.</p></div><Button icon="refresh" disabled={!enabled||busy} onClick={()=>void status()}>Check status</Button></div>
  <div className="notice"><Icon name="clock"/>While the computer is off, checks pause. At the next startup only one catch-up check runs, then the normal interval resumes.</div>
  {info&&s&&<div className="form-stack">
   <div className="review-card" role="status"><h3>{statusText}</h3>
     <p>Registration: {s.configured?(s.matches?'Configured · Matches BranchMint':'Configured · Conflict or status unavailable'):'Not configured'}</p>
     {info.platform==='linux'&&<p>Startup at sign-in: {s.enabled===true?'On':s.enabled===false?'Off':'Unknown'}</p>}
     <p className="subtle">Platform: {info.platform}</p>
     <details><summary>Service details</summary><p>Service: {info.name}</p><p>Executable: {info.executable}</p></details>
   </div>
   {detail&&<div className="notice warning" role="status"><Icon name="alert"/>{detail}</div>}
   {info.development?<div className="notice warning">Development build: startup registration is disabled here. Use the installed optimized binary for user startup.</div>:<>
    <div className="top-actions">
      {canStart&&<Button kind="primary" onClick={()=>setPending('start')}>Start worker</Button>}
      {canRestart&&<Button onClick={()=>setPending('restart')}>Restart worker</Button>}
      {canEnable&&<Button kind={!canStart?'primary':'secondary'} onClick={()=>setPending('enable')}>Enable at sign-in</Button>}
      {canDisable&&<Button onClick={()=>setPending('disable')}>Disable startup</Button>}
    </div>
    {pending&&available&&<div className="review-card" role="region" aria-label="Review background checker action"><h3>{startupActions[pending].label}?</h3><p>{startupActions[pending].detail}</p><div className="top-actions"><Button onClick={()=>setPending(null)}>Cancel</Button><Button kind={pending==='disable'?'danger':'primary'} disabled={busy} onClick={()=>void change()}>Confirm {startupActions[pending].label.toLowerCase()}</Button></div></div>}
   </>}
  </div>}
  {enabled&&!info&&!error&&<p className="subtle">{busy?'Checking local worker status…':'Check local worker status to continue.'}</p>}
  {error&&<div className="notice error" role="alert">{error}</div>}
  <details><summary>Run the worker manually</summary><p className="subtle">In a local terminal, use <code>branchmint-native host-local worker-watch</code>. Stop it normally with Ctrl+C. Do not start a second worker if one is already running.</p></details>
 </section>
}
