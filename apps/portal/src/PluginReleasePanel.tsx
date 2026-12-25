import {useEffect,useState} from 'react';
import {api} from './api';
import {Icon} from './Icon';
import {Button,Field,err,fmtTime} from './ui';

export type ReleaseStatus={
 installed:string;enabled:boolean;checkedAtMs:number|null;
 outcome:'never_checked'|'newer_listed'|'no_newer_listed'|'no_eligible_release'|'unavailable';
 candidate:string|null;candidateSeenAtMs:number|null;
 failure:'network_unavailable'|'rate_limited'|'metadata_unavailable'|'invalid_metadata'|'interrupted'|null;
 newNotice:boolean;periodic:{intervalHours:number;nextDueMs:number;failures:number}|null;pendingNotice:string|null;
 metadataTrust:'https_metadata_not_signature_verified';releasesUrl:string;
};
const failures={
 network_unavailable:'Could not reach the public release listing. The previous result is not fresh.',
 rate_limited:'GitHub refused or rate-limited the request.',
 metadata_unavailable:'The public release listing is temporarily unavailable.',
 invalid_metadata:'The listing could not be safely read. No update was verified.',
 interrupted:'The last release check has not completed. Its earlier result is not fresh.',
};
function resultText(s:ReleaseStatus){
 switch(s.outcome){
  case 'never_checked':return 'No release check yet.';
  case 'newer_listed':return 'A newer version is listed: '+s.candidate+'. Its publisher signature is not verified.';
  case 'no_newer_listed':return 'No newer eligible version was listed in the most recent 20 public releases.';
  case 'no_eligible_release':return 'No eligible published GitHub release found. Source branches alone are not release metadata.';
  case 'unavailable':return s.failure?failures[s.failure]:'Release listing unavailable.';
 }
}
export function PluginReleasePanel({enabled,info,onStatus,statusError}:{enabled:boolean;info:ReleaseStatus|null;onStatus:(s:ReleaseStatus)=>void;statusError:string}){
 const [busy,setBusy]=useState(false),[error,setError]=useState(''),[hours,setHours]=useState(24);
 useEffect(()=>{if(info?.periodic)setHours(info.periodic.intervalHours)},[info?.periodic?.intervalHours]);
 async function action(name:string,fields:Record<string,unknown>={}){
  if(!enabled||busy)return;setBusy(true);setError('');
  try{onStatus(await api<ReleaseStatus>(name,fields))}catch(e){setError(err(e))}finally{setBusy(false)}
 }
 const schedule=info?.periodic,due=schedule&&schedule.nextDueMs<=Date.now();
 return <section className="panel settings-panel">
  <div className="panel-heading"><div><h2>BranchMint plugin updates</h2><p>Check the plugin itself, not your project's dependency versions.</p></div><span className="badge current"><Icon name="shield" size={13}/> {schedule?'Periodic opt-in':'Manual only'}</span></div>
  <div className="notice"><Icon name="shield"/>Release checks request the public CodeSmith GitHub release listing over HTTPS. No monitored project names, package names, machine identifiers, credentials or installed version are sent. GitHub sees normal connection metadata such as IP address. No automatic download or installation.</div>
  <div className="review-card"><h3>Installed version: {info?.installed||'—'}</h3>
   <p>{info?.enabled?'Release checks enabled':'Release checks off by default'}</p>
   <div className="top-actions"><Button disabled={!enabled||!info||busy} kind="secondary" onClick={()=>action('plugin_release_set',{enabled:!info?.enabled,confirmation:(!info?.enabled?'ENABLE':'DISABLE')+' PLUGIN RELEASE CHECK'})}>{info?.enabled?'Turn all checks off':'Enable release checks'}</Button>
   <Button icon="refresh" disabled={!enabled||!info?.enabled||busy} kind="primary" onClick={()=>action('plugin_release_check')}>{busy?'Working…':'Check for plugin updates'}</Button></div>
  </div>
  {info?.enabled&&<>
   <div className="review-card"><h3>Automatic release checks</h3><p>Off by default. When separately enabled, the existing local background checker checks once when due, then daily or weekly. It must already be running; this setting does not register or start a service. A missed interval catches up once.</p>
    <Field label="Frequency"><select value={hours} disabled={busy} onChange={e=>setHours(Number(e.target.value))}><option value={24}>Every day (recommended)</option><option value={168}>Every week</option></select></Field>
    <div className="top-actions"><Button kind="secondary" disabled={!enabled||busy||schedule?.intervalHours===hours} onClick={()=>action('plugin_release_schedule',{enabled:true,interval_hours:hours,confirmation:'ENABLE PERIODIC PLUGIN RELEASE CHECK'})}>{schedule?'Save frequency':'Enable automatic checks'}</Button>
     {schedule&&<Button disabled={!enabled||busy} onClick={()=>action('plugin_release_schedule',{enabled:false,interval_hours:schedule.intervalHours,confirmation:'DISABLE PERIODIC PLUGIN RELEASE CHECK'})}>Turn automatic checks off</Button>}</div>
    {schedule&&<p className="subtle">Next due: {fmtTime(schedule.nextDueMs)}{due?' (due when a local worker runs)':''}{schedule.failures?' · retry delayed after an unavailable result':''}</p>}
   </div>
   <div className="review-card" role="status" aria-live="polite">
    <h3>{info.pendingNotice?'Unread plugin release notice':'Last release check'}</h3>
    <p>{resultText(info)}</p><p className="subtle">Checked: {fmtTime(info.checkedAtMs??undefined)}{due&&info.checkedAtMs?' · next check overdue':''}</p>
    {info.outcome==='unavailable'&&info.candidate&&<p className="subtle">Previously listed: {info.candidate} ({fmtTime(info.candidateSeenAtMs??undefined)}). This is stale information, not a new verified result.</p>}
    {(info.outcome==='newer_listed'||info.pendingNotice)&&<p className="notice warning">Metadata is not a verified release signature. Review the official release notes and matching OS package in the repository; use your host's normal update/install controls only after review. BranchMint does not download or replace anything.</p>}
    {info.pendingNotice&&<Button disabled={!enabled||busy} onClick={()=>action('plugin_release_acknowledge',{version:info.pendingNotice})}>Dismiss version notice</Button>}
    <a className="text-action" href={info.releasesUrl} target="_blank" rel="noopener noreferrer">Review public GitHub releases</a>
   </div>
  </>}
  {enabled&&!info&&!statusError&&<p className="subtle">Loading local release settings…</p>}
  {(error||statusError)&&<div className="notice error" role="alert">{error||statusError}</div>}
 </section>
}
