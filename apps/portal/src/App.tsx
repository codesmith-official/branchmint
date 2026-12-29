import {useEffect,useLayoutEffect,useMemo,useRef,useState} from 'react';
import manifest from '../package.json';
import {matchWorkspace,reportGate,loadOverviewReport,reportMatchesOverviewScope,createOverviewOperations,verifiedScanResponse,verifiedLocalNpmPreviewResponse,sameReportSnapshot,verifiedIgnored,applyOverviewIgnore,verifiedPlanResponse} from './report-model';
import {api,initializeSession} from './api';
import {Icon,Logo} from './Icon';
import {Button,err} from './ui';
import {demoProjects,demoReport} from './demo';
import {Dashboard} from './Dashboard';
import {HistoryPanel} from './HistoryPanel';
import {ProjectWizard} from './ProjectWizard';
import {RemoveProjectModal} from './RemoveProjectModal';
import {ChatSetupReview} from './ChatSetupReview';
import {UpgradeReview} from './UpgradeReview';
import {GlobalSettings,StartupPanel} from './Notifications';
import {NotificationPanel} from './NotificationPanel';
import {PluginReleasePanel,type ReleaseStatus} from './PluginReleasePanel';
import {type Plan,type ProjectItem,type Report,type Row,type Theme} from './types';
export function App(){
 const connected=useMemo(()=>initializeSession(),[]);
 const query=useMemo(()=>new URLSearchParams(location.search),[]),[chatDraft,setChatDraft]=useState(connected?query.get('draft'):null),[startRepo,setStartRepo]=useState(connected?query.get('repo')||undefined:undefined);
 const [demo,setDemo]=useState(!connected&&new URLSearchParams(location.search).get('demo')==='1'),[projects,setProjects]=useState<ProjectItem[]>([]),[projectId,setProjectId]=useState(''),[branch,setBranch]=useState(''),[rawReport,setReport]=useState<Report|null>(null),[loading,setLoading]=useState(false),[error,setError]=useState(''),[view,setView]=useState<'overview'|'history'|'notifications'|'settings'>('overview'),[theme,setTheme]=useState<Theme>(()=>{const t=localStorage.getItem('branchmint.theme');return t==='dark'||t==='light'?t:'system'}),[wizard,setWizard]=useState(false),[editing,setEditing]=useState<ProjectItem|undefined>(undefined),[removing,setRemoving]=useState<ProjectItem|undefined>(undefined),[selected,setSelected]=useState<Record<string,string>>({}),[rawPlan,setPlan]=useState<{value:Plan;source:Report;scopeKey:string}|null>(null),[toast,setToast]=useState('');
 const current=projects.find(p=>p.profile.id===projectId),canMutate=connected&&!demo;
 const overviewScope={projectId,repo:current?.profile.repo||'',branch,bindingDigest:current?.bindingDigest||''};
 const scopeKey=JSON.stringify([connected,demo,overviewScope,current?.profile.updatedAtMs]);
 const operations=useRef(createOverviewOperations()).current;
 useLayoutEffect(()=>{operations.sync(scopeKey);return()=>operations.invalidate()},[scopeKey,operations]);
 const report=demo?rawReport:reportMatchesOverviewScope(rawReport,overviewScope)?rawReport:null,fresh=reportGate(report).canApprove;
 const plan=rawPlan&&rawPlan.scopeKey===scopeKey&&sameReportSnapshot(report,rawPlan.source)&&fresh?rawPlan.value:null;
 const [releaseInfo,setReleaseInfo]=useState<ReleaseStatus|null>(null),[releaseError,setReleaseError]=useState(''),releaseEpoch=useRef(0);
 function releaseUpdated(value:ReleaseStatus){releaseEpoch.current++;setReleaseInfo(value);setReleaseError('')}
 // Poll signed LOCAL state only so an already-running worker can surface a notice.
 useEffect(()=>{if(!canMutate){setReleaseInfo(null);setReleaseError('');return}let active=true;const read=()=>{const epoch=releaseEpoch.current;return api<ReleaseStatus>('plugin_release_status').then(v=>{if(active&&epoch===releaseEpoch.current)releaseUpdated(v)}).catch(e=>{if(active&&epoch===releaseEpoch.current)setReleaseError(err(e))})};void read();const timer=setInterval(read,60000);return()=>{active=false;clearInterval(timer)}},[canMutate]);
 async function dismissRelease(){if(!releaseInfo?.pendingNotice||!canMutate)return;try{releaseUpdated(await api<ReleaseStatus>('plugin_release_acknowledge',{version:releaseInfo.pendingNotice}))}catch(e){setReleaseError(err(e))}}

 useEffect(()=>{const media=matchMedia('(prefers-color-scheme: dark)');const apply=()=>document.documentElement.dataset.theme=theme==='system'?(media.matches?'dark':'light'):theme;apply();localStorage.setItem('branchmint.theme',theme);media.addEventListener('change',apply);return()=>media.removeEventListener('change',apply)},[theme]);
 async function refreshProjects(select?:string){if(!connected||demo)return;setError('');try{const v=await api<ProjectItem[]>('projects');setProjects(v);if(!select&&startRepo&&!chatDraft){
 const inspection=await api<import('./types').Inspection>('inspect',{repo:startRepo,branch:null});
 const matches=matchWorkspace(v,inspection);
 if(matches.length===1){setProjectId(matches[0].profile.id);setBranch(inspection.selectedBranch!);setStartRepo(undefined);setWizard(false);history.replaceState(null,'',location.pathname);return;}
 if(matches.length>1){setProjectId('');setBranch('');setError('More than one saved project matches this repository and branch. Select the intended project from the sidebar.');setStartRepo(undefined);history.replaceState(null,'',location.pathname);return;}
 setProjectId('');setBranch('');setWizard(true);return;
 }const target=v.find(p=>p.profile.id===select)||v.find(p=>p.profile.id===projectId)||v[0];setProjectId(target?.profile.id||'');setBranch(target?.profile.defaultBranch||'')}catch(e){setError(err(e))}}
 useEffect(()=>{if(demo){setProjects(demoProjects);setProjectId(demoProjects[0].profile.id);setBranch('develop');setReport(demoReport)}else if(connected)void refreshProjects();else{setProjects([]);setProjectId('');setReport(null)}},[demo,connected]);
 useEffect(()=>{
  setSelected({});setPlan(null);
  if(demo){operations.invalidate();setReport(branch==='develop'?demoReport:null);setLoading(false);return}
  if(!connected||!projectId||!branch){operations.invalidate();setReport(null);setLoading(false);return}
  const ticket=operations.begin(scopeKey,true);if(!ticket)return;
  setLoading(true);setError('');setReport(null);
  void loadOverviewReport(overviewScope,(action,fields)=>api<unknown>(action,fields)).then(v=>{
   if(operations.current(ticket))setReport(old=>operations.latest(ticket)?v:old);
  }).catch(e=>{if(operations.current(ticket))setError(old=>operations.latest(ticket)?err(e):old)}).finally(()=>{if(operations.finish(ticket))setLoading(old=>operations.latest(ticket)?false:old)});
  return()=>operations.invalidate(ticket);
 },[scopeKey,operations]);
 useEffect(()=>{if(!toast)return;const t=setTimeout(()=>setToast(''),3800);return()=>clearTimeout(t)},[toast]);
 async function scan(){
  if(!canMutate||!current||loading)return;
  const ticket=operations.begin(scopeKey);if(!ticket)return;
  setLoading(true);setError('');setSelected({});setPlan(null);
  try{
   const v=verifiedScanResponse(await api<unknown>('scan',{project_id:projectId,branch}),overviewScope);
   if(operations.current(ticket)){
    setReport(old=>operations.latest(ticket)?v:old);
    setToast(old=>operations.latest(ticket)?(v.workingTreeDirty||v.stored.report.mode==='working-tree'?'Read-only report refreshed; approvals paused':v.complete?'Dependency report refreshed':'Report incomplete; review unchecked packages'):old);
   }
  }catch(e){if(operations.current(ticket)){setReport(old=>operations.latest(ticket)?null:old);setError(previous=>operations.latest(ticket)?err(e):previous)}}
  finally{if(operations.finish(ticket))setLoading(old=>operations.latest(ticket)?false:old)}
 }
 async function previewCommittedNpm(){
  if(!canMutate||!current||loading)return;
  const ticket=operations.begin(scopeKey);if(!ticket)return;
  setLoading(true);setError('');setSelected({});setPlan(null);
  try{
   const v=verifiedLocalNpmPreviewResponse(await api<unknown>('local_npm_committed_scan',{project_id:projectId,branch}),overviewScope);
   if(operations.current(ticket)){
    setReport(old=>operations.latest(ticket)?v:old);
    setToast(old=>operations.latest(ticket)?v.localNpmAvailability?.canPrepareDirtyApply?'Committed files checked. Choose preview or separately authorized local update.':'Committed-files preview ready. Local changes excluded; apply disabled.':old);
   }
  }catch(e){
   if(operations.current(ticket)){
    // A refused preview never leaves the old report able to authorize a plan.
    setReport(old=>operations.latest(ticket)?null:old);
    setError(previous=>operations.latest(ticket)?err(e):previous);
   }
  }
  finally{if(operations.finish(ticket))setLoading(old=>operations.latest(ticket)?false:old)}
 }
 async function ignoreRow(r:Row){
  if(!report||!canMutate||loading||!reportGate(report).fresh)return;
  const ticket=operations.begin(scopeKey);if(!ticket)return;
  const source=report,undo=source.ignored.includes(r.id);setLoading(true);setError('');
  try{
   const ignored=verifiedIgnored(await api<unknown>('ignore',{project_id:projectId,scan_id:source.scanId,row_id:r.id,days:7,undo}));
   if(operations.current(ticket)){
    setReport(old=>operations.latest(ticket)?applyOverviewIgnore(old,source,ignored):old);
    setSelected(s=>{if(!operations.latest(ticket))return s;const n={...s};delete n[r.id];return n});
    setToast(old=>operations.latest(ticket)?(undo?'Update restored':'Ignored for 7 days'):old);
   }
  }catch(e){if(operations.current(ticket)){setReport(old=>operations.latest(ticket)?null:old);setError(previous=>operations.latest(ticket)?err(e):previous)}}
  finally{if(operations.finish(ticket))setLoading(old=>operations.latest(ticket)?false:old)}
 }
 async function createPlan(){
  if(!report||!canMutate||loading||!fresh||!Object.keys(selected).length)return;
  const ticket=operations.begin(scopeKey);if(!ticket)return;
  const source=report,selections={...selected};setLoading(true);setError('');
  try{
   const p=verifiedPlanResponse(await api<unknown>('plan',{project_id:projectId,scan_id:source.scanId,selections:Object.entries(selections).map(([id,target])=>({id,target}))}),source,selections);
   if(operations.current(ticket))setPlan(old=>operations.latest(ticket)?{value:p,source,scopeKey}:old);
  }catch(e){if(operations.current(ticket))setError(old=>operations.latest(ticket)?err(e):old)}
  finally{if(operations.finish(ticket))setLoading(old=>operations.latest(ticket)?false:old)}
 }
 const nav=[{id:'overview' as const,label:'Overview',icon:'grid'},{id:'history' as const,label:'Check history',icon:'clock'},{id:'notifications' as const,label:'Notifications',icon:'bell'},{id:'settings' as const,label:'Settings',icon:'settings'}];
 return <div className="app-shell"><aside className="sidebar"><div className="brand"><Logo/><div><b>BranchMint</b><small>BY CODESMITH</small></div></div><div className="workspace-label">WORKSPACE</div><nav>{nav.map(n=><button key={n.id} className={'nav-button '+(view===n.id?'nav-active':'')} disabled={loading} onClick={()=>setView(n.id)}><Icon name={n.icon}/>{n.label}{view===n.id&&<span className="nav-indicator"/>}</button>)}</nav><div className="sidebar-line"/><div className="projects-label"><span>PROJECTS</span><button className="icon-button compact" aria-label="Add project" disabled={!canMutate||loading} onClick={()=>{setEditing(undefined);setWizard(true)}}><Icon name="plus" size={17}/></button></div><div className="project-list">{projects.map(p=><button key={p.profile.id} disabled={loading} className={'project-button '+(p.profile.id===projectId?'active-project':'')} onClick={()=>{setProjectId(p.profile.id);setBranch(p.profile.defaultBranch);setView('overview')}}><div className="project-avatar">{p.profile.name.slice(0,2).toUpperCase()}</div><span><b>{p.profile.name}</b><small>{p.profile.defaultBranch}</small></span>{p.profile.id===projectId&&<Icon name="chevron" size={15}/>}</button>)}{projects.length===0&&<p className="small-empty">No projects yet</p>}</div><div className="sidebar-bottom"><div className="local-state"><span className="status-dot"/><div><strong>{demo?'Preview mode':connected?'Local engine':'Not connected'}</strong><small>{demo?'Synthetic data only':'Local data · optional network checks'}</small></div></div><div className="theme-switch" aria-label="Appearance">{(['light','dark','system'] as Theme[]).map(t=><button key={t} aria-label={t+' theme'} title={t+' theme'} aria-pressed={theme===t} className={theme===t?'theme-active':''} onClick={()=>setTheme(t)}><Icon name={t==='light'?'sun':t==='dark'?'moon':'monitor'} size={17}/></button>)}</div><small className="version">BranchMint · {manifest.version}</small></div></aside>
 <main className="workspace"><header className="topbar"><div className="breadcrumb"><span>Workspace</span><Icon name="chevron" size={14}/><strong>{view==='overview'?'Overview':view==='history'?'Check history':view==='notifications'?'Notifications':'Settings'}</strong></div><div className="top-actions">{demo&&<span className="demo-pill">DEMO DATA</span>}<Button kind="ghost" icon="plus" disabled={!canMutate||loading} onClick={()=>{setEditing(undefined);setWizard(true)}}>Add project</Button>{current&&view==='overview'&&<Button kind="primary" icon="refresh" disabled={loading||!canMutate} onClick={scan}>{loading?'Checking…':'Check updates'}</Button>}</div></header>
 <div className="content">{demo&&<div className="notice demo-notice"><Icon name="alert" size={17}/>Illustrative sample data, not real package versions or a connected repository.<button className="text-action" onClick={()=>setDemo(false)}>Exit preview</button></div>}{error&&<div className="notice error" role="alert"><Icon name="alert"/>{error}<button className="icon-button" aria-label="Dismiss error" onClick={()=>setError('')}><Icon name="close" size={16}/></button></div>}
 {view!=='settings'&&canMutate&&releaseInfo?.enabled&&releaseInfo.pendingNotice&&!releaseError&&<div className="notice warning" role="status"><Icon name="bell"/><div><strong>{releaseInfo.outcome==='unavailable'||(releaseInfo.periodic&&releaseInfo.periodic.nextDueMs<=Date.now())?'Previously listed plugin version':'New plugin version listed'}: {releaseInfo.pendingNotice}</strong><p className="subtle">Public release metadata, not signature verified. Review before updating.</p></div><button className="text-action" onClick={()=>setView('settings')}>Review</button><button className="icon-button" aria-label="Dismiss plugin release notice" onClick={dismissRelease}><Icon name="close" size={16}/></button></div>}
 {view==='history'?<HistoryPanel project={current} defaultBranch={branch} demo={demo} enabled={canMutate}/>:view==='settings'?<><PluginReleasePanel enabled={canMutate} info={releaseInfo} onStatus={releaseUpdated} statusError={releaseError}/><GlobalSettings demo={demo||!connected}/><StartupPanel enabled={canMutate}/></>:view==='notifications'?<NotificationPanel current={current} enabled={canMutate} onEdit={()=>{setEditing(current);setWizard(true)}} onGlobal={()=>setView('settings')}/>:!current?<section className="welcome"><div className="welcome-orbit"><Logo/><span className="orbit-ring one"/><span className="orbit-ring two"/><span className="orbit-dot"/></div><span className="eyebrow">YOUR DEPENDENCIES, IN SYNC.</span><h1>Stay fresh.<br/><em>Stay in control.</em></h1><p>Pick a local repository and its exact branch. BranchMint finds available package updates, and you choose what changes.</p>{canMutate?<Button kind="primary" icon="plus" onClick={()=>{setEditing(undefined);setWizard(true)}}>Add your first project</Button>:<p className="connection-hint">Launch the native Rust portal to connect your local workspace.</p>}<Button kind="ghost" icon="arrow" onClick={()=>setDemo(true)}>Explore sample dashboard</Button><div className="welcome-features"><span><Icon name="shield"/>Local-first</span><span><Icon name="branch"/>Branch-aware</span><span><Icon name="check"/>Human-approved</span></div></section>:<Dashboard onEdit={()=>{setEditing(current);setWizard(true)}} onRemove={()=>setRemoving(current)} onRecheck={()=>void scan()} onPreviewCommitted={()=>void previewCommittedNpm()} current={current} branch={branch} setBranch={loading?()=>{}:setBranch} report={report} loading={loading} canMutate={canMutate} selected={selected} setSelected={setSelected} onIgnore={ignoreRow} onReview={createPlan}/>}
 </div><footer className="app-footer"><span>BranchMint by CodeSmith</span><span><Icon name="shield" size={14}/> Local by design</span></footer></main>
 {chatDraft&&<ChatSetupReview id={chatDraft} onClose={()=>{setChatDraft(null);history.replaceState(null,'',location.pathname)}} onSaved={id=>{setChatDraft(null);history.replaceState(null,'',location.pathname);setToast('Project configured');setView('notifications');void refreshProjects(id)}}/>}{wizard&&<ProjectWizard editing={editing} existing={projects} startRepo={startRepo} onClose={()=>{setWizard(false);setStartRepo(undefined);history.replaceState(null,'',location.pathname)}} onSaved={id=>{setWizard(false);setStartRepo(undefined);history.replaceState(null,'',location.pathname);setToast('Project configured');setView('notifications');void refreshProjects(id)}}/>}{removing&&<RemoveProjectModal project={removing} onClose={()=>setRemoving(undefined)} onRemoved={()=>{operations.invalidate();setRemoving(undefined);setReport(null);setSelected({});setPlan(null);setProjectId('');setBranch('');setToast('Project registration removed. Repository unchanged.');void refreshProjects()}}/>}{plan&&<UpgradeReview plan={plan} projectId={projectId} onClose={()=>setPlan(null)} onApplied={()=>{setPlan(null);setSelected({});setToast('Applied locally');void scan()}}/>}{toast&&<div className="toast" role="status"><Icon name="check"/>{toast}</div>}</div>
}
