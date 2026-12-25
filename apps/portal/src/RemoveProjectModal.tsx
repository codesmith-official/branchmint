import {useState} from 'react';
import {api} from './api';
import {Icon} from './Icon';
import {Button,Modal,err,shortPath} from './ui';
import type {ProjectItem} from './types';

export function RemoveProjectModal({project,onClose,onRemoved}:{project:ProjectItem;onClose:()=>void;onRemoved:()=>void}){
 const [reviewed,setReviewed]=useState(false),[busy,setBusy]=useState(false),[error,setError]=useState('');
 async function remove(){
  if(!reviewed||busy||!project.bindingDigest)return;
  setBusy(true);setError('');
  try{
   await api('project_remove',{project_id:project.profile.id,expected_digest:project.bindingDigest,confirmation:'REMOVE PROJECT '+project.profile.id});
   onRemoved();
  }catch(e){setError(err(e))}finally{setBusy(false)}
 }
 return <Modal title="Remove project from BranchMint" subtitle="This removes the local registration, not the Git repository." onClose={()=>{if(!busy)onClose()}} footer={<><Button onClick={onClose} disabled={busy}>Cancel</Button><Button kind="danger" disabled={!reviewed||busy||!project.bindingDigest} onClick={remove}>{busy?'Removing…':'Remove project'}</Button></>}>
  <div className="review-card"><Icon name="folder" size={24}/><h3>{project.profile.name}</h3><p className="repo-path">{shortPath(project.profile.repo)}</p><p>Registered branch: {project.profile.defaultBranch}</p></div>
  <div className="notice warning"><Icon name="alert"/><div><strong>What will change</strong><p>The selected project will disappear from your BranchMint workspace and its registration will no longer be eligible for scheduled checks or delivery. Git files, commits and branches are untouched.</p><p>Previous local report, history, recovery and connection records are retained for safety. They are not a fresh authorization for a newly registered project. This action does not delete stored credentials.</p></div></div>
  <p className="subtle">Removal is blocked while a check, delivery, apply or unresolved recovery may still be active. Wait for current work or resolve recovery first; do not delete repository files to remove a registration.</p>
  <label className="checkbox-label"><input type="checkbox" checked={reviewed} onChange={e=>setReviewed(e.target.checked)}/> I want to remove only this BranchMint registration; retain local records and leave my repository unchanged.</label>
  {error&&<div className="notice error" role="alert">{error}</div>}
 </Modal>
}
