// @ts-check
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import {z} from 'zod';
import {Store,assertRealDirectory,readSmall,json,signature,idFor} from './artifact-store.mjs';
import {ProjectRegistry,projectBinding,verifyProjectBinding} from './project-registry.mjs';
import {renderChannelPreview} from './notification-preview.mjs';
/** @typedef {import('./contracts.mjs').ScanReport} ScanReport */
/** @typedef {import('./contracts.mjs').UpdatePlan} UpdatePlan */
/** @typedef {import('./contracts.mjs').PreparedRun} PreparedRun */
/** @typedef {import('./project-registry.mjs').ProjectProfile} Profile */
/** @typedef {import('./notification-settings.mjs').NotificationSettings['recipients'][number]} Recipient */
/** @typedef {import('./notification-settings.mjs').NotificationSettings['frequency']} Frequency */
/** @typedef {(scope:{repo:string,branch:string,commit:string,scanId?:string})=>boolean} FreshnessCheck */
const digest=z.string().regex(/^[a-f0-9]{64}$/);
const commit=z.string().regex(/^(?:[a-f0-9]{40}|[a-f0-9]{64})$/);
const project=z.strictObject({id:z.string().regex(/^[a-z0-9][a-z0-9-]{0,63}$/),digest});
const category=z.enum(['dependencies','devDependencies','optionalDependencies','peerDependencies','overrides']);
const versionRow=z.strictObject({name:z.string().min(1).max(214),category,from:z.string().min(1).max(100),to:z.string().min(1).max(100),latest:z.string().max(100).nullable().optional(),wanted:z.string().max(100).nullable().optional(),actionable:z.boolean()});
const channel=z.enum(['email','slack','teams','google_chat','discord','telegram','mattermost','rocket_chat','webex','matrix','custom_webhook']);
const delivery=z.strictObject({recipientId:digest,channel,role:z.enum(['developer','manager']),frequency:z.enum(['on_change','daily_digest','weekly_digest']),bucket:z.string()});
const eventSchema=z.strictObject({
 schema:z.literal(1),id:digest,project,projectName:z.string().min(1).max(80),branch:z.string().min(1).max(240),
 commit,kind:z.enum(['updates','applied','failure']),observedAt:z.string(),sourceId:digest,fingerprint:digest,
 state:z.enum(['local_committed_snapshot','local_applied_unpushed','local_validation_failed']),
 validation:z.enum(['passed','failed','not_run']).nullable(),rows:z.array(versionRow).max(100),
 total:z.number().int().min(0).max(1000),deliveries:z.array(delivery).max(50)
});
const checkpointSchema=z.strictObject({schema:z.literal(1),project,branch:z.string(),fingerprint:digest,transitionId:digest,eventId:digest.nullable(),commit,scanId:digest});
/** @typedef {z.output<typeof eventSchema>} NotificationEvent */
/** @typedef {z.output<typeof checkpointSchema>} Checkpoint */
/** @typedef {z.output<typeof versionRow>} VersionRow */
/** @typedef {z.output<typeof delivery>} Delivery */
/** @param {unknown} error @param {string} code */
function hasCode(error,code){return error instanceof Error&&'code' in error&&error.code===code}
/** @param {string} root @param {string} name */
function subdir(root,name){assertRealDirectory(root);const dir=path.join(root,name);try{fs.mkdirSync(dir,{mode:0o700})}catch(e){if(!hasCode(e,'EEXIST'))throw e}return assertRealDirectory(dir)}
/** @param {string} file @param {string} data */
function writeDurable(file,data){const fd=fs.openSync(file,'wx',0o600);try{fs.writeFileSync(fd,data);fs.fsyncSync(fd)}finally{fs.closeSync(fd)}}
/** @param {Store} store @param {Record<string,unknown>} body */
function encode(store,body){return JSON.stringify({...body,signature:signature(store,body)},null,2)+'\n'}
/** @template T @param {Store} store @param {string} file @param {z.ZodType<T>} schema @returns {T} */
function readSigned(store,file,schema){
 const {signature:sig,...body}=json(readSmall(file),'notification record');
 if(typeof sig!=='string'||!/^[a-f0-9]{64}$/.test(sig)||!crypto.timingSafeEqual(Buffer.from(sig,'hex'),Buffer.from(signature(store,body),'hex')))throw new Error('Notification record integrity mismatch.');
 const parsed=schema.safeParse(body);if(!parsed.success)throw new Error('Invalid notification record.');return parsed.data;
}
/** @param {Recipient} r */
export function recipientKey(r){return idFor({channel:r.channel,destination:r.destination,role:r.role,connectionRef:r.connectionRef??null})}
/** @param {Date} date @param {Frequency} frequency @param {string} eventId @param {string} timezone */
export function bucket(date,frequency,eventId,timezone){
 if(frequency==='on_change')return eventId;
 const parts=new Intl.DateTimeFormat('en-CA',{timeZone:timezone,year:'numeric',month:'2-digit',day:'2-digit'}).formatToParts(date);
 const day=parts.find(p=>p.type==='day')?.value,month=parts.find(p=>p.type==='month')?.value,year=parts.find(p=>p.type==='year')?.value;
 if(!year||!month||!day)throw new Error('Invalid digest calendar.');
 const key=year+'-'+month+'-'+day;
 if(frequency==='daily_digest')return key;
 const d=new Date(key+'T00:00:00Z');d.setUTCDate(d.getUTCDate()-((d.getUTCDay()+6)%7));return d.toISOString().slice(0,10);
}
/** @param {Profile} profile @param {Date} at @param {string} eventId @returns {Delivery[]} */
function deliveries(profile,at,eventId){
 const settings=profile.notifications.settings,timezone=Intl.DateTimeFormat().resolvedOptions().timeZone;
 return settings.recipients.map(r=>{
  const frequency=r.role==='manager'&&settings.managerDigest!=='none'?(settings.managerDigest==='daily'?'daily_digest':'weekly_digest'):settings.frequency;
  return {recipientId:recipientKey(r),channel:r.channel,role:r.role,frequency,bucket:bucket(at,frequency,eventId,timezone)};
 });
}
/** @param {ScanReport} report @returns {VersionRow[]} */
function scanRows(report){
 return report.rows.flatMap(r=>r.status==='update_available'&&r.registryEvidence==='public_npm'&&r.name&&r.locked&&r.recommended?[{name:r.name,category:r.category,from:r.locked,to:r.recommended,latest:r.latest,wanted:r.wanted,actionable:r.actionable}]:[]).sort((a,b)=>(a.category+':'+a.name).localeCompare(b.category+':'+b.name));
}
/** @param {UpdatePlan} plan @returns {VersionRow[]} */
function planRows(plan){return plan.changes.map(r=>({name:r.name,category:r.category,from:r.from,to:r.target,actionable:true}))}
/** @param {Store} store @param {PreparedRun} run */
function verifyRun(store,run){
 const {signature:sig,...body}=run;
 if(!crypto.timingSafeEqual(Buffer.from(sig,'hex'),Buffer.from(signature(store,body),'hex')))throw new Error('Run integrity mismatch.');
}
export class NotificationOutbox{
 /** @param {Store} store */
 constructor(store){
  this.store=store;this.registry=new ProjectRegistry(store);
  const dir=subdir(store.dir,'notifications');this.dir=subdir(dir,'outbox');this.snapshots=subdir(dir,'snapshots');this.locks=subdir(dir,'locks');
 }
 /** @param {string} id */
 eventFile(id){if(!digest.safeParse(id).success)throw new Error('Invalid event ID.');assertRealDirectory(this.dir);return path.join(this.dir,id+'.json')}
 /** @param {string} id @returns {NotificationEvent} */
 get(id){const v=readSigned(this.store,this.eventFile(id),eventSchema);if(v.id!==id)throw new Error('Notification event ID mismatch.');return v}
 /** @param {NotificationEvent} event */
 put(event){
  const data=eventSchema.parse(event),file=this.eventFile(data.id);
  try{writeDurable(file,encode(this.store,data));return {event:this.get(data.id),created:true}}
  catch(error){if(!hasCode(error,'EEXIST'))throw error;const old=this.get(data.id);
   if(old.fingerprint!==data.fingerprint||old.kind!==data.kind||old.project.digest!==data.project.digest||old.branch!==data.branch)throw new Error('Notification deduplication collision.');
   return {event:old,created:false};
  }
 }
 /** @param {Profile} profile @param {string} branch */
 key(profile,branch){return idFor({project:projectBinding(profile),branch})}
 /** @param {string} key @returns {Checkpoint|null} */
 readCheckpoint(key){
  assertRealDirectory(this.snapshots);const file=path.join(this.snapshots,key+'.json');
  if(!fs.existsSync(file))return null;const value=readSigned(this.store,file,checkpointSchema);if(idFor({project:value.project,branch:value.branch})!==key)throw new Error('Notification checkpoint identity mismatch.');return value;
 }
 /** @param {string} key @param {Checkpoint} checkpoint */
 writeCheckpoint(key,checkpoint){
  if(idFor({project:checkpoint.project,branch:checkpoint.branch})!==key)throw new Error('Notification checkpoint identity mismatch.');assertRealDirectory(this.snapshots);const file=path.join(this.snapshots,key+'.json'),tmp=path.join(this.snapshots,'.'+key+'-'+crypto.randomBytes(8).toString('hex')+'.tmp');
  try{writeDurable(tmp,encode(this.store,checkpointSchema.parse(checkpoint)));fs.renameSync(tmp,file)}
  finally{try{fs.unlinkSync(tmp)}catch(error){if(!hasCode(error,'ENOENT'))throw error}}
 }
 /**
  * Explicit local queueing after a completed project scan; never from MCP.
  * @param {string} scanId @param {FreshnessCheck} fresh
  */
 observeScan(scanId,fresh){
  const report=this.store.get('scans',scanId);if(!report.project)return {status:'skipped',reason:'unregistered project'};
  verifyProjectBinding(this.store,report);const profile=this.registry.get(report.project.id);
  if(!profile.notifications.settings.enabled||!profile.notifications.settings.events.updates)return {status:'skipped',reason:'update notifications disabled'};
  if(report.mode!=='committed'||report.registry!=='public-npm'||report.summary.unchecked!==0)return {status:'skipped',reason:'not a complete committed public scan'};
  if(!fresh(report.scope))return {status:'skipped',reason:'selected local snapshot changed or is dirty'};
  const key=this.key(profile,report.scope.branch);assertRealDirectory(this.locks);const lease=path.join(this.locks,key+'.lock');
  try{writeDurable(lease,String(process.pid))}catch(error){if(hasCode(error,'EEXIST'))return {status:'skipped',reason:'notification snapshot is locked; retry after inspection'};throw error}
  try{
   if(!fresh(report.scope))return {status:'skipped',reason:'selected local snapshot changed or is dirty'};
   const rows=scanRows(report),fingerprint=idFor(rows),previous=this.readCheckpoint(key);
   if(previous&&previous.fingerprint===fingerprint){this.writeCheckpoint(key,{...previous,commit:report.scope.commit,scanId:report.id});return {status:'unchanged',reason:'availability unchanged'}};
   const transitionId=idFor({key,previous:previous?.transitionId??null,fingerprint}),at=new Date(report.createdAt);
   if(!Number.isFinite(at.valueOf()))throw new Error('Invalid scan timestamp.');
   let created=false;
   if(rows.length){
    const event=eventSchema.parse({schema:1,id:transitionId,project:projectBinding(profile),projectName:profile.name,branch:report.scope.branch,commit:report.scope.commit,kind:'updates',observedAt:at.toISOString(),sourceId:report.id,fingerprint,state:'local_committed_snapshot',validation:null,rows:rows.slice(0,100),total:rows.length,deliveries:deliveries(profile,at,transitionId)});
    created=this.put(event).created;
   }
   this.writeCheckpoint(key,{schema:1,project:projectBinding(profile),branch:report.scope.branch,fingerprint,transitionId,eventId:rows.length?transitionId:null,commit:report.scope.commit,scanId:report.id});
   return {status:rows.length?(created?'queued':'already_queued'):'cleared',eventId:rows.length?transitionId:null};
  }finally{try{fs.unlinkSync(lease)}catch(error){if(!hasCode(error,'ENOENT'))throw error}}
 }
 /**
  * Local run events only; caller must verify completed apply journal for applied evidence.
  * @param {string} planId @param {string} runId
  * @param {{repo:string,branch:string,commit:string,completedAt:string}|undefined} applied
  */
 recordRun(planId,runId,applied=undefined){
  const p=this.store.get('plans',planId),run=this.store.get('runs',runId);verifyRun(this.store,run);
  if(run.planId!==p.id||!p.project)return {status:'skipped',reason:'unregistered project or mismatched run'};
  verifyProjectBinding(this.store,p);const profile=this.registry.get(p.project.id),settings=profile.notifications.settings;
  if(!settings.enabled)return {status:'skipped',reason:'notifications disabled'};
  const kind=applied?'applied':'failure';
  if(applied){
   if(run.status!=='prepared'||applied.branch!==p.scope.branch||applied.commit!==p.scope.commit)throw new Error('Invalid applied journal evidence.');
   if(!settings.events.applied)return {status:'skipped',reason:'applied notifications disabled'};
  }else if(run.status==='prepared'||!settings.events.failures)return {status:'skipped',reason:'no failure event or disabled'};
  const rows=planRows(p),fingerprint=idFor(rows),binding=projectBinding(profile),id=idFor({project:binding,runId,kind}),at=new Date(applied?.completedAt??run.createdAt);
  if(!Number.isFinite(at.valueOf()))throw new Error('Invalid run timestamp.');
  const event=eventSchema.parse({schema:1,id,project:binding,projectName:profile.name,branch:p.scope.branch,commit:p.scope.commit,kind,observedAt:at.toISOString(),sourceId:run.id,fingerprint,state:applied?'local_applied_unpushed':'local_validation_failed',validation:run.validation.state,rows,total:rows.length,deliveries:deliveries(profile,at,id)});
  return {status:this.put(event).created?'queued':'already_queued',eventId:id};
 }
 /** @param {string} repairId @param {{planId:string,repo:string,branch:string,commit:string,completedAt:string}} applied */
 recordRepair(repairId,applied){
  const repair=this.store.get('repairs',repairId),{signature:sig,...body}=repair;
  if(!crypto.timingSafeEqual(Buffer.from(sig,'hex'),Buffer.from(signature(this.store,body),'hex'))||repair.status!=='validated'||repair.validation.state!=='passed')throw new Error('Repair result integrity mismatch.');
  const p=this.store.get('plans',repair.planId);verifyProjectBinding(this.store,p);
  if(applied.planId!==p.id||applied.branch!==p.scope.branch||applied.commit!==p.scope.commit||repair.scope.branch!==p.scope.branch||repair.scope.commit!==p.scope.commit)throw new Error('Invalid repair applied journal evidence.');
  if(!p.project)return {status:'skipped',reason:'unregistered project'};
  const profile=this.registry.get(p.project.id),settings=profile.notifications.settings;
  if(!settings.enabled||!settings.events.applied)return {status:'skipped',reason:'applied notifications disabled'};
  const binding=projectBinding(profile),rows=planRows(p),id=idFor({project:binding,repairId,kind:'applied'}),at=new Date(applied.completedAt);
  if(!Number.isFinite(at.valueOf()))throw new Error('Invalid repair timestamp.');
  const event=eventSchema.parse({schema:1,id,project:binding,projectName:profile.name,branch:p.scope.branch,commit:p.scope.commit,kind:'applied',observedAt:at.toISOString(),sourceId:repair.id,fingerprint:idFor(rows),state:'local_applied_unpushed',validation:'passed',rows,total:rows.length,deliveries:deliveries(profile,at,id)});
  return {status:this.put(event).created?'queued':'already_queued',eventId:id};
 }
 /** @param {string} id @param {FreshnessCheck} fresh */
 eligibleGroups(id,fresh){
  const profile=this.registry.get(id),binding=projectBinding(profile);assertRealDirectory(this.dir);
  /** @type {Map<string,{delivery:Delivery,events:NotificationEvent[]}>} */
  const groups=new Map();let skipped=0;
  const files=fs.readdirSync(this.dir).filter(name=>/^[a-f0-9]{64}\.json$/.test(name));
  if(files.length>10000)throw new Error('Outbox preview limit exceeded; archive policy required.');
  for(const file of files){
   let ev=this.get(file.slice(0,-5));if(ev.project.id!==id)continue;
   if(ev.project.digest!==binding.digest||!profile.notifications.settings.enabled){skipped++;continue}
   if(ev.kind==='updates'){
    const checkpoint=this.readCheckpoint(this.key(profile,ev.branch));
    if(checkpoint?.eventId!==ev.id||checkpoint.fingerprint!==ev.fingerprint||!fresh({repo:profile.repo,branch:ev.branch,commit:checkpoint.commit,scanId:checkpoint.scanId})){skipped++;continue}
    ev={...ev,commit:checkpoint.commit,sourceId:checkpoint.scanId};
   }
   for(const d of ev.deliveries){
    if(!profile.notifications.settings.recipients.some(r=>recipientKey(r)===d.recipientId)){skipped++;continue}
    const key=d.recipientId+'|'+d.frequency+'|'+d.bucket,group=groups.get(key)||{delivery:d,events:[]};group.events.push(ev);groups.set(key,group);
   }
  }
  return {profile,skipped,groups:[...groups.values()]};
 }
 /** @param {string} id @param {FreshnessCheck} fresh */
 preview(id,fresh){
  const {profile,skipped,groups}=this.eligibleGroups(id,fresh);
  const previews=groups.map(group=>{
   const events=group.events.sort((a,b)=>a.observedAt.localeCompare(b.observedAt)||a.id.localeCompare(b.id)),d=group.delivery;
   const subject='BranchMint: '+profile.name+(d.frequency==='on_change'?' update':' digest '+d.bucket);
   const lines=[subject,'Dry-run preview only. No message sent.'];
   for(const event of events){
    const label=event.state==='local_committed_snapshot'?'Local committed snapshot (remote status not checked)':event.state==='local_applied_unpushed'?'Applied locally; not pushed by BranchMint':'Local validation failed or preparation blocked';
    lines.push('',event.branch+' @ '+event.commit.slice(0,12)+' — '+label,'Event: '+event.kind+' | packages: '+event.total);if(event.validation)lines.push('Validation: '+event.validation);
    for(const row of event.rows.slice(0,d.role==='manager'?10:20))lines.push(row.name+' '+row.from+' → '+row.to+(row.latest&&row.latest!==row.to?' (latest: '+row.latest+')':'')+(row.actionable?'':' (report-only)'));
    if(event.total>Math.min(event.rows.length,d.role==='manager'?10:20))lines.push('Additional packages: review the local report.');
   }
   lines.push('Review in BranchMint. Approvals must be made locally.');
   return {dryRun:true,recipientId:d.recipientId.slice(0,12),channel:d.channel,role:d.role,frequency:d.frequency,bucket:d.bucket,eventIds:events.map(e=>e.id),payload:renderChannelPreview(d.channel,subject,lines.join('\n'))};
  });
  return {project:id,dryRun:true,skipped,previews};
 }
}
