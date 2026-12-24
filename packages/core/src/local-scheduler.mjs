// @ts-check
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import {z} from 'zod';
import {assertRealDirectory,readSmall,json,signature} from './artifact-store.mjs';
import {ProjectRegistry,projectBinding,selectProject,verifyProjectBinding} from './project-registry.mjs';
import {NotificationOutbox} from './notification-outbox.mjs';

/** @typedef {import('./artifact-store.mjs').Store} Store */
/** @typedef {import('./contracts.mjs').ScanReport} ScanReport */
/** @typedef {ReturnType<typeof selectProject>} Selection */
/** @typedef {{repo:string,branch:string,commit:string}} Scope */
const hours=z.union([z.literal(1),z.literal(3),z.literal(6),z.literal(12),z.literal(24),z.literal(168)]);
/** @param {unknown} value */
export function parseScanInterval(value){const parsed=hours.safeParse(value);if(!parsed.success)throw new Error('Choose 1, 3, 6, 12, 24 or 168 hours.');return parsed.data}
const stamp=z.number().int().nonnegative().max(8640000000000000);
const idSchema=z.string().regex(/^[a-z0-9][a-z0-9-]{0,63}$/);
const digest=z.string().regex(/^[a-f0-9]{64}$/);
const stateSchema=z.strictObject({
 schema:z.literal(1),project:z.strictObject({id:idSchema,digest}),branch:z.string().min(1).max(240),
 enabled:z.boolean(),intervalHours:hours,nextDue:stamp,lastAttempt:stamp.nullable(),
 lastSuccess:stamp.nullable(),lastScanId:digest.nullable(),failures:z.number().int().min(0).max(30),
 lastStatus:z.enum(['configured','completed','deferred','incomplete','failed'])
});
/** @typedef {z.output<typeof stateSchema>} ScheduleState */
/** @typedef {z.output<typeof hours>} ScanInterval */
/** @typedef {{scope:(repo:string,branch:string)=>Scope,fresh:(scope:Scope)=>boolean,scan:(selection:Selection)=>Promise<ScanReport>}} SchedulerOps */
const HOUR=3600000,MINUTE=60000;
/** @param {unknown} e @param {string} code */
function hasCode(e,code){return e instanceof Error&&'code' in e&&e.code===code}
/** @param {string} file @param {string} data */
function writeDurable(file,data){const fd=fs.openSync(file,'wx',0o600);try{fs.writeFileSync(fd,data);fs.fsyncSync(fd)}finally{fs.closeSync(fd)}}
export class LocalScheduler{
 /** @param {Store} store @param {()=>number} [clock] */
 constructor(store,clock=Date.now){
  this.store=store;this.clock=clock;this.registry=new ProjectRegistry(store);
  assertRealDirectory(store.dir);this.dir=path.join(store.dir,'scheduler');
  try{fs.mkdirSync(this.dir,{mode:0o700})}catch(e){if(!hasCode(e,'EEXIST'))throw e}
  assertRealDirectory(this.dir);
 }
 /** @param {string} id */
 file(id){if(!idSchema.safeParse(id).success)throw new Error('Invalid project ID.');assertRealDirectory(this.store.dir);assertRealDirectory(this.dir);return path.join(this.dir,id+'.json')}
 /** @param {string} id @returns {ScheduleState|null} */
 get(id){
  const f=this.file(id);if(!fs.existsSync(f))return null;
  const {signature:sig,...body}=json(readSmall(f),'scheduler state');
  if(typeof sig!=='string'||!digest.safeParse(sig).success||!crypto.timingSafeEqual(Buffer.from(sig,'hex'),Buffer.from(signature(this.store,body),'hex')))throw new Error('Scheduler state integrity mismatch.');
  const v=stateSchema.parse(body);if(v.project.id!==id)throw new Error('Schedule identity mismatch.');return v;
 }
 /** @param {ScheduleState} state */
 save(state){
  const body=stateSchema.parse(state),file=this.file(body.project.id),temp=file+'.'+crypto.randomBytes(8).toString('hex')+'.tmp';
  try{writeDurable(temp,JSON.stringify({...body,signature:signature(this.store,body)},null,2)+'\n');fs.renameSync(temp,file)}
  finally{try{fs.unlinkSync(temp)}catch(e){if(!hasCode(e,'ENOENT'))throw e}}
  return body;
 }
 /** @param {string} id */
 lock(id){
  const file=this.file(id)+'.lock';
  try{writeDurable(file,String(process.pid));return ()=>fs.unlinkSync(file)}
  catch(e){if(hasCode(e,'EEXIST'))return null;throw e}
 }
 /** @param {string} id @param {{enabled:boolean,branch?:string,intervalHours?:number,confirmation:string,expectedProjectDigest?:string}} options */
 configure(id,{enabled,branch,intervalHours=24,confirmation,expectedProjectDigest}){
  if(confirmation!=='SAVE SCHEDULE '+id)throw new Error('Schedule confirmation mismatch.');
  const release=this.lock(id);if(!release)throw new Error('Schedule busy or interrupted; inspect lock.');
  try{
   const p=this.registry.get(id),selected=selectProject(p,branch),interval=parseScanInterval(intervalHours);
   if(expectedProjectDigest!==undefined&&selected.project.digest!==expectedProjectDigest)throw new Error('Project changed during schedule setup; review and configure again.');
   if(enabled&&!p.publicNpm)throw new Error('Public npm lookup must be authorized in the project first.');
   const previous=this.get(id),at=stamp.parse(this.clock()),same=previous?.project.digest===selected.project.digest&&previous.branch===selected.branch;
   return this.save({schema:1,project:selected.project,branch:selected.branch,enabled,intervalHours:interval,
    nextDue:at,lastAttempt:same?previous.lastAttempt:null,lastSuccess:same?previous.lastSuccess:null,
    lastScanId:same?previous.lastScanId:null,failures:0,lastStatus:'configured'});
  }finally{release()}
 }
 list(){return this.registry.list().map(p=>({project:p.id,defaultIntervalHours:24,state:this.get(p.id),currentBinding:projectBinding(p).digest}))}
 /** @param {string} id @param {SchedulerOps} ops @param {{manual?:boolean}} [options] */
 async run(id,ops,{manual=false}={}){
  const release=this.lock(id);if(!release)return {project:id,status:'busy'};
  try{
   const state=this.get(id),p=this.registry.get(id),at=stamp.parse(this.clock());
   if(!state||!state.enabled)return {project:id,status:'disabled'};
   if(state.project.digest!==projectBinding(p).digest||!p.publicNpm||!p.branches.includes(state.branch))return {project:id,status:'configuration_changed'};
   if(!manual&&at<state.nextDue)return {project:id,status:'not_due',nextDue:state.nextDue};
   // Persist the attempt before any external lookup. Interrupted runs do not replay.
   const pending=this.save({...state,lastAttempt:at,nextDue:at+15*MINUTE,lastStatus:'deferred'});
   /** @param {'deferred'|'incomplete'|'failed'} status */
   const defer=status=>{const failures=Math.min(30,pending.failures+1),nextDue=stamp.parse(this.clock())+Math.min(6*HOUR,15*MINUTE*2**Math.min(failures-1,5));
    this.save({...pending,failures,nextDue,lastStatus:status});return {project:id,status,nextDue}};
   try{
    const selected=selectProject(p,state.branch),scope=ops.scope(selected.repo,selected.branch);
    if(!ops.fresh(scope))return defer('deferred');
    const report=await ops.scan(selected);
    verifyProjectBinding(this.store,report);
    if(report.project?.digest!==state.project.digest||report.project.id!==id||report.scope.repo!==scope.repo||report.scope.branch!==scope.branch||report.scope.commit!==scope.commit||report.mode!=='committed'||report.registry!=='public-npm'||!ops.fresh(report.scope))return defer('deferred');
    // Content-addressed reports are never overwritten.
    const file=this.store.file('scans',report.id);
    if(fs.existsSync(file))this.store.get('scans',report.id);else this.store.put('scans',report);
    if(report.summary.unchecked!==0)return defer('incomplete');
    const queue=new NotificationOutbox(this.store).observeScan(report.id,ops.fresh);
    if(queue.status==='skipped'&&queue.reason!=='update notifications disabled')return defer('deferred');
    const finished=stamp.parse(this.clock()),nextDue=finished+state.intervalHours*HOUR;
    this.save({...pending,lastSuccess:finished,lastScanId:report.id,nextDue,failures:0,lastStatus:'completed'});
    return {project:id,status:'completed',branch:state.branch,scanId:report.id,nextDue,notification:queue.status};
   }catch{return defer('failed')}
  }finally{release()}
 }
 /** @param {SchedulerOps} ops */
 async tick(ops){const result=[];for(const p of this.registry.list()){try{result.push(await this.run(p.id,ops))}catch{result.push({project:p.id,status:'failed'})}}return result}
}
