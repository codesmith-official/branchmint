// @ts-check
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import {z} from 'zod';
import {assertRealDirectory,readSmall,json,signature,idFor} from './artifact-store.mjs';
import {ProjectRegistry,projectBinding} from './project-registry.mjs';
import {NotificationDelivery} from './notification-delivery.mjs';
import {recipientKey} from './notification-outbox.mjs';
import {LocalScheduler} from './local-scheduler.mjs';

/** @typedef {import('./artifact-store.mjs').Store} Store */
/** @typedef {import('./notification-settings.mjs').NotificationSettings['recipients'][number]} Recipient */
/** @typedef {import('./notification-delivery.mjs').Transport} Transport */
/** @typedef {import('./local-scheduler.mjs').SchedulerOps} SchedulerOps */
const digest=z.string().regex(/^[a-f0-9]{64}$/);
const projectId=z.string().regex(/^[a-z0-9][a-z0-9-]{0,63}$/);
const target=z.strictObject({recipientId:digest,connectionDigest:digest});
const policySchema=z.strictObject({schema:z.literal(1),project:z.strictObject({id:projectId,digest}),enabled:z.boolean(),recipients:z.array(target).max(50),updatedAt:z.string()}).superRefine((v,ctx)=>{
 if((v.enabled&&!v.recipients.length)||new Set(v.recipients.map(r=>r.recipientId)).size!==v.recipients.length||(!v.enabled&&v.recipients.length))ctx.addIssue({code:'custom',message:'Invalid automatic delivery authorization.'});
});
/** @typedef {z.output<typeof policySchema>} Policy */
/** @typedef {{fingerprint:(recipient:Recipient)=>string|null}} ConnectionState */
/** @typedef {ConnectionState & {resolve:(recipient:Recipient,expectedFingerprint?:string)=>string}} BoundVault */
/** @typedef {(vault:{resolve:(recipient:Recipient)=>string})=>Transport} TransportFactory */
/** @param {unknown} e @param {string} code */
function hasCode(e,code){return e instanceof Error&&'code' in e&&e.code===code}
/** @param {string} root @param {string} name */
function subdir(root,name){assertRealDirectory(root);const d=path.join(root,name);try{fs.mkdirSync(d,{mode:0o700})}catch(e){if(!hasCode(e,'EEXIST'))throw e}return assertRealDirectory(d)}
/** @param {string} file @param {string} data */
function durable(file,data){const fd=fs.openSync(file,'wx',0o600);try{fs.writeFileSync(fd,data);fs.fsyncSync(fd)}finally{fs.closeSync(fd)}}
/** Exact project and credential generations must be confirmed before automatic external delivery. */
export class AutoDeliveryPolicy{
 /** @param {Store} store */
 constructor(store){this.store=store;this.registry=new ProjectRegistry(store);this.dir=subdir(subdir(store.dir,'notifications'),'auto-delivery')}
 /** @param {string} id */
 file(id){if(!projectId.safeParse(id).success)throw new Error('Invalid project ID.');assertRealDirectory(this.store.dir);assertRealDirectory(this.dir);return path.join(this.dir,id+'.json')}
 /** @param {string} id @returns {Policy|null} */
 get(id){
  const f=this.file(id);if(!fs.existsSync(f))return null;
  const {signature:sig,...body}=json(readSmall(f),'automatic delivery policy');
  if(typeof sig!=='string'||!digest.safeParse(sig).success||!crypto.timingSafeEqual(Buffer.from(sig,'hex'),Buffer.from(signature(this.store,body),'hex')))throw new Error('Automatic delivery policy integrity mismatch.');
  const p=policySchema.parse(body);if(p.project.id!==id)throw new Error('Automatic delivery policy identity mismatch.');return p;
 }
 /** @param {string} id @param {ConnectionState} vault */
 preview(id,vault){
  const p=this.registry.get(id);
  const available=p.notifications.settings.enabled?p.notifications.settings.recipients.flatMap(r=>{const fingerprint=vault.fingerprint(r);return fingerprint&&digest.safeParse(fingerprint).success?[{recipientId:recipientKey(r),connectionDigest:fingerprint,channel:r.channel,destination:r.destination,role:r.role}]:[]}):[];
  return {project:projectBinding(p),recipients:available,configDigest:idFor(available.map(({recipientId,connectionDigest})=>({recipientId,connectionDigest})))};
 }
 /** @param {string} id @param {ConnectionState} vault @param {{enabled:boolean,confirmation:string,expectedProjectDigest?:string,expectedConfigDigest?:string}} options */
 save(id,vault,{enabled,confirmation,expectedProjectDigest,expectedConfigDigest}){
  if(confirmation!==(enabled?'ENABLE':'DISABLE')+' AUTO DELIVERY '+id)throw new Error('Automatic delivery confirmation mismatch.');
  const file=this.file(id),lock=file+'.lock';try{durable(lock,String(process.pid))}catch(e){if(hasCode(e,'EEXIST'))throw new Error('Automatic delivery policy is locked.');throw e}
  try{
   const p=this.preview(id,vault);
   if(enabled&&(!p.recipients.length||p.project.digest!==expectedProjectDigest||p.configDigest!==expectedConfigDigest))throw new Error('Displayed automatic delivery scope changed or no recipients configured.');
   const body=policySchema.parse({schema:1,project:p.project,enabled,recipients:enabled?p.recipients.map(({recipientId,connectionDigest})=>({recipientId,connectionDigest})):[],updatedAt:new Date().toISOString()});
   const temp=file+'.'+crypto.randomBytes(8).toString('hex')+'.tmp';
   try{durable(temp,JSON.stringify({...body,signature:signature(this.store,body)},null,2)+'\n');fs.renameSync(temp,file)}finally{try{fs.unlinkSync(temp)}catch(e){if(!hasCode(e,'ENOENT'))throw e}}
   return this.get(id);
  }finally{fs.unlinkSync(lock)}
 }
 /** @param {string} id @param {Policy} approved @param {Recipient} recipient @param {ConnectionState} vault */
 allows(id,approved,recipient,vault){
  try{
   const latest=this.get(id),p=this.registry.get(id);
   if(!latest?.enabled||latest.project.digest!==projectBinding(p).digest||idFor(latest)!==idFor(approved)||!p.notifications.settings.enabled)return false;
   const key=recipientKey(recipient);
   if(!p.notifications.settings.recipients.some(r=>recipientKey(r)===key))return false;
   const fingerprint=vault.fingerprint(recipient);return !!fingerprint&&latest.recipients.some(r=>r.recipientId===key&&r.connectionDigest===fingerprint);
  }catch{return false}
 }
}
/** Combines automatic scan and separately authorized delivery; no OS installation or live connection by default.
 * @param {Store} store @param {SchedulerOps} ops @param {BoundVault} vault @param {TransportFactory} transportFactory @param {()=>number} [clock]
 */
export async function workerTick(store,ops,vault,transportFactory,clock=Date.now){
 const scheduler=new LocalScheduler(store,clock),scans=await scheduler.tick(ops),policy=new AutoDeliveryPolicy(store),registry=new ProjectRegistry(store);
 const attempts=[];
 for(const profile of registry.list()){
  try{
   const id=profile.id,approval=policy.get(id);
   if(!approval?.enabled||approval.project.digest!==projectBinding(profile).digest)continue;
   /** @param {{repo:string,branch:string,commit:string,scanId?:string}} scope */
   const fresh=scope=>{
    if(!ops.fresh(scope)||!scope.scanId)return false;
    const r=store.get('scans',scope.scanId),age=clock()-Date.parse(r.createdAt),state=scheduler.get(id);
    if(r.project?.digest!==approval.project.digest||r.summary.unchecked!==0||r.registry!=='public-npm'||r.mode!=='committed'||r.scope.repo!==scope.repo||r.scope.branch!==scope.branch||r.scope.commit!==scope.commit||age<0)return false;
    if(state?.enabled&&state.branch===scope.branch){
     if(state.project.digest!==approval.project.digest||(state.lastAttempt!==null&&(Date.parse(r.createdAt)<state.lastAttempt||(state.lastStatus!=='completed'&&Date.parse(r.createdAt)===state.lastAttempt))))return false;
     return age<=state.intervalHours*3600000;
    }
    return age<=24*3600000;
   };
   const transport=transportFactory({resolve:r=>{const target=approval.recipients.find(x=>x.recipientId===recipientKey(r));if(!target||!policy.allows(id,approval,r,vault))throw new Error('Automatic delivery permission changed.');return vault.resolve(r,target.connectionDigest)}});
   const result=await new NotificationDelivery(store,clock).dispatch(id,fresh,transport,{
    confirmation:'DELIVER PROJECT '+id,expectedProjectDigest:approval.project.digest,
    recipientReady:r=>policy.allows(id,approval,r,vault)
   });
   if(result.attempts.length)attempts.push({project:id,attempts:result.attempts});
  }catch{attempts.push({project:profile.id,status:'delivery_blocked'})}
 }
 return {scans,delivery:attempts};
}
