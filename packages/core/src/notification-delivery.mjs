// @ts-check
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import {z} from 'zod';
import {assertRealDirectory,readSmall,json,signature,idFor} from './artifact-store.mjs';
import {ProjectRegistry,projectBinding} from './project-registry.mjs';
import {NotificationOutbox,recipientKey,bucket} from './notification-outbox.mjs';
import {renderChannelPreview} from './notification-preview.mjs';

/** @typedef {import('./artifact-store.mjs').Store} Store */
/** @typedef {import('./notification-settings.mjs').NotificationSettings['recipients'][number]} Recipient */
/** @typedef {ReturnType<NotificationOutbox['eligibleGroups']>['groups'][number]} Group */
/** @typedef {(scope:{repo:string,branch:string,commit:string,scanId?:string})=>boolean} FreshnessCheck */
const digest=z.string().regex(/^[a-f0-9]{64}$/);
const stamp=z.number().int().nonnegative().max(8640000000000000);
const channel=z.enum(['email','slack','teams','google_chat','discord','telegram','mattermost','rocket_chat','webex','matrix','custom_webhook']);
const resultSchema=z.discriminatedUnion('status',[
 z.strictObject({status:z.literal('accepted')}),
 z.strictObject({status:z.literal('retryable_not_sent'),retryAfterMs:z.number().int().min(0).max(86400000).optional()}),
 z.strictObject({status:z.literal('permanent_not_sent')}),
 z.strictObject({status:z.literal('unknown')})
]);
const recordSchema=z.strictObject({
 schema:z.literal(1),id:digest,project:z.strictObject({id:z.string().regex(/^[a-z0-9][a-z0-9-]{0,63}$/),digest}),
 recipientId:digest,channel,eventIds:z.array(digest).min(1).max(3),attempt:z.number().int().min(1).max(4),
 startedAt:stamp,finishedAt:stamp.nullable(),nextRetry:stamp.nullable(),
 status:z.enum(['pending','accepted','retryable_not_sent','permanent_not_sent','unknown','exhausted'])
}).superRefine((v,ctx)=>{
 if(new Set(v.eventIds).size!==v.eventIds.length||
    (v.status==='pending')!==(v.finishedAt===null)||
    (v.status==='retryable_not_sent')!==(v.nextRetry!==null)||
    (v.finishedAt!==null&&v.finishedAt<v.startedAt)||
    (v.nextRetry!==null&&v.finishedAt!==null&&v.nextRetry<v.finishedAt))
  ctx.addIssue({code:'custom',message:'Invalid delivery state.'});
});
/** @typedef {z.output<typeof recordSchema>} Attempt */
/** @typedef {{recipient:Recipient,payload:ReturnType<typeof renderChannelPreview>,attemptId:string,signal:AbortSignal}} DispatchRequest */
/** @typedef {(request:DispatchRequest)=>Promise<z.output<typeof resultSchema>>} Transport */
/** @param {unknown} error @param {string} code */
function hasCode(error,code){return error instanceof Error&&'code' in error&&error.code===code}
/** @param {string} root @param {string} name */
function subdir(root,name){assertRealDirectory(root);const dir=path.join(root,name);try{fs.mkdirSync(dir,{mode:0o700})}catch(e){if(!hasCode(e,'EEXIST'))throw e}return assertRealDirectory(dir)}
/** @param {string} file @param {string} data */
function writeDurable(file,data){const fd=fs.openSync(file,'wx',0o600);try{fs.writeFileSync(fd,data);fs.fsyncSync(fd)}finally{fs.closeSync(fd)}}
/** @param {Group} group @param {number} now */
function isDue(group,now){
 const d=group.delivery;
 if(group.events.some(e=>!Number.isFinite(Date.parse(e.observedAt))||Date.parse(e.observedAt)>now))return false;
 if(d.frequency==='on_change')return true;
 const current=bucket(new Date(now),d.frequency,'',Intl.DateTimeFormat().resolvedOptions().timeZone);
 return current>d.bucket; // a closed local digest calendar bucket, not each scheduler tick
}
/** @param {string} name @param {Group} group */
function payloadFor(name,group){
 const title='BranchMint: '+name+(group.delivery.frequency==='on_change'?' update':' digest '+group.delivery.bucket);
 // All event summaries precede optional package details so bounded payloads still identify each event.
 const lines=[title,'Local project report; remote state not verified.'];
 for(const e of group.events)lines.push('',e.branch.slice(0,100)+' @ '+e.commit.slice(0,12)+' | '+e.kind+' | '+e.total+' packages'+(e.validation?' | validation: '+e.validation:'')+(e.state==='local_applied_unpushed'?' | applied locally, not pushed by BranchMint':''));
 lines.push('Review and approve only in BranchMint.');
 for(const e of group.events){lines.push('',e.branch.slice(0,100)+' package details:');for(const row of e.rows.slice(0,3))lines.push(row.name+' '+row.from+' -> '+row.to+(row.actionable?'':' (report-only)'));if(e.total>3)lines.push('More packages in the local report.')}
 // This milestone uses provider-shaped payloads with an injected mock transport only.
 return renderChannelPreview(group.delivery.channel,title,lines.join('\n'));
}
/**
 * Durable delivery attempts. No default transport, endpoint, credentials or OS service.
 * An adapter must explicitly distinguish a confirmed non-send from an ambiguous outcome.
 * Pending/unknown attempts are never blindly retried.
 */
export class NotificationDelivery{
 /** @param {Store} store @param {()=>number} [clock] @param {number} [timeoutMs] */
 constructor(store,clock=Date.now,timeoutMs=15000){
  if(!Number.isSafeInteger(timeoutMs)||timeoutMs<1||timeoutMs>60000)throw new Error('Invalid delivery timeout.');this.timeoutMs=timeoutMs;
  this.store=store;this.clock=clock;this.outbox=new NotificationOutbox(store);this.registry=new ProjectRegistry(store);
  const root=subdir(store.dir,'notifications');this.dir=subdir(root,'delivery-attempts');this.locks=subdir(root,'delivery-locks');
 }
 /** @param {string} id */
 file(id){if(!digest.safeParse(id).success)throw new Error('Invalid delivery attempt ID.');assertRealDirectory(this.store.dir);assertRealDirectory(this.dir);return path.join(this.dir,id+'.json')}
 /** @param {string} id @returns {Attempt} */
 get(id){
  const {signature:sig,...body}=json(readSmall(this.file(id)),'delivery attempt');
  if(typeof sig!=='string'||!digest.safeParse(sig).success||!crypto.timingSafeEqual(Buffer.from(sig,'hex'),Buffer.from(signature(this.store,body),'hex')))throw new Error('Delivery attempt integrity mismatch.');
  const record=recordSchema.parse(body);if(record.id!==id)throw new Error('Delivery attempt identity mismatch.');return record;
 }
 /** @param {string} project @returns {Attempt[]} */
 list(project){
  this.registry.get(project);assertRealDirectory(this.dir);
  const names=fs.readdirSync(this.dir).filter(x=>/^[a-f0-9]{64}\.json$/.test(x));if(names.length>10000)throw new Error('Delivery history limit reached; archive policy required.');
  return names.map(name=>this.get(name.slice(0,-5))).filter(r=>r.project.id===project).sort((a,b)=>a.startedAt-b.startedAt||a.attempt-b.attempt||a.id.localeCompare(b.id));
 }
 /** @param {Attempt} record @param {boolean} [replace] */
 write(record,replace=false){
  const body=recordSchema.parse(record),file=this.file(body.id),encoded=JSON.stringify({...body,signature:signature(this.store,body)},null,2)+'\n';
  if(!replace){writeDurable(file,encoded);return this.get(body.id)}
  const before=this.get(body.id);
  if(before.status!=='pending'||before.project.digest!==body.project.digest||before.recipientId!==body.recipientId||idFor(before.eventIds)!==idFor(body.eventIds)||before.attempt!==body.attempt||before.startedAt!==body.startedAt||before.channel!==body.channel)throw new Error('Mismatched delivery attempt transition.');
  const temp=file+'.'+crypto.randomBytes(8).toString('hex')+'.tmp';
  try{writeDurable(temp,encoded);fs.renameSync(temp,file)}finally{try{fs.unlinkSync(temp)}catch(e){if(!hasCode(e,'ENOENT'))throw e}}
  return this.get(body.id);
 }
 /** @param {string} project */
 lock(project){
  const p=this.registry.get(project);assertRealDirectory(this.locks);const file=path.join(this.locks,p.id+'.lock');
  try{writeDurable(file,String(process.pid));return ()=>fs.unlinkSync(file)}catch(e){if(hasCode(e,'EEXIST'))return null;throw e}
 }
 /**
  * Explicitly authorized single dispatch pass. The supplied transport is external
  * to this module; production adapters and credential resolution are not wired yet.
  * @param {string} project @param {FreshnessCheck} fresh @param {Transport} transport
  * @param {{confirmation:string,expectedProjectDigest?:string,recipientReady?:(recipient:Recipient)=>boolean}} options
  */
 async dispatch(project,fresh,transport,{confirmation,expectedProjectDigest,recipientReady}){
  if(confirmation!=='DELIVER PROJECT '+project)throw new Error('Delivery confirmation mismatch.');
  if(typeof transport!=='function')throw new Error('Transport not configured.');
  const release=this.lock(project);if(!release)return {project,status:'busy',attempts:[]};
  /** @type {Attempt[]} */ const results=[];
  try{
   const initial=this.outbox.eligibleGroups(project,fresh),binding=projectBinding(initial.profile);
   if(expectedProjectDigest!==undefined&&binding.digest!==expectedProjectDigest)throw new Error('Project changed after delivery confirmation.');
   const history=this.list(project);const time=stamp.parse(this.clock());
   /** @param {string} recipient @param {string} event */
   const previous=(recipient,event)=>history.filter(r=>r.project.digest===binding.digest&&r.recipientId===recipient&&r.eventIds.includes(event));
   /** @param {string} recipient @param {string} event */
   const ready=(recipient,event)=>{
    const records=previous(recipient,event);
    if(records.some(r=>r.status!=='retryable_not_sent'))return false;
    return records.length<4&&records.every(r=>r.nextRetry!==null&&r.nextRetry<=time);
   };
   for(const group of initial.groups){
    if(results.length>=10)break;
    if(!isDue(group,time))continue;
    const selected=group.events.filter(e=>ready(group.delivery.recipientId,e.id)).slice(0,3);
    if(!selected.length)continue;
    // Read current authorization and freshness again immediately before dispatch.
    const current=this.outbox.eligibleGroups(project,fresh),currentBinding=projectBinding(current.profile);
    if(currentBinding.digest!==binding.digest)break;
    const found=current.groups.find(g=>g.delivery.recipientId===group.delivery.recipientId&&g.delivery.frequency===group.delivery.frequency&&g.delivery.bucket===group.delivery.bucket);
    if(!found||!isDue(found,time))continue;
    const events=found.events.filter(e=>selected.some(s=>s.id===e.id));
    if(!events.length)continue;
    const recipient=current.profile.notifications.settings.recipients.find(r=>recipientKey(r)===group.delivery.recipientId);
    if(!recipient||!recipient.connectionRef||recipient.channel!==group.delivery.channel||(recipientReady&&!recipientReady(recipient)))continue;
    // Separate delivery identity from the destination and secrets; persist only hashes.
    const eventIds=events.map(e=>e.id).sort(),attempt=1+Math.max(...eventIds.map(id=>previous(group.delivery.recipientId,id).length));
    const startedAt=stamp.parse(this.clock()),id=idFor({binding,recipientId:group.delivery.recipientId,eventIds,attempt,nonce:crypto.randomBytes(16).toString('hex')});
    const pending=this.write({schema:1,id,project:binding,recipientId:group.delivery.recipientId,channel:recipient.channel,eventIds,attempt,startedAt,finishedAt:null,nextRetry:null,status:'pending'});
    let outcome;const controller=new AbortController();
    /** @type {ReturnType<typeof setTimeout>|undefined} */ let timer;
    try{
     const timeout=new Promise((_,reject)=>{timer=setTimeout(()=>{controller.abort();reject(new Error('Transport timeout'))},this.timeoutMs)});
     outcome=resultSchema.parse(await Promise.race([transport({recipient,payload:payloadFor(current.profile.name,{delivery:found.delivery,events}),attemptId:id,signal:controller.signal}),timeout]));
    }catch{outcome=/** @type {const} */({status:'unknown'})}
    finally{if(timer!==undefined)clearTimeout(timer)}
    const finishedAt=Math.max(startedAt,stamp.parse(this.clock())),retry=outcome.status==='retryable_not_sent'&&attempt<4;
    const nextRetry=retry?finishedAt+Math.max(5*60000*2**(attempt-1),outcome.status==='retryable_not_sent'?outcome.retryAfterMs??0:0):null;
    const status=outcome.status==='retryable_not_sent'&&!retry?'exhausted':outcome.status;
    const record=this.write({...pending,finishedAt,nextRetry,status},true);
    history.push(record);results.push(record);
   }
   return {project,status:'checked',attempts:results};
  }finally{release()}
 }
}
