// @ts-check
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import {z} from 'zod';
import {assertRealDirectory,readSmall,json,signature,idFor} from './artifact-store.mjs';
/** @typedef {import('./artifact-store.mjs').Store} Store */
const recipient=z.strictObject({channel:z.enum(['email','slack','teams','google_chat','discord','telegram','mattermost','rocket_chat','webex','matrix','custom_webhook']),destination:z.string().min(1).max(200),role:z.enum(['developer','manager']),connectionRef:z.string().regex(/^[a-z0-9][a-z0-9._-]{0,63}$/i).optional()}).superRefine((r,ctx)=>{
 if(r.channel==='email'?!z.email().safeParse(r.destination).success:/[\r\n\x00-\x1f]|:\/\//.test(r.destination))
  ctx.addIssue({code:'custom',message:'Use an email address or non-secret channel reference, not a webhook URL.'});
});
export const notificationSettingsSchema=z.strictObject({
 enabled:z.boolean(),recipients:z.array(recipient).max(50),frequency:z.enum(['on_change','daily_digest','weekly_digest']),
 managerDigest:z.enum(['none','daily','weekly']),events:z.strictObject({updates:z.boolean(),applied:z.boolean(),failures:z.boolean()})
}).superRefine((value,ctx)=>{
 if(value.enabled&&(!value.recipients.length||!Object.values(value.events).some(Boolean)))ctx.addIssue({code:'custom',message:'Enabled notifications require recipients and at least one event.'});
 const keys=value.recipients.map(r=>r.channel+':'+(r.connectionRef||'')+':'+r.destination.toLowerCase()+':'+r.role);
 if(new Set(keys).size!==keys.length)ctx.addIssue({code:'custom',message:'Duplicate notification recipient.'});
});
export const projectNotificationSchema=z.strictObject({
 source:z.enum(['none','custom','global-copy']),settings:notificationSettingsSchema,copiedFrom:z.string().regex(/^[a-f0-9]{64}$/).optional()
}).superRefine((v,ctx)=>{
 if((v.source==='global-copy')!==!!v.copiedFrom||(v.source==='none'&&v.settings.enabled))
  ctx.addIssue({code:'custom',message:'Invalid notification source.'});
});
const defaultsSchema=z.strictObject({schema:z.literal(1),settings:notificationSettingsSchema,updatedAt:z.string(),signature:z.string().regex(/^[a-f0-9]{64}$/)});
/** @typedef {z.output<typeof notificationSettingsSchema>} NotificationSettings */
/** @typedef {z.output<typeof projectNotificationSchema>} ProjectNotifications */
/** @returns {NotificationSettings} */
export function disabledNotifications(){return {enabled:false,recipients:[],frequency:'on_change',managerDigest:'none',events:{updates:true,applied:true,failures:false}}}
/** @returns {ProjectNotifications} */
export function noProjectNotifications(){return {source:'none',settings:disabledNotifications()}}
/** @param {unknown} value @returns {NotificationSettings} */
export function parseNotificationSettings(value){const parsed=notificationSettingsSchema.safeParse(value);if(!parsed.success)throw new Error('Invalid notification settings; credentials and webhook URLs are not allowed.');return parsed.data}
/** @param {unknown} error @param {string} code */
function hasCode(error,code){return error instanceof Error&&'code' in error&&error.code===code}
/** Global defaults are configuration only. No notifier is executed. */
export class NotificationDefaults{
 /** @param {Store} store */
 constructor(store){
  this.store=store;assertRealDirectory(store.dir);this.dir=path.join(store.dir,'notifications');
  try{fs.mkdirSync(this.dir,{mode:0o700})}catch(error){if(!hasCode(error,'EEXIST'))throw error}
  assertRealDirectory(this.dir);
 }
 file(){assertRealDirectory(this.store.dir);assertRealDirectory(this.dir);return path.join(this.dir,'global.json')}
 get(){
  const file=this.file();if(!fs.existsSync(file)){const settings=disabledNotifications();return {settings,digest:idFor(settings),configured:false}}
  const parsed=defaultsSchema.safeParse(json(readSmall(file),'global notifications'));if(!parsed.success)throw new Error('Invalid global notification settings.');
  const {signature:sig,...body}=parsed.data;
  if(!crypto.timingSafeEqual(Buffer.from(sig,'hex'),Buffer.from(signature(this.store,body),'hex')))throw new Error('Global notification settings integrity mismatch.');
  return {settings:body.settings,digest:idFor(body),configured:true};
 }
 /** @param {unknown} value @param {string} confirmation */
 save(value,confirmation){
  if(confirmation!=='SAVE GLOBAL NOTIFICATIONS')throw new Error('Notification confirmation mismatch.');
  const settings=parseNotificationSettings(value),file=this.file(),before=fs.existsSync(file)?readSmall(file):null;
  if(before){this.get();if(!readSmall(file).equals(before))throw new Error('Global defaults changed concurrently.')}
  const body={schema:1,settings,updatedAt:new Date().toISOString()},data=JSON.stringify({...body,signature:signature(this.store,body)},null,2)+'\n';
  const temp=path.join(this.dir,'.global-'+crypto.randomBytes(8).toString('hex')+'.tmp');
  try{
   const fd=fs.openSync(temp,'wx',0o600);try{fs.writeFileSync(fd,data);fs.fsyncSync(fd)}finally{fs.closeSync(fd)}
   if(before?!readSmall(file).equals(before):fs.existsSync(file))throw new Error('Global defaults changed concurrently.');
   fs.renameSync(temp,file);
  }finally{try{fs.unlinkSync(temp)}catch(error){if(!hasCode(error,'ENOENT'))throw error}}
  return this.get();
 }
 /** @returns {ProjectNotifications} */
 copy(){const result=this.get();return {source:'global-copy',settings:parseNotificationSettings(result.settings),copiedFrom:result.digest}}
}
