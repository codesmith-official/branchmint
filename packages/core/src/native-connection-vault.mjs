// @ts-check
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {z} from 'zod';
import {assertRealDirectory,readSmall,json,signature,idFor} from './artifact-store.mjs';
import {recipientKey} from './notification-outbox.mjs';
import {providerEndpoint} from './notification-http.mjs';
import {smtpConnection} from './notification-smtp.mjs';
import {WindowsConnectionVault} from './windows-connection-vault.mjs';

/** @typedef {import('./artifact-store.mjs').Store} Store */
/** @typedef {import('./notification-settings.mjs').NotificationSettings['recipients'][number]} Recipient */
const refSchema=z.string().regex(/^[a-z0-9][a-z0-9._-]{0,63}$/i),digest=z.string().regex(/^[a-f0-9]{64}$/);
const schema=z.strictObject({schema:z.literal(1),ref:refSchema,recipientId:digest,account:digest,generation:digest,secretSignature:digest,createdAt:z.string(),updatedAt:z.string()});
const SERVICE='com.codesmith.branchmint.connections';
/** @typedef {{get:(account:string)=>string|null,set:(account:string,value:string)=>void,remove:(account:string)=>boolean}} Backend */
/** @param {unknown} e @param {string} code */
function hasCode(e,code){return e instanceof Error&&'code' in e&&e.code===code}
/** @param {string} file @param {string} value */
function durable(file,value){const fd=fs.openSync(file,'wx',0o600);try{fs.writeFileSync(fd,value);fs.fsyncSync(fd)}finally{fs.closeSync(fd)}}
const KEYRING_SCRIPT=`
import {AsyncEntry} from '@napi-rs/keyring';
let input='';
try{
 for await(const chunk of process.stdin)input+=chunk.toString('utf8');
 const p=JSON.parse(input);
 const opts=process.platform==='linux'?{linux:{store:'secret-service'}}:undefined;
 if(!['linux','darwin'].includes(process.platform))throw Error();
 if(!/^[a-f0-9]{64}$/.test(p.account))throw Error();
 const entry=new AsyncEntry('com.codesmith.branchmint.connections',p.account,opts),signal=AbortSignal.timeout(9000);
 let result=null;
 if(p.op==='get')result=await entry.getPassword(signal);
 else if(p.op==='set'){await entry.setPassword(p.value,signal);result=true}
 else if(p.op==='remove')result=await entry.deletePassword(signal);
 else throw Error();
 process.stdout.write(JSON.stringify({result}));
}catch{process.exitCode=1}
`;
/** @param {'get'|'set'|'remove'} op @param {string} account @param {string} [value] */
function invokeKeyring(op,account,value){
 if(!['linux','darwin'].includes(process.platform))throw new Error('Native Keychain/Secret Service is unavailable on this platform.');
 const env={...process.env};delete env.NODE_OPTIONS;delete env.NODE_PATH;
 const result=spawnSync(process.execPath,['--input-type=module','-e',KEYRING_SCRIPT],{cwd:fileURLToPath(new URL('../../..',import.meta.url)),input:JSON.stringify({op,account,...(value!==undefined?{value}:{})}),encoding:'utf8',timeout:12000,maxBuffer:65536,windowsHide:true,env});
 if(result.error||result.status!==0)throw new Error('OS credential store unavailable or locked; plaintext fallback disabled.');
 try{return JSON.parse(result.stdout).result}catch{throw new Error('OS credential store returned an invalid response.')}
}
/** @type {Backend} */
const nativeBackend={
 get:account=>{const result=invokeKeyring('get',account);if(result!==null&&typeof result!=='string')throw new Error('Invalid OS credential result.');return result},
 set:(account,value)=>{if(invokeKeyring('set',account,value)!==true)throw new Error('OS credential save failed.')},
 remove:account=>{const result=invokeKeyring('remove',account);if(typeof result!=='boolean')throw new Error('OS credential removal failed.');return result}
};
/** @param {Recipient} recipient @param {string} value */
function validate(recipient,value){if(recipient.channel==='email')smtpConnection(recipient,value);else providerEndpoint(recipient,value)}
/**
 * macOS Keychain or Linux Secret Service; never use the transient Linux kernel keyring or plaintext.
 * Credential values remain in one app-owned keyring entry per generation, with signed reference metadata.
 * The backend can be injected for deterministic tests without reading/writing a real keychain.
 */
export class NativeConnectionVault{
 /** @param {Store} store @param {Backend} [backend] */
 constructor(store,backend=nativeBackend){
  this.store=store;this.backend=backend;assertRealDirectory(store.dir);this.dir=path.join(store.dir,'native-connections');
  try{fs.mkdirSync(this.dir,{mode:0o700})}catch(e){if(!hasCode(e,'EEXIST'))throw e}assertRealDirectory(this.dir);
 }
 /** @param {string} ref */
 file(ref){if(!refSchema.safeParse(ref).success)throw new Error('Invalid connection reference.');assertRealDirectory(this.store.dir);assertRealDirectory(this.dir);return path.join(this.dir,idFor(ref.toLowerCase())+'.json')}
 /** @param {string} ref */
 lock(ref){const file=this.file(ref)+'.lock';try{durable(file,String(process.pid));return ()=>fs.unlinkSync(file)}catch(e){if(hasCode(e,'EEXIST'))throw new Error('Connection is locked; inspect interrupted setup.');throw e}}
 /** @param {Recipient} recipient */
 read(recipient){
  const ref=refSchema.parse(recipient.connectionRef),{signature:sig,...body}=json(readSmall(this.file(ref)),'native connection reference');
  if(typeof sig!=='string'||!digest.safeParse(sig).success||!crypto.timingSafeEqual(Buffer.from(sig,'hex'),Buffer.from(signature(this.store,body),'hex')))throw new Error('Connection record integrity mismatch.');
  const v=schema.parse(body);
  if(v.ref!==ref||v.recipientId!==recipientKey(recipient)||v.account!==idFor({service:SERVICE,state:this.store.dir,ref:ref.toLowerCase(),recipientId:v.recipientId,generation:v.generation}))throw new Error('Connection does not belong to this recipient.');
  return v;
 }
 /** @param {Recipient} recipient */
 has(recipient){try{this.read(recipient);return true}catch{return false}}
 /** @param {Recipient} recipient */
 fingerprint(recipient){try{return idFor(this.read(recipient))}catch{return null}}
 /** @param {Recipient} recipient @param {string} [expectedFingerprint] */
 resolve(recipient,expectedFingerprint){
  const record=this.read(recipient);
  if(expectedFingerprint!==undefined&&idFor(record)!==expectedFingerprint)throw new Error('Connection changed after authorization.');
  const secret=this.backend.get(record.account);
  if(typeof secret!=='string'||signature(this.store,{secret,account:record.account})!==record.secretSignature)throw new Error('OS credential unavailable or changed outside BranchMint.');
  validate(recipient,secret);return secret;
 }
 /** @param {Recipient} recipient @param {string} secret @param {{confirmation:string,replace?:boolean}} options */
 save(recipient,secret,{confirmation,replace=false}){
  const ref=refSchema.parse(recipient.connectionRef);if(confirmation!==(replace?'ROTATE':'SAVE')+' CONNECTION '+ref)throw new Error('Connection confirmation mismatch.');
  validate(recipient,secret);const release=this.lock(ref);
  try{
   const file=this.file(ref),exists=fs.existsSync(file);if(exists!==replace)throw new Error(exists?'Connection already exists; explicit rotation required.':'Connection not found.');
   const old=replace?this.read(recipient):null,before=old?readSmall(file):null,recipientId=recipientKey(recipient),generation=crypto.randomBytes(32).toString('hex');
   const account=idFor({service:SERVICE,state:this.store.dir,ref:ref.toLowerCase(),recipientId,generation}),at=new Date().toISOString();
   const body=schema.parse({schema:1,ref,recipientId,account,generation,secretSignature:signature(this.store,{secret,account}),createdAt:old?.createdAt??at,updatedAt:at});
   const temp=file+'.'+crypto.randomBytes(8).toString('hex')+'.tmp';
   let saved=false,created=false;
   try{
    if(this.backend.get(account)!==null)throw new Error('Unexpected OS credential already exists.');
    created=true;this.backend.set(account,secret);if(this.backend.get(account)!==secret)throw new Error('OS credential readback failed.');
    durable(temp,JSON.stringify({...body,signature:signature(this.store,body)},null,2)+'\n');
    if(before&&!before.equals(readSmall(file)))throw new Error('Connection changed concurrently.');
    if(!before&&fs.existsSync(file))throw new Error('Connection appeared concurrently.');
    fs.renameSync(temp,file);saved=true;
   }finally{
    try{fs.unlinkSync(temp)}catch(e){if(!hasCode(e,'ENOENT'))throw e}
    if(!saved&&created){try{this.backend.remove(account)}catch{/* orphan cannot be used without signed metadata */}}
   }
   let cleanupRequired=false;if(old){try{this.backend.remove(old.account)}catch{cleanupRequired=true}}
   this.read(recipient);return {ref,configured:true,recipientId,cleanupRequired};
  }finally{release()}
 }
 /** @param {Recipient} recipient @param {string} confirmation */
 remove(recipient,confirmation){
  const ref=refSchema.parse(recipient.connectionRef);if(confirmation!=='REMOVE CONNECTION '+ref)throw new Error('Connection confirmation mismatch.');
  const release=this.lock(ref);try{const record=this.read(recipient);this.backend.remove(record.account);if(this.backend.get(record.account)!==null)throw new Error('OS credential deletion not verified.');fs.unlinkSync(this.file(ref));return {ref,configured:false}}finally{release()}
 }
}
/** @param {Store} store */
export function createConnectionVault(store){
 if(process.platform==='win32')return new WindowsConnectionVault(store);
 if(process.platform==='linux'||process.platform==='darwin')return new NativeConnectionVault(store);
 throw new Error('No supported OS credential storage; plaintext fallback disabled.');
}
