// @ts-check
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {z} from 'zod';
import {assertRealDirectory,readSmall,json,signature,idFor} from './artifact-store.mjs';
import {recipientKey} from './notification-outbox.mjs';
import {providerEndpoint} from './notification-http.mjs';
import {smtpConnection} from './notification-smtp.mjs';

/** @typedef {import('./artifact-store.mjs').Store} Store */
/** @typedef {import('./notification-settings.mjs').NotificationSettings['recipients'][number]} Recipient */
const refSchema=z.string().regex(/^[a-z0-9][a-z0-9._-]{0,63}$/i);
const digest=z.string().regex(/^[a-f0-9]{64}$/);
const b64=z.string().min(4).max(65536).regex(/^[A-Za-z0-9+/]+={0,2}$/);
const recordSchema=z.strictObject({schema:z.literal(1),ref:refSchema,recipientId:digest,ciphertext:b64,createdAt:z.string(),updatedAt:z.string()});
/** @param {unknown} e @param {string} code */
function hasCode(e,code){return e instanceof Error&&'code' in e&&e.code===code}
/** @param {string} file @param {string} value */
function durable(file,value){const fd=fs.openSync(file,'wx',0o600);try{fs.writeFileSync(fd,value);fs.fsyncSync(fd)}finally{fs.closeSync(fd)}}
const DPAPI_SCRIPT=`
$ErrorActionPreference='Stop'
try {
 Add-Type -AssemblyName System.Security
 $inputData=[Console]::In.ReadToEnd() | ConvertFrom-Json
 $bytes=[Convert]::FromBase64String([string]$inputData.data)
 $entropy=[Convert]::FromBase64String([string]$inputData.entropy)
 if($inputData.op -eq 'protect'){
  $output=[Security.Cryptography.ProtectedData]::Protect($bytes,$entropy,[Security.Cryptography.DataProtectionScope]::CurrentUser)
 }elseif($inputData.op -eq 'unprotect'){
  $output=[Security.Cryptography.ProtectedData]::Unprotect($bytes,$entropy,[Security.Cryptography.DataProtectionScope]::CurrentUser)
 }else{throw 'Invalid operation'}
 [Console]::Out.Write([Convert]::ToBase64String($output))
 [Array]::Clear($bytes,0,$bytes.Length)
 [Array]::Clear($output,0,$output.Length)
} catch {exit 1}
`;
/** @param {'protect'|'unprotect'} op @param {Buffer} bytes @param {string} recipientId */
function dpapi(op,bytes,recipientId){
 if(process.platform!=='win32')throw new Error('OS credential storage is not implemented on this platform.');
 const root=process.env.SystemRoot||'C:\\Windows',exe=path.join(root,'System32','WindowsPowerShell','v1.0','powershell.exe');
 const entropy=Buffer.from(idFor({purpose:'branchmint.connection.v1',recipientId}),'hex');
 // Constant script in argv; data/entropy travel over a private stdin pipe, never command-line arguments or a plaintext file.
 const result=spawnSync(exe,['-NoLogo','-NoProfile','-NonInteractive','-EncodedCommand',Buffer.from(DPAPI_SCRIPT,'utf16le').toString('base64')],{
  input:JSON.stringify({op,data:bytes.toString('base64'),entropy:entropy.toString('base64')}),encoding:'utf8',timeout:15000,maxBuffer:131072,windowsHide:true
 });
 if(result.error||result.status!==0||!b64.safeParse(result.stdout?.trim()).success)throw new Error('Windows user-protected connection storage unavailable.');
 return Buffer.from(result.stdout.trim(),'base64');
}
/**
 * Windows DPAPI CurrentUser encrypted connection storage. This is not a general
 * credential reader; it handles only BranchMint-owned records bound to a configured recipient.
 * No plaintext fallback on unsupported systems. Same-user malicious processes remain outside this protection boundary.
 */
export class WindowsConnectionVault{
 /** @param {Store} store */
 constructor(store){
  if(process.platform!=='win32')throw new Error('OS credential storage is not implemented on this platform.');
  this.store=store;assertRealDirectory(store.dir);this.dir=path.join(store.dir,'connections');
  try{fs.mkdirSync(this.dir,{mode:0o700})}catch(e){if(!hasCode(e,'EEXIST'))throw e}
  assertRealDirectory(this.dir);
 }
 /** @param {string} ref */
 file(ref){if(!refSchema.safeParse(ref).success)throw new Error('Invalid connection reference.');assertRealDirectory(this.store.dir);assertRealDirectory(this.dir);return path.join(this.dir,idFor(ref.toLowerCase())+'.json')}
 /** @param {string} ref */
 lock(ref){const file=this.file(ref)+'.lock';try{durable(file,String(process.pid));return ()=>fs.unlinkSync(file)}catch(e){if(hasCode(e,'EEXIST'))throw new Error('Connection is locked; inspect interrupted setup.');throw e}}
 /** @param {Recipient} recipient */
 read(recipient){
  const ref=refSchema.parse(recipient.connectionRef),file=this.file(ref);
  const {signature:sig,...body}=json(readSmall(file),'encrypted connection');
  if(typeof sig!=='string'||!digest.safeParse(sig).success||!crypto.timingSafeEqual(Buffer.from(sig,'hex'),Buffer.from(signature(this.store,body),'hex')))throw new Error('Connection record integrity mismatch.');
  const v=recordSchema.parse(body);if(v.ref!==ref||v.recipientId!==recipientKey(recipient))throw new Error('Connection does not belong to this recipient.');
  return v;
 }
 /** @param {Recipient} recipient */
 has(recipient){try{this.read(recipient);return true}catch{return false}}
 /** @param {Recipient} recipient */
 fingerprint(recipient){try{return idFor(this.read(recipient))}catch{return null}}
 /**
  * @param {Recipient} recipient @param {string} secret
  * @param {{confirmation:string,replace?:boolean}} options
  */
 save(recipient,secret,{confirmation,replace=false}){
  const ref=refSchema.parse(recipient.connectionRef);
  if(confirmation!==(replace?'ROTATE':'SAVE')+' CONNECTION '+ref)throw new Error('Connection confirmation mismatch.');
  if(recipient.channel==='email')smtpConnection(recipient,secret);else providerEndpoint(recipient,secret); // validates without network or exposing the URL
  const release=this.lock(ref);try{
  const file=this.file(ref),exists=fs.existsSync(file);
  if(exists!==replace)throw new Error(exists?'Connection already exists; explicit rotation required.':'Connection not found.');
  const old=replace?this.read(recipient):null,before=old?readSmall(file):null,recipientId=recipientKey(recipient);
  const bytes=Buffer.from(secret,'utf8');let encrypted;
  try{encrypted=dpapi('protect',bytes,recipientId).toString('base64')}finally{bytes.fill(0)}
  const at=new Date().toISOString(),body=recordSchema.parse({schema:1,ref,recipientId,ciphertext:encrypted,createdAt:old?.createdAt??at,updatedAt:at});
  const encoded=JSON.stringify({...body,signature:signature(this.store,body)},null,2)+'\n';
  if(!replace)durable(file,encoded);
  else{
   const temp=file+'.'+crypto.randomBytes(8).toString('hex')+'.tmp';
   try{durable(temp,encoded);if(!before||!before.equals(readSmall(file)))throw new Error('Connection changed; retry after review.');fs.renameSync(temp,file)}
   finally{try{fs.unlinkSync(temp)}catch(e){if(!hasCode(e,'ENOENT'))throw e}}
  }
  this.read(recipient);return {ref,configured:true,recipientId};
  }finally{release()}
 }
 /** @param {Recipient} recipient @param {string} [expectedFingerprint] */
 resolve(recipient,expectedFingerprint){
  const record=this.read(recipient);if(expectedFingerprint!==undefined&&idFor(record)!==expectedFingerprint)throw new Error('Connection changed after authorization.');const bytes=dpapi('unprotect',Buffer.from(record.ciphertext,'base64'),record.recipientId);
  try{const secret=bytes.toString('utf8');if(recipient.channel==='email')smtpConnection(recipient,secret);else providerEndpoint(recipient,secret);return secret}finally{bytes.fill(0)}
 }
 /** @param {Recipient} recipient @param {string} confirmation */
 remove(recipient,confirmation){
  const ref=refSchema.parse(recipient.connectionRef);if(confirmation!=='REMOVE CONNECTION '+ref)throw new Error('Connection confirmation mismatch.');
  const release=this.lock(ref);try{this.read(recipient);fs.unlinkSync(this.file(ref));return {ref,configured:false}}finally{release()}
 }
}
