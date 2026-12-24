// @ts-check
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import crypto from 'node:crypto';
import { ARTIFACT_SCHEMAS, validateArtifact } from './contracts.mjs';

/** @typedef {import('./contracts.mjs').ArtifactKind} ArtifactKind */
/** @template {ArtifactKind} K @typedef {import('zod').output<(typeof ARTIFACT_SCHEMAS)[K]>} ArtifactOf */
export const LIMIT=8*1024*1024;

/** Canonical, deterministic JSON. Never hash a value that cannot persist as JSON.
 * @param {unknown} value
 * @returns {string}
 */
export function canonical(value){
 if(value===null||typeof value==='string'||typeof value==='boolean'||(typeof value==='number'&&Number.isFinite(value)))return JSON.stringify(value);
 if(Array.isArray(value))return '['+Array.from(value,canonical).join(',')+']';
 if(value&&typeof value==='object'&&(Object.getPrototypeOf(value)===Object.prototype||Object.getPrototypeOf(value)===null)){
  const record=/** @type {Record<string,unknown>} */(value);
  return '{'+Object.keys(record).sort().map(key=>JSON.stringify(key)+':'+canonical(record[key])).join(',')+'}';
 }
 throw new Error('Cannot hash a non-JSON value.');
}

/** @param {import('node:crypto').BinaryLike} value */
export const hash=value=>crypto.createHash('sha256').update(value).digest('hex');
/** @param {unknown} value */
export const idFor=value=>hash(canonical(value));

/** @param {Buffer|string} data @param {string} label @returns {Record<string,unknown>} */
export function json(data,label){
 try{
  const value=/** @type {unknown} */(JSON.parse(typeof data==='string'?data:data.toString('utf8')));
  if(!value||typeof value!=='object'||Array.isArray(value))throw new Error('Not a JSON object');
  return /** @type {Record<string,unknown>} */(value);
 }catch{throw new Error('Invalid JSON: '+label)}
}

/** @param {string} file */
export function readSmall(file){
 const st=fs.lstatSync(file);
 if(!st.isFile()||st.isSymbolicLink()||st.size>LIMIT)throw new Error('Invalid or oversized regular file: '+path.basename(file));
 const bytes=fs.readFileSync(file);
 if(bytes.length>LIMIT)throw new Error('File grew beyond safety limit: '+path.basename(file));
 return bytes;
}

/** @param {string} dir */
export function assertRealDirectory(dir){
 const st=fs.lstatSync(dir);
 if(!st.isDirectory()||st.isSymbolicLink()||path.relative(dir,fs.realpathSync.native(dir))!=='')throw new Error('Unsafe state directory: '+path.basename(dir));
 return dir;
}

/** @param {unknown} error @param {string} code */
function hasCode(error,code){return error instanceof Error&&'code' in error&&error.code===code}
/** @param {Record<string,unknown>} value */
function contentId(value){const {id,...body}=value;return idFor(body)}

export class Store {
 /** @param {string} [dir] */
 constructor(dir=path.join(os.homedir(),'.branchmint')){
  const requested=path.resolve(dir),parent=path.dirname(requested);
  if(requested===parent)throw new Error('State must be an application-owned directory.');
  // Canonicalize the selected parent once (macOS /var is an ordinary system
  // alias). Never resolve a symlink at the state root itself or below it.
  fs.mkdirSync(parent,{recursive:true,mode:0o700});
  const root=path.join(fs.realpathSync.native(parent),path.basename(requested));
  fs.mkdirSync(root,{recursive:true,mode:0o700});
  assertRealDirectory(root);this.dir=root;
  for(const kind of Object.keys(ARTIFACT_SCHEMAS)){
   const sub=path.join(this.dir,kind);
   try{fs.mkdirSync(sub,{mode:0o700})}catch(error){if(!hasCode(error,'EEXIST'))throw error}
   assertRealDirectory(sub);
  }
 }
 /** @param {ArtifactKind} kind @param {string} id */
 file(kind,id){
  if(!Object.hasOwn(ARTIFACT_SCHEMAS,kind)||typeof id!=='string'||!/^[a-f0-9]{64}$/.test(id))throw new Error('Invalid artifact ID');
  assertRealDirectory(this.dir);
  return path.join(assertRealDirectory(path.join(this.dir,kind)),id+'.json');
 }
 /**
  * @template {ArtifactKind} K
  * @param {K} kind
  * @param {NoInfer<ArtifactOf<K>>} value
  */
 put(kind,value){
  const obj=validateArtifact(kind,value),file=this.file(kind,obj.id);
  if((kind==='scans'||kind==='plans'||kind==='repairCandidates')&&contentId(obj)!==obj.id)throw new Error('Artifact content integrity mismatch.');
  const body=JSON.stringify(obj,null,2)+'\n';
  if(Buffer.byteLength(body)>LIMIT)throw new Error('Artifact exceeds safety limit.');
  fs.writeFileSync(file,body,{mode:0o600,flag:'wx'});
  return obj.id;
 }
 /**
  * @template {ArtifactKind} K
  * @param {K} kind
  * @param {string} id
  * @returns {ArtifactOf<K>}
  */
 get(kind,id){
  const obj=json(readSmall(this.file(kind,id)),kind);
  if(obj.id!==id)throw new Error('Artifact ID does not match requested file.');
  if((kind==='scans'||kind==='plans'||kind==='repairCandidates')&&contentId(obj)!==id)throw new Error('Artifact content integrity mismatch.');
  return validateArtifact(kind,obj);
 }
 key(){
  assertRealDirectory(this.dir);const file=path.join(this.dir,'approval.key');
  if(!fs.existsSync(file)){
   try{fs.writeFileSync(file,crypto.randomBytes(32),{mode:0o600,flag:'wx'})}catch(error){if(!hasCode(error,'EEXIST'))throw error}
  }
  const key=readSmall(file);if(key.length!==32)throw new Error('Invalid approval key');return key;
 }
}
/** @param {Store} store @param {unknown} body */
export function signature(store,body){return crypto.createHmac('sha256',store.key()).update(canonical(body)).digest('hex')}
