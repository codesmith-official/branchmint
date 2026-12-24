// @ts-check
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import {z} from 'zod';
import {assertRealDirectory,readSmall,json,signature,idFor} from './artifact-store.mjs';
import {projectNotificationSchema,noProjectNotifications} from './notification-settings.mjs';
/** @typedef {import('./artifact-store.mjs').Store} Store */
const projectId=z.string().regex(/^[a-z0-9][a-z0-9-]{0,63}$/);
const digest=z.string().regex(/^[a-f0-9]{64}$/);
const branch=z.string().min(1).max(240);
const scope=z.string().regex(/^@[a-z0-9][a-z0-9._~-]*$/i);
const inputSchema=z.strictObject({
 id:projectId,name:z.string().min(1).max(80),repo:z.string().min(1),defaultBranch:branch,
 branches:z.array(branch).min(1).max(20),publicNpm:z.boolean(),allowedScopes:z.array(scope).max(100),notifications:projectNotificationSchema.optional()
});
const profileSchema=inputSchema.extend({schema:z.literal(1),createdAt:z.string(),updatedAt:z.string(),notifications:projectNotificationSchema,signature:digest});
/** @typedef {z.output<typeof inputSchema>} ProjectInput */
/** @typedef {z.output<typeof profileSchema>} ProjectProfile */
/** @typedef {{id:string,digest:string}} ProjectBinding */
/** @typedef {{repo:string,branches:string[]}} RepositoryInfo */
/** @typedef {{project?:ProjectBinding|undefined,scope:{repo:string,branch:string},registry:string,allowedScopes:string[]}} BoundArtifact */
/** @param {unknown} value @returns {ProjectInput} */
function validateInput(value){
 const result=inputSchema.safeParse(value);if(!result.success)throw new Error('Invalid project configuration.');
 const p=result.data;if(!p.name.trim()||new Set(p.branches).size!==p.branches.length||!p.branches.includes(p.defaultBranch)||new Set(p.allowedScopes).size!==p.allowedScopes.length||(!p.publicNpm&&p.allowedScopes.length))throw new Error('Invalid project branch or registry policy.');
 return p;
}
/** @param {ProjectProfile} profile */
export function projectBinding(profile){const {signature:ignored,...body}=profile;return {id:profile.id,digest:idFor(body)}}
/** @param {ProjectProfile} profile */
export function displayProject(profile){const {signature:ignored,...body}=profile;return {...body,configDigest:projectBinding(profile).digest}}
/** @param {unknown} error @param {string} code */
function hasCode(error,code){return error instanceof Error&&'code' in error&&error.code===code}
/** @param {string} file @param {string} data */
function writeDurable(file,data){const fd=fs.openSync(file,'wx',0o600);try{fs.writeFileSync(fd,data);fs.fsyncSync(fd)}finally{fs.closeSync(fd)}}

export class ProjectRegistry{
 /** @param {Store} store */
 constructor(store){
  this.store=store;assertRealDirectory(store.dir);this.dir=path.join(store.dir,'projects');
  try{fs.mkdirSync(this.dir,{mode:0o700})}catch(error){if(!hasCode(error,'EEXIST'))throw error}
  assertRealDirectory(this.dir);
 }
 /** @param {string} id */
 file(id){if(!projectId.safeParse(id).success)throw new Error('Invalid project ID.');assertRealDirectory(this.store.dir);assertRealDirectory(this.dir);return path.join(this.dir,id+'.json')}
 /** @param {string} id @returns {ProjectProfile} */
 get(id){
  const raw=json(readSmall(this.file(id)),'project profile'),parsed=profileSchema.safeParse(raw);
  if(!parsed.success||parsed.data.id!==id)throw new Error('Invalid project profile.');
  const {signature:sig,...body}=parsed.data;
  if(!crypto.timingSafeEqual(Buffer.from(sig,'hex'),Buffer.from(signature(this.store,body),'hex')))throw new Error('Project profile integrity mismatch.');
  const {schema,createdAt,updatedAt,...input}=body;validateInput(input);
  return parsed.data;
 }
 list(){
  assertRealDirectory(this.dir);
  return fs.readdirSync(this.dir).filter(file=>/^[a-z0-9][a-z0-9-]{0,63}\.json$/.test(file)).sort().map(file=>this.get(file.slice(0,-5)));
 }
 /**
  * Persist an explicitly approved profile. The injected resolver must use
  * local Git only; no project configuration can authorize arbitrary paths.
  * @param {unknown} value
  * @param {(repo:string)=>RepositoryInfo} resolveRepo
  * @param {{replace?:boolean,confirmation:string}} options
  * @returns {ProjectProfile}
  */
 save(value,resolveRepo,{replace=false,confirmation}){
  const input=validateInput(value),file=this.file(input.id),expected=(replace?'REPLACE':'REGISTER')+' PROJECT '+input.id;
  if(confirmation!==expected)throw new Error('Project confirmation mismatch.');
  const observed=resolveRepo(input.repo);
  if(fs.realpathSync.native(input.repo)!==observed.repo||input.branches.some(b=>!observed.branches.includes(b)))throw new Error('Choose the repository root and existing exact local branches.');
  if(replace!==fs.existsSync(file))throw new Error(replace?'Project does not exist.':'Project ID already exists; use explicit replace.');
  const original=replace?readSmall(file):null,previous=replace?this.get(input.id):null;
  if(original&&!readSmall(file).equals(original))throw new Error('Project changed concurrently.');
  const updatedAt=new Date().toISOString();
  const body={...input,repo:observed.repo,branches:[...input.branches].sort(),allowedScopes:[...input.allowedScopes].sort(),notifications:input.notifications??previous?.notifications??noProjectNotifications(),schema:/** @type {const} */(1),createdAt:previous?.createdAt||updatedAt,updatedAt};
  const profile=profileSchema.parse({...body,signature:signature(this.store,body)}),data=JSON.stringify(profile,null,2)+'\n';
  if(!replace)writeDurable(file,data);
  else{
   const temp=path.join(this.dir,'.'+input.id+'-'+crypto.randomBytes(8).toString('hex')+'.tmp');
   try{writeDurable(temp,data);if(!original||!readSmall(file).equals(original))throw new Error('Project changed during replacement.');fs.renameSync(temp,file)}
   finally{try{fs.unlinkSync(temp)}catch(error){if(!hasCode(error,'ENOENT'))throw error}}
  }
  return this.get(input.id);
 }
 /** @param {string} id @param {string} confirmation */
 remove(id,confirmation){
  if(confirmation!=='REMOVE PROJECT '+id)throw new Error('Project confirmation mismatch.');
  const profile=this.get(id),file=this.file(id),before=readSmall(file);
  if(projectBinding(this.get(id)).digest!==projectBinding(profile).digest||!readSmall(file).equals(before))throw new Error('Project changed during removal.');
  fs.unlinkSync(file);return {id,status:'removed',repoUnchanged:true};
 }
}
/** @param {ProjectProfile} profile @param {string} [selectedBranch] */
export function selectProject(profile,selectedBranch){
 const chosen=selectedBranch||profile.defaultBranch;
 if(!profile.branches.includes(chosen))throw new Error('Branch is outside the saved project allowlist.');
 return {project:projectBinding(profile),repo:profile.repo,branch:chosen,publicLookup:profile.publicNpm,allowedScopes:[...profile.allowedScopes]};
}
/** @param {Store} store @param {BoundArtifact} artifact */
export function verifyProjectBinding(store,artifact){
 if(!artifact.project)return;
 const p=new ProjectRegistry(store).get(artifact.project.id),binding=projectBinding(p);
 if(binding.digest!==artifact.project.digest||artifact.scope.repo!==p.repo||!p.branches.includes(artifact.scope.branch)||(artifact.registry==='public-npm'&&!p.publicNpm)||artifact.allowedScopes.some(s=>!p.allowedScopes.includes(s)))throw new Error('Project profile changed or is no longer authorized; rescan and reapprove.');
}
