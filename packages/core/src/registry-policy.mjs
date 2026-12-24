// @ts-check
/** Public npm origin; never derive a network destination from a project lockfile. */
export const PUBLIC='https://registry.npmjs.org/';
export const WRITABLE_CATEGORIES=/** @type {const} */(['dependencies','devDependencies','optionalDependencies']);
export const REGISTRY_EVIDENCE=/** @type {const} */(['public_npm','non_public','unknown','mixed','custom_config']);
export const REASON_CODES=/** @type {const} */([
 'working_tree','layout_blocked','lock_mismatch','report_only','unsupported_spec','unresolved_lock',
 'duplicate_declaration','registry_not_authorized','scope_not_allowed','registry_provenance',
 'metadata_failed','metadata_incomplete'
]);
/** @typedef {typeof REGISTRY_EVIDENCE[number]} RegistryEvidence */
/** @typedef {typeof REASON_CODES[number]} ReasonCode */
/** @param {unknown} name @returns {name is string} */
export function isPackage(name){return typeof name==='string'&&name.length<=214&&/^(?:@[a-z0-9][a-z0-9._~-]*\/)?[a-z0-9][a-z0-9._~-]*$/i.test(name)}
/** @param {unknown} value @returns {value is Record<string,unknown>} */
function record(value){return !!value&&typeof value==='object'&&!Array.isArray(value)}
/** @param {string} key @returns {string|null} */
export function packageNameFromLockPath(key){
 if(!key.startsWith('node_modules/')||key.includes('\\'))return null;
 const parts=key.split('/');let i=0;let last=null;
 while(i<parts.length){
  if(parts[i++]!=='node_modules')return null;
  const first=parts[i++];if(!first)return null;
  const name=first.startsWith('@')?first+'/'+(parts[i++]||''):first;
  if(!isPackage(name))return null;last=name;
 }
 return last;
}
/** Require syntactically valid SHA-256 or stronger SRI evidence. The npm
 * installer performs actual integrity verification during preparation.
 * @param {unknown} value
 */
export function hasStrongIntegrity(value){
 if(typeof value!=='string'||value.length>4096)return false;
 return value.split(/\s+/).some(part=>{
  const match=/^(sha256|sha384|sha512)-([A-Za-z0-9+/]+={0,2})$/.exec(part);if(!match)return false;
  const algo=match[1],encoded=match[2];if(!algo||!encoded)return false;
  const bytes=Buffer.from(encoded,'base64'),length=algo==='sha256'?32:algo==='sha384'?48:64;
  return bytes.length===length&&bytes.toString('base64').replace(/=+$/,'')===encoded.replace(/=+$/,'');
 });
}
/** @param {unknown} meta @param {string} name @returns {RegistryEvidence} */
export function entryEvidence(meta,name){
 if(!record(meta)||!isPackage(name))return 'unknown';
 if(meta.link!==undefined&&meta.link!==false)return 'non_public';
 if(typeof meta.resolved!=='string'||!meta.resolved)return 'unknown';
 let url;
 try{url=new URL(meta.resolved)}catch{return 'non_public'}
 if(url.origin!=='https://registry.npmjs.org'||url.username||url.password||url.search||url.hash)return 'non_public';
 let decoded;try{decoded=decodeURIComponent(url.pathname)}catch{return 'unknown'}
 const prefix='/'+name+'/-/';
 if(!decoded.startsWith(prefix))return 'unknown';
 const leaf=decoded.slice(prefix.length);
 const base=name.split('/').at(-1);
 if(typeof meta.version!=='string'||!meta.version||meta.version.length>100||leaf!==base+'-'+meta.version+'.tgz'||leaf.includes('/')||leaf.includes('\\')||!hasStrongIntegrity(meta.integrity))return 'unknown';
 return 'public_npm';
}
/** @param {string} key @param {unknown} meta */
export function isPublicLockEntry(key,meta){const name=packageNameFromLockPath(key);return name!==null&&entryEvidence(meta,name)==='public_npm'}

/** Index ALL installed paths, including nested occurrences, so a mixed
 * private/public package name cannot be disclosed by a public scan.
 * @param {unknown} lock
 * @returns {Map<string,RegistryEvidence>}
 */
export function indexRegistryEvidence(lock){
 /** @type {Map<string,Set<RegistryEvidence>>} */
 const sightings=new Map();
 if(record(lock)&&record(lock.packages)){
  for(const [key,meta] of Object.entries(lock.packages)){
   const name=packageNameFromLockPath(key);if(!name)continue;
   const evidence=entryEvidence(meta,name);
   const set=sightings.get(name)||new Set();set.add(evidence);sightings.set(name,set);
  }
 }
 /** @type {Map<string,RegistryEvidence>} */
 const result=new Map();
 for(const [name,set] of sightings)result.set(name,set.size===1?([...set][0]??'unknown'):'mixed');
 return result;
}
