// @ts-check
import {spawnSync} from 'node:child_process';
import {impactSchema} from '../../core/src/contracts.mjs';
/** @typedef {import('../../core/src/contracts.mjs').UpdatePlan} UpdatePlan */

/** @param {string} value */
export function sourcePath(value){
 return typeof value==='string'&&value.length<=500&&!value.startsWith('/')&&!value.startsWith('-')&&!value.includes('\\')&&!value.includes(':')&&!/[<>:"|?*\x00-\x1f]/.test(value)&&value.split('/').every(p=>p&&p!=='.'&&p!=='..'&&!p.startsWith('.')&&!/[. ]$/.test(p)&&!/^(con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\.|$)/i.test(p))&&/\.(?:js|jsx|mjs|cjs|ts|tsx|mts|cts|vue|svelte)$/i.test(value)&&!/(?:^|\/)(?:node_modules|dist|build|coverage|vendor|test|tests|__tests__|spec|specs|fixtures|scripts|config)(?:\/|$)|(?:^|[.\/_-])(?:test|spec|config|setup|mock)(?:[._-]|$)/i.test(value);
}
/** @param {UpdatePlan} plan */
export function inspectImpact(plan){
 const env={...process.env};for(const key of Object.keys(env))if(/^GIT_/i.test(key)||key==='NODE_OPTIONS')delete env[key];
 return impactSchema.parse(plan.changes.map(c=>{
  const p=spawnSync('git',['-C',plan.scope.repo,'-c','core.fsmonitor=false','grep','-I','-l','-z','-F','-e',c.name,plan.scope.commit,'--'],{env,encoding:'utf8',maxBuffer:2*1024*1024,timeout:30000,windowsHide:true});
  const base={package:c.name,category:c.category,from:c.from,target:c.target,updateType:c.type};
  if(p.error||![0,1].includes(p.status??-1))return {...base,paths:[],status:'incomplete',truncated:false};
  const prefix=plan.scope.commit+':',paths=[...new Set(String(p.stdout).split('\0').filter(v=>v.startsWith(prefix)).map(v=>v.slice(prefix.length)).filter(sourcePath))].sort();
  return {...base,paths:paths.slice(0,50),status:paths.length?'matched':'no_direct_matches',truncated:paths.length>50};
 }));
}
