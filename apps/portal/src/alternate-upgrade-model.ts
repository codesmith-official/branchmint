import type {Report,Row} from './types';
export const qualifiedManagers={pnpm:{adapter:'pnpmV9',version:'9.15.9',manifest:'package.json',lock:'pnpm-lock.yaml',lockKind:'pnpm-v9'},yarn:{adapter:'yarnClassic',version:'1.22.22',manifest:'package.json',lock:'yarn.lock',lockKind:'yarn-classic-v1'},yarnBerry:{adapter:'yarnBerry',version:'4.19.0',manifest:'package.json',lock:'yarn.lock',lockKind:'yarn-berry'},bun:{adapter:'bunText',version:'1.5.0',manifest:'package.json',lock:'bun.lock',lockKind:'bun-text-v2'}} as const;
export type Manager=keyof typeof qualifiedManagers;
export type Eligibility={allowed:boolean;reason:string;manager?:Manager;expectedVersion?:string;platform?:'windows'|'linux'};
export function upgradeEligibility(report:Report|null,branch:string,canMutate:boolean,projectId:string):Eligibility{
 if(!report||report.historicalWorkingTree)return {allowed:false,reason:'No current report. Recheck the branch to assess upgrade eligibility. Saved operation recovery remains available.'};
 const ecosystem=report.stored.report.ecosystem,manager=(ecosystem==='yarn'&&report.upgradeScope?.lockKind==='yarn-berry'?'yarnBerry':ecosystem) as Manager,config=ecosystem==='yarnBerry'?undefined:qualifiedManagers[manager];
 if(!config)return {allowed:false,reason:'This manager is report-only.'};
 const fail=(reason:string):Eligibility=>({allowed:false,reason,manager});
 const ready=report.upgradeReadiness?.[manager];
 if(!canMutate)return fail('Connect the authenticated local portal to prepare updates.');
 if(report.stale||report.workingTreeDirty||report.stored.report.scope.dirty||report.stored.report.scope.branch!==branch||!report.complete||report.stored.report.rootNode===false||report.stored.report.rootCoverageIncomplete||report.stored.report.summary.unchecked>0||report.stored.report.mode!=='committed'||report.stored.report.scope.checkedOut!==branch||!!report.stored.report.coverageWarnings?.length)return fail('Recheck the exact clean committed branch with complete coverage before preparing.');
 const linuxPnpm=manager==='pnpm'&&ready?.platform==='linux'&&ready.expectedVersion==='9.x';
 const linuxExact=manager!=='pnpm'&&ready?.platform==='linux'&&ready.expectedVersion===config.version;
 if(!ready||ready.state!=='approval_available'||ready.enabled!==true||ready.adapter!==config.adapter||(!linuxPnpm&&!linuxExact))return fail(ready?.reason||'This installed manager/platform has not been qualified for updates.');
 const scope=report.upgradeScope;
 const platform='linux';
 const expectedVersion=linuxPnpm?scope?.expectedVersion:config.version;
 if(!scope||scope.eligible!==true||scope.adapter!==config.adapter||scope.platform!==platform||!expectedVersion||(linuxPnpm&&!/^9\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/.test(expectedVersion))||scope.expectedVersion!==expectedVersion||scope.packageManager!==ecosystem+'@'+expectedVersion||scope.manifestPath!==config.manifest||scope.lockPath!==config.lock||scope.lockKind!==config.lockKind||scope.projectId!==projectId||scope.root!=='.'||scope.scanId!==report.scanId||scope.branch!==branch||scope.commit!==report.stored.report.scope.commit)return fail(scope?.reason||'Exact committed manager pin, lockfile and root scope have not been qualified for this report. Recheck after a supported release.');
 const direct=report.stored.report.rows;
 if(direct.length===0||direct.length>20||direct.length!==report.stored.report.summary.total||direct.some(r=>!r.name||r.id!==r.category+':'+r.name||!['dependencies','devDependencies'].includes(r.category)||typeof r.declared!=='string'||r.declared!==r.locked||!exact.test(r.declared)||!['public_npm','implicit_'+ecosystem].includes(r.registryEvidence||'')||!['up_to_date','update_available'].includes(r.status)))return fail('This qualified resolver requires at most 20 direct stable exact pins, all checked; ranges, peers, optional packages and overrides are report-only.');
 return {allowed:true,reason:ready.reason,manager,platform,expectedVersion};
}
const exact=/^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)$/;
export function selectableRows(report:Report|null):Row[]{
 if(!report||report.historicalWorkingTree)return [];
 return report.stored.report.rows.filter(r=>r.name&&r.status==='update_available'&&r.locked&&r.recommended&&exact.test(r.locked)&&exact.test(r.recommended)&&r.locked!==r.recommended&&['dependencies','devDependencies'].includes(r.category)&&!report.ignored.includes(r.id));
}
export function phrase(prefix:string,id:string){return prefix+' '+id.slice(0,12)}
export type Delta={path:string;before:string|null;after:string|null;metadataChanged:boolean};
export type UpgradeReviewData={target:{adapter:string;root:string;manifestPath:string;lockPath:string};scope:{branch:string;commit:string;repo:string};source:{manifest:string;lock:string|null};candidate:{manifest:string;lock:string|null};changes:{id:string;name:string;from:string;target:string;category:string;updateType:string}[];delta:Delta[];proofDigest:string;status:string};
export type Validation={runtimeVersion:string;runtimeFingerprint:string;baselinePassed:boolean;updatedPassed:boolean;baselineChecks?:unknown[];updatedChecks?:unknown[]};
export type Candidate={candidateId:string;reviewId:string;review:UpgradeReviewData;status:string;note?:string;validationId?:string|null;validation?:Validation|null;canApprove?:boolean;canApply:boolean};
export type RuntimePreview={identity:{adapter:string;expectedVersion:string;executable:string;executableSha256:string;entry?:string|null;entrySha256?:string|null;bundleRoot?:string|null;bundleSha256?:string|null;bundleFiles:number};fingerprint:string;notice:string};
export type CandidateStatus={status:string;phase?:string;receiptId?:string|null;recoveryAvailable?:boolean;note?:string};
function verifiedCandidate(c:Candidate|null,eligible:Eligibility,report:Report|null){
 const config=eligible.manager?qualifiedManagers[eligible.manager]:undefined;
 return !!(report&&eligible.allowed&&config&&c?.status==='validated'&&c.validationId&&c.validation?.baselinePassed===true&&c.validation.updatedPassed===true&&!!eligible.expectedVersion&&eligible.expectedVersion===report.upgradeScope?.expectedVersion&&eligible.platform===report.upgradeScope?.platform&&c.validation.runtimeVersion===eligible.expectedVersion&&c.review.target.adapter===config.adapter&&c.review.target.root==='.'&&c.review.target.manifestPath===config.manifest&&c.review.target.lockPath===config.lock&&c.review.scope.branch===report.stored.report.scope.branch&&c.review.scope.commit===report.stored.report.scope.commit&&c.review.scope.repo===report.stored.report.scope.repo);
}
export function canApproveCandidate(c:Candidate|null,eligible:Eligibility,report:Report|null){return c?.canApprove===true&&verifiedCandidate(c,eligible,report);}
export function canApplyCandidate(c:Candidate|null,eligible:Eligibility,report:Report|null){return c?.canApply===true&&verifiedCandidate(c,eligible,report);}

type Call=<T>(action:string,fields:Record<string,unknown>)=>Promise<T>;
type Context={project_id:string;branch:string};
function confirm(actual:string,prefix:string,id:string){if(!id||actual!==phrase(prefix,id))throw Error('Exact confirmation is required. No action was submitted.');}
export function upgradeClient(call:Call){
 return {
  operationStatus:(context:Context)=>call<BranchOperation>('upgrade_operation_status',{...context}),
  retire:(context:Context,operation_id:string,confirmation:string)=>{confirm(confirmation,'RETIRE UPGRADE',operation_id);return call<{status:string;projectId:string;branch:string;intentId?:string|null;operationId:string;retiredAtMs:number;freshScanRequired:boolean}>('upgrade_operation_retire',{...context,operation_id,confirmation});},
  draft:(context:Context,scan_id:string,adapter:string,selections:{id:string;target:string|null}[])=>call<{intentId:string}>('upgrade_draft',{...context,scan_id,adapter,selections}),
  preview:(context:Context,intent_id:string)=>call<RuntimePreview>('upgrade_runtime_preview',{...context,intent_id}),
  prepare:(context:Context,intent_id:string,runtime:RuntimePreview,confirmation:string,trusted:boolean,checks:boolean)=>{
   confirm(confirmation,'PREPARE UPGRADES',intent_id);if(!trusted||!runtime.fingerprint)throw Error('Explicit runtime permission is required.');
   return call<Candidate>('upgrade_prepare',{...context,intent_id,confirmation,runtime_fingerprint:runtime.fingerprint,runtime_confirmation:phrase('TRUST RUNTIME',runtime.fingerprint),trusted_checks_confirmation:checks?phrase('RUN TRUSTED CHECKS',intent_id):null});
  },
  intentStatus:(context:Context,intent_id:string)=>call<IntentStatus>('upgrade_intent_status',{...context,intent_id}),
  reopen:(context:Context,candidate_id:string)=>call<Candidate>('upgrade_reopen',{...context,candidate_id}),
  candidateStatus:(context:Context,candidate_id:string)=>call<CandidateStatus>('upgrade_candidate_status',{...context,candidate_id}),
  approve:(context:Context,c:Candidate,confirmation:string)=>{confirm(confirmation,'APPROVE CANDIDATE',c.validationId||'');return call<{receiptId:string}>('upgrade_candidate_approve',{...context,candidate_id:c.candidateId,confirmation});},
  apply:(context:Context,candidate_id:string,receipt_id:string,confirmation:string)=>{confirm(confirmation,'APPLY CANDIDATE',receipt_id);return call<{status:string;receiptId:string}>('upgrade_apply',{...context,candidate_id,receipt_id,confirmation});},
  recover:(context:Context,receipt_id:string,confirmation:string)=>{confirm(confirmation,'RECOVER CANDIDATE',receipt_id);return call<{status:string}>('upgrade_recover',{...context,receipt_id,confirmation});}
 };
}

export function operationDisposition(status:CandidateStatus){
 switch(status.status){
 case 'not_started':return {kind:'review',message:'No approval has been issued. Review the frozen candidate.'} as const;
 case 'approved':return status.receiptId?{kind:'apply',message:'Durable approval found. Confirm local application separately.'} as const:{kind:'blocked',message:'Approved receipt is missing. Do not apply.'} as const;
 case 'recovery_required':return status.recoveryAvailable===true&&status.receiptId?{kind:'recover',message:'Signed interrupted operation found. Recover explicitly.'} as const:{kind:'blocked',message:'Recovery proof unavailable. Do not apply or retry.'} as const;
 case 'applied_local':return {kind:'done',message:'Applied locally. Nothing was committed or pushed.'} as const;
 case 'rolled_back':return {kind:'done',message:'Interrupted local change was rolled back. Recheck the branch.'} as const;
 case 'expired':return {kind:'blocked',message:'Saved approval expired. Recheck and prepare a new candidate.'} as const;
 case 'approval_failed':case 'apply_failed':return {kind:'blocked',message:'Saved operation failed. Do not retry; recheck the branch or recover a signed interruption if offered.'} as const;
 case 'consumed_unsealed':case 'interrupted_unconsumed':return {kind:'blocked',message:'The previous operation cannot safely resume. Recheck the branch and create a fresh reviewed candidate.'} as const;
 case 'approving':case 'applying':return {kind:'blocked',message:'Operation is not finished. Check saved status; do not retry.'} as const;
 default:return {kind:'blocked',message:'Saved status is unavailable. No action is authorized; check again or contact support.'} as const;
 }
}
export async function durableCandidate(client:ReturnType<typeof upgradeClient>,context:Context,id:string,expectedReceipt?:string){
 const status=await client.candidateStatus(context,id),disposition=operationDisposition(status);
 if(expectedReceipt&&status.receiptId!==expectedReceipt)throw Error('Saved approval receipt differs from the response. No application authorized.');
 if(disposition.kind==='review'||disposition.kind==='apply'){
  const candidate=await client.reopen(context,id);
  if(candidate.candidateId!==id)throw Error('Saved candidate identity differs. No action authorized.');
  return {status,disposition,candidate};
 }
 return {status,disposition,candidate:null};
}
export type IntentStatus={status:string;candidateId?:string;note?:string;intentId?:string;scanId?:string;projectId?:string;branch?:string;commit?:string};
export type SavedOperation={phase?:'intent'|'candidate'|'terminal';candidateId?:string;intentId?:string;intentScanId?:string;terminalStatus?:string;terminalScanId?:string};
const safeId=(value:unknown):value is string=>typeof value==='string'&&/^[a-zA-Z0-9_-]{12,128}$/.test(value);
const storageKey=(project:string,branch:string)=>'branchmint.upgradeOperation:'+JSON.stringify([project,branch]);
const terminalCandidateStatuses=['applied_local','rolled_back','expired','approval_failed','apply_failed','consumed_unsealed','interrupted_unconsumed'];
const terminalIntentStatuses=['failed','expired'];
export function readSavedOperation(storage:Pick<Storage,'getItem'>|undefined,project:string,branch:string):SavedOperation{
 try{
  const v=JSON.parse(storage?.getItem(storageKey(project,branch))||'{}');
  const candidateId=safeId(v.candidateId)?v.candidateId:undefined,intentId=safeId(v.intentId)?v.intentId:undefined;
  // Legacy records with both IDs prefer the intent: it may be newer than an old completed candidate.
  const phase=v.phase==='terminal'&&(terminalCandidateStatuses.includes(v.terminalStatus)||terminalIntentStatuses.includes(v.terminalStatus))?'terminal':v.phase==='candidate'&&candidateId?'candidate':intentId?'intent':candidateId?'candidate':undefined;
  return {phase,candidateId,intentId,intentScanId:safeId(v.intentScanId)?v.intentScanId:undefined,terminalStatus:phase==='terminal'?v.terminalStatus:undefined,terminalScanId:safeId(v.terminalScanId)?v.terminalScanId:undefined};
 }catch{return {}}
}
export function saveOperation(storage:Pick<Storage,'setItem'>|undefined,project:string,branch:string,value:SavedOperation){
 try{storage?.setItem(storageKey(project,branch),JSON.stringify(value));}catch{}
}
export function canStartSavedOperation(value:SavedOperation,scanId:string|undefined){
 if(!value.phase)return true;
 return value.phase==='terminal'&&(['applied_local','rolled_back'].includes(value.terminalStatus||'')||!!scanId&&scanId!==value.terminalScanId);
}
export function beginSavedIntent(previous:SavedOperation,id:string,scanId:string):SavedOperation{
 if(!safeId(id)||!canStartSavedOperation(previous,scanId))throw Error('Resolve the saved operation before creating another draft.');
 return {phase:'intent',intentId:id,intentScanId:scanId};
}
export function recordIntentStatus(previous:SavedOperation,id:string,status:IntentStatus,scanId?:string):SavedOperation{
 if(previous.phase==='candidate'&&previous.intentId!==id||previous.phase==='intent'&&previous.intentId!==id)return previous;
 if(status.intentId!==id||!safeId(id))return previous;
 const value:SavedOperation={phase:'intent',intentId:id,intentScanId:status.scanId||previous.intentScanId};
 if(terminalIntentStatuses.includes(status.status))return {...value,phase:'terminal',terminalStatus:status.status,terminalScanId:scanId||status.scanId};
 // A prepared intent stays newest until the candidate's own durable status is checked.
 return value;
}
export function recordCandidateStatus(previous:SavedOperation,id:string,status:CandidateStatus,linkedIntent?:string,scanId?:string):SavedOperation{
 if(!safeId(id)||previous.phase==='intent'&&(!linkedIntent||previous.intentId!==linkedIntent)||previous.phase==='candidate'&&previous.candidateId!==id)return previous;
 const value:SavedOperation={phase:'candidate',candidateId:id,intentId:linkedIntent||previous.intentId,intentScanId:previous.intentScanId};
 if(terminalCandidateStatuses.includes(status.status))return {...value,phase:'terminal',terminalStatus:status.status,terminalScanId:scanId||previous.intentScanId};
 return value;
}
export function newestSavedLookup(value:SavedOperation):{kind:'intent'|'candidate';id:string}|null{
 if(value.phase==='intent'&&value.intentId)return {kind:'intent',id:value.intentId};
 if(value.candidateId)return {kind:'candidate',id:value.candidateId};
 if(value.intentId)return {kind:'intent',id:value.intentId};
 return null;
}

export type BranchOperation={projectId:string;branch:string;status:'none'|'drafting'|'active'|'terminal'|'retirement_required'|'recovery_required';operationId?:string|null;scanId?:string|null;intentId?:string|null;candidateId?:string|null;receiptId?:string|null;intentStatus?:string|null;candidateStatus?:string|null;canStart:boolean;canRetire:boolean;recoveryAvailable:boolean;originalRepo?:string|null;originalCommit?:string|null;retiredAtMs?:number|null;freshScanRequired?:boolean;note?:string|null};
export function verifiedBranchOperation(value:BranchOperation,context:Context):BranchOperation{
 if(!value||value.projectId!==context.project_id||value.branch!==context.branch||!['none','drafting','active','terminal','retirement_required','recovery_required'].includes(value.status)||typeof value.canStart!=='boolean'||typeof value.canRetire!=='boolean'||typeof value.recoveryAvailable!=='boolean')throw Error('Authoritative branch operation status unavailable.');
 if(value.canStart&&(value.status!=='none'||value.recoveryAvailable||value.canRetire))throw Error('Conflicting branch operation capability.');
 if(value.canRetire&&(!safeId(value.operationId)||value.recoveryAvailable||!(value.status==='terminal'&&(!value.receiptId||safeId(value.receiptId)&&['applied_local','rolled_back'].includes(value.candidateStatus||''))||value.status==='retirement_required'&&!value.receiptId||value.status==='active'&&!value.receiptId&&(value.intentStatus==='not_started'&&safeId(value.intentId)&&!value.candidateId||value.intentStatus==='prepared'&&value.candidateStatus==='not_started'&&safeId(value.candidateId)))))throw Error('Invalid operation retirement capability.');
 if(value.status==='recovery_required'&&(!value.recoveryAvailable||!safeId(value.candidateId)||!safeId(value.receiptId)||!value.originalRepo||!value.originalCommit))throw Error('Recovery scope is unavailable.');
 return value;
}
export function branchOperationRoute(value:BranchOperation):{kind:'start'|'intent'|'candidate'|'retire'|'blocked';id?:string}{
 if(value.canStart&&value.status==='none')return {kind:'start'};
 if(value.status==='recovery_required'&&value.recoveryAvailable&&safeId(value.candidateId))return {kind:'candidate',id:value.candidateId};
 if(value.status==='active'){
  if(value.intentStatus==='prepared'&&safeId(value.candidateId))return {kind:'candidate',id:value.candidateId};
  if(safeId(value.intentId))return {kind:'intent',id:value.intentId};
  if(safeId(value.candidateId))return {kind:'candidate',id:value.candidateId};
 }
 if(value.status==='terminal'&&['applied_local','rolled_back'].includes(value.candidateStatus||'')&&safeId(value.candidateId))return {kind:'candidate',id:value.candidateId};
 if(value.canRetire&&safeId(value.operationId))return {kind:'retire',id:value.operationId};
 if(value.status==='terminal'){
  if(value.intentStatus!=='prepared'&&safeId(value.intentId))return {kind:'intent',id:value.intentId};
  if(safeId(value.candidateId))return {kind:'candidate',id:value.candidateId};
  if(safeId(value.intentId))return {kind:'intent',id:value.intentId};
 }
 return {kind:'blocked'};
}
export function operationOwnsCandidate(value:BranchOperation|null,candidateId:string,receipt?:string){
 return !!(value&&candidateId&&value.candidateId===candidateId&&value.status==='active'&&(receipt?value.candidateStatus==='approved'&&value.receiptId===receipt:value.candidateStatus==='not_started'&&!value.receiptId));
}
export function operationOwnsRecovery(value:BranchOperation|null,candidateId:string,receipt:string,displayed?:BranchOperation|null){
 return !!(value&&value.status==='recovery_required'&&value.recoveryAvailable===true&&value.candidateId===candidateId&&value.receiptId===receipt&&value.originalRepo&&value.originalCommit&&(!displayed||value.originalRepo===displayed.originalRepo&&value.originalCommit===displayed.originalCommit));
}
export function freshAfterRetirement(value:BranchOperation,report:Report|null){
 if(!value.freshScanRequired&&value.retiredAtMs==null)return true;
 return !!(report&&Number.isSafeInteger(value.retiredAtMs)&&Number.isSafeInteger(report.stored.createdAtMs)&&value.retiredAtMs!>=0&&report.stored.createdAtMs>value.retiredAtMs!&&report.stored.createdAtMs<=Date.now()&&!!value.scanId&&report.scanId!==value.scanId);
}
export function operationOwnsIntent(value:BranchOperation|null,intentId:string){return !!(value&&value.status==='active'&&value.intentId===intentId&&value.intentStatus==='not_started'&&!value.candidateId);}
