// @ts-check
import { z } from 'zod';
import {WRITABLE_CATEGORIES,REGISTRY_EVIDENCE,REASON_CODES} from './registry-policy.mjs';

// The persisted schema stays version 1. Parsing is strict: unknown fields and
// incorrect types fail closed rather than being silently stripped or coerced.
const id = z.string().regex(/^[a-f0-9]{64}$/);
const commit = z.string().regex(/^(?:[a-f0-9]{40}|[a-f0-9]{64})$/);
const text = z.string().min(1);
const timestamp = z.string();
const version = z.string().min(1).max(100);
const category = z.enum(['dependencies','devDependencies','optionalDependencies','peerDependencies','overrides']);
const writableCategory = z.enum(WRITABLE_CATEGORIES);
const registry = z.enum(['public-npm','fixture/catalog','not-authorized']);
const changeType = z.enum(['major','premajor','minor','preminor','patch','prepatch','prerelease','release']).nullable();
const count = z.number().int().min(0).max(1000);
const scope = z.strictObject({
 repo: text, branch: text.max(240), ref: text, commit,
 checkedOut: z.string().nullable(), dirty: z.boolean(), upstreamRemote: z.string().nullable()
});
const digests = z.strictObject({manifest:id,lock:id.nullable()});
const projectBinding=z.strictObject({id:z.string().regex(/^[a-z0-9][a-z0-9-]{0,63}$/),digest:id});
const row = z.strictObject({
 id:text, category, name:z.string().nullable(), declared:z.json(),
 locked:version.nullable(), overridePath:z.array(z.string()).nullable(),
 observedVersions:z.array(version).optional(), range:z.string().nullable(),
 latest:version.nullable(), wanted:version.nullable(), recommended:version.nullable(),
 updateType:changeType, actionable:z.boolean(), reason:z.string().nullable(),
 status:z.enum(['unknown','unsupported','lookup_failed','update_available','up_to_date']),
 allowedTargets:z.array(version).max(2).optional(), registrySource:z.string().optional(),
 registryEvidence:z.enum(REGISTRY_EVIDENCE).optional(),reasonCode:z.enum(REASON_CODES).nullable().optional()
}).superRefine((value,ctx)=>{
 if(value.actionable&&
   (!WRITABLE_CATEGORIES.some(category=>category===value.category)||value.status!=='update_available'||
    !value.name||!value.locked||!value.latest||!value.recommended||!value.allowedTargets?.includes(value.recommended))){
  ctx.addIssue({code:'custom',message:'Actionable row lacks complete exact update evidence'});
 }
});
const summary = z.strictObject({total:count,updates:count,actionable:count,unchecked:count});
export const scanSchema = z.strictObject({
 schema:z.literal(1),toolVersion:text,createdAt:timestamp,
 mode:z.enum(['committed','working-tree']),registry,allowedScopes:z.array(text),
 scope,project:projectBinding.optional(),framework:text,ecosystem:text,sourceDigests:digests,warnings:z.array(z.string()),
 rows:z.array(row).max(1000),summary,id
}).superRefine((value,ctx)=>{
 const actual={total:value.rows.length,
  updates:value.rows.filter(r=>r.status==='update_available').length,
  actionable:value.rows.filter(r=>r.actionable).length,
  unchecked:value.rows.filter(r=>['unknown','unsupported','lookup_failed'].includes(r.status)).length};
 if(Object.entries(actual).some(([key,n])=>value.summary[/** @type {keyof typeof actual} */(key)]!==n))
  ctx.addIssue({code:'custom',message:'Scan summary does not match rows'});
 if(new Set(value.rows.map(r=>r.id)).size!==value.rows.length)
  ctx.addIssue({code:'custom',message:'Duplicate scan row ID'});
});
const change = z.strictObject({
 id:text,category:writableCategory,name:text,from:version,declared:z.string().max(160),target:version,type:changeType
});
export const selectionSchema = z.array(z.strictObject({id:text,target:version.optional()})).min(1).max(100);
export const planSchema = z.strictObject({
 schema:z.literal(1),toolVersion:text,createdAt:timestamp,scanId:id,
 registry,allowedScopes:z.array(text),scope,project:projectBinding.optional(),sourceDigests:digests,
 changes:z.array(change).min(1).max(100),id
});
export const receiptSchema = z.strictObject({
 schema:z.literal(1),planId:id,commit,branch:text,issuedAt:timestamp,expiresAt:timestamp,
 nonce:z.string().regex(/^[a-f0-9]{32}$/),signature:id,id
});
const check = z.strictObject({
 name:text,status:z.enum(['passed','failed']),exitCode:z.number().int().nullable(),
 signal:z.string().nullable(),error:z.string().nullable(),summary:z.string().nullable()
});
const checkState=z.enum(['passed','failed','not_run']);
const suite=z.strictObject({state:checkState,checks:z.array(check).optional(),reason:z.string().optional()}).superRefine((value,ctx)=>{
 if(value.state==='passed'&&(!value.checks||value.checks.length<2||value.checks.some(result=>result.status!=='passed')))
  ctx.addIssue({code:'custom',message:'Passed suite requires successful installation and project checks'});
});
const validation=z.strictObject({state:checkState,reason:z.string().optional(),baseline:suite.optional(),updated:suite.optional()});
const lockDelta=z.strictObject({path:text,before:version.nullable(),after:version.nullable(),metadataChanged:z.boolean()});
export const impactSchema=z.array(z.strictObject({package:text,category:text,from:text,target:text,updateType:z.string().nullable(),paths:z.array(text).max(50),status:z.enum(['matched','no_direct_matches','incomplete']),truncated:z.boolean()})).min(1).max(100);
export const runSchema=z.strictObject({
 id,planId:id,receiptId:id,createdAt:timestamp,scope,changes:z.array(change).min(1).max(100),
 status:z.enum(['failed','blocked','prepared','compatibility_review_required','baseline_failed']),
 validation,artifactDir:text.nullable(),sourceEdits:z.literal(0),
 artifacts:digests.optional(),lockDelta:z.array(lockDelta).optional(),impact:impactSchema.optional(),note:z.string().optional(),
 error:z.string().optional(),cleanupWarning:z.string().optional(),signature:id
}).superRefine((value,ctx)=>{
 if(value.impact&&(value.impact.length!==value.changes.length||value.impact.some((impact,i)=>{const change=value.changes[i];return !change||impact.package!==change.name||impact.category!==change.category||impact.from!==change.from||impact.target!==change.target})))ctx.addIssue({code:'custom',message:'Impact evidence must correspond to each approved package change'});
 if(value.status==='prepared'&&
   (!value.artifactDir||!value.artifacts?.lock||!value.lockDelta||value.validation.state==='failed'))
  ctx.addIssue({code:'custom',message:'Prepared run lacks required reviewed artifacts or has failed validation'});
 if(value.validation.state==='passed'&&
   (value.validation.baseline?.state!=='passed'||value.validation.updated?.state!=='passed'))
  ctx.addIssue({code:'custom',message:'Passed validation requires passed baseline and upgraded checks'});
});
const repairEdit=z.strictObject({path:z.string().min(1).max(500),package:z.string().min(1).max(214),beforeHash:id,afterHash:id,replacement:z.string().min(1).max(131072),changedLines:z.number().int().min(1).max(80),reason:z.string().min(1).max(400)});
export const repairCandidateSchema=z.strictObject({schema:z.literal(1),id,runId:id,planId:id,scope,createdAt:timestamp,edits:z.array(repairEdit).min(1).max(5)}).superRefine((v,ctx)=>{
 if(new Set(v.edits.map(e=>e.path.toLowerCase())).size!==v.edits.length||v.edits.reduce((sum,e)=>sum+e.changedLines,0)>120)ctx.addIssue({code:'custom',message:'Repair source scope or line budget exceeded'});
});
export const repairResultSchema=z.strictObject({schema:z.literal(1),id,repairCandidateId:id,runId:id,planId:id,scope,sourcePaths:z.array(z.string().min(1).max(500)).min(1).max(5),createdAt:timestamp,status:z.enum(['validated','blocked']),validation,note:z.string().max(300).optional(),signature:id}).superRefine((v,ctx)=>{
 if((v.status==='validated')!==(v.validation.state==='passed')||v.status==='validated'&&(v.validation.baseline?.state!=='passed'||v.validation.updated?.state!=='passed')||new Set(v.sourcePaths.map(p=>p.toLowerCase())).size!==v.sourcePaths.length)ctx.addIssue({code:'custom',message:'Invalid repair validation or source path set'});
});
export const ARTIFACT_SCHEMAS=Object.freeze({scans:scanSchema,plans:planSchema,receipts:receiptSchema,runs:runSchema,repairCandidates:repairCandidateSchema,repairs:repairResultSchema});

/** @typedef {keyof typeof ARTIFACT_SCHEMAS} ArtifactKind */
/** @typedef {z.output<typeof scanSchema>} ScanReport */
/** @typedef {z.output<typeof planSchema>} UpdatePlan */
/** @typedef {z.output<typeof receiptSchema>} ApprovalReceipt */
/** @typedef {z.output<typeof runSchema>} PreparedRun */
/** @typedef {z.output<typeof selectionSchema>} UpdateSelections */

/**
 * Validate untrusted JSON at the artifact boundary; no value is logged and
 * no coercion makes malformed input look valid.
 * @template {ArtifactKind} K
 * @param {K} kind
 * @param {unknown} value
 * @returns {z.output<(typeof ARTIFACT_SCHEMAS)[K]>}
 */
export function validateArtifact(kind,value){
 if(!Object.hasOwn(ARTIFACT_SCHEMAS,kind))throw new Error('Unsupported artifact kind');
 const parsed=ARTIFACT_SCHEMAS[kind].safeParse(value);
 if(!parsed.success){
  const first=parsed.error.issues[0];
  const field=first?.path.map(String).join('.')||'<root>';
  throw new Error('Invalid '+kind+' artifact schema at '+field);
 }
 // The schema and output type are indexed by the same validated discriminator.
 return /** @type {z.output<(typeof ARTIFACT_SCHEMAS)[K]>} */ (parsed.data);
}

/** @param {unknown} value @returns {UpdateSelections} */
export function validateSelections(value){
 const parsed=selectionSchema.safeParse(value);
 if(!parsed.success)throw new Error('Select 1 to 100 exact package targets with valid row IDs.');
 return parsed.data;
}

/**
 * Typed page builder shared by MCP; pagination never alters the signed report.
 * @param {ScanReport} report
 * @param {number} offset
 * @param {number} limit
 */
export function scanPage(report,offset,limit){
 if(!Number.isInteger(offset)||offset<0||offset>1000||!Number.isInteger(limit)||limit<1||limit>200)
  throw new Error('Invalid scan pagination');
 return {id:report.id,scope:report.scope,...(report.project?{project:report.project}:{}),mode:report.mode,framework:report.framework,
  ecosystem:report.ecosystem,summary:report.summary,warnings:report.warnings,totalRows:report.rows.length,
  offset,nextOffset:offset+limit<report.rows.length?offset+limit:null,rows:report.rows.slice(offset,offset+limit)};
}
