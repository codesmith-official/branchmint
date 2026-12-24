import { Store } from '../packages/core/src/artifact-store.mjs';
import { validateArtifact, validateSelections, scanPage } from '../packages/core/src/contracts.mjs';
import type { ScanReport, UpdatePlan, ApprovalReceipt, PreparedRun } from '../packages/core/src/contracts.mjs';

// Compile-only regression checks for discriminators and the real runtime parsers.
declare const untrusted: unknown;
const scan: ScanReport = validateArtifact('scans',untrusted);
const plan: UpdatePlan = validateArtifact('plans',untrusted);
const receipt: ApprovalReceipt = validateArtifact('receipts',untrusted);
const run: PreparedRun = validateArtifact('runs',untrusted);
const page=scanPage(scan,0,50);
const selection=validateSelections(untrusted);
const id: string=receipt.planId;
const sourceEdits: 0=run.sourceEdits;
const rows: ScanReport['rows']=page.rows;
const targets: string[]=plan.changes.map(change=>change.target);
const firstTarget: string|undefined=selection[0]?.target;
void [id,sourceEdits,rows,targets,firstTarget];
// @ts-expect-error A run cannot be substituted for a scan report.
scanPage(run,0,50);
// @ts-expect-error Artifact kinds are a closed enum.
validateArtifact('unknown',untrusted);
// @ts-expect-error Plans cannot approve overrides in this alpha.
const unsupported: UpdatePlan['changes'][number]['category']='overrides';
// @ts-expect-error This phase performs no automatic source edits.
const unexpectedSourceEdits: PreparedRun['sourceEdits']=1;
// @ts-expect-error An approval receipt does not authorize an arbitrary artifact.
const incorrect: UpdatePlan=receipt;
void [unsupported,unexpectedSourceEdits,incorrect];

declare const store: Store;
const typedPlan: UpdatePlan=store.get('plans',id);
store.put('plans',typedPlan);
// @ts-expect-error A receipt cannot be written under plans.
store.put('plans',receipt);
// @ts-expect-error A plan read is not a scan.
const wrongScan: ScanReport=store.get('plans',id);
void wrongScan;

const optionalCategory: UpdatePlan['changes'][number]['category']='optionalDependencies';
const privacyReason: ScanReport['rows'][number]['reasonCode']='registry_provenance';
// @ts-expect-error A registry classification cannot be an arbitrary URL.
const invalidOrigin: ScanReport['rows'][number]['registryEvidence']='https://private.example.invalid';
void [optionalCategory,privacyReason,invalidOrigin];

const projectRef: UpdatePlan['project']={id:'fixture',digest:'a'.repeat(64)};
// @ts-expect-error Project binding must include the configuration digest.
const unboundProject: UpdatePlan['project']={id:'fixture'};
void [projectRef,unboundProject];
