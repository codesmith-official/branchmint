import type {Inspection,ProjectItem,Report,Row} from './types';

export function summarizeRows(rows:Row[],ignored:Set<string>){
 const available=rows.filter(r=>r.status==='update_available'&&!ignored.has(r.id));
 const counts={patch:available.filter(r=>r.updateType==='patch').length,minor:available.filter(r=>r.updateType==='minor').length,major:available.filter(r=>r.updateType==='major').length,other:available.filter(r=>!['patch','minor','major'].includes(r.updateType||'')).length};
 return {available,counts,updates:available.length,checkedCurrent:rows.filter(r=>r.status==='up_to_date'&&!ignored.has(r.id)).length,unchecked:rows.filter(r=>['unknown','lookup_failed','unsupported'].includes(r.status)).length,eligible:available.filter(r=>r.actionable).length};
}
export function reportGroups(r:Report['stored']['report']){
 return [...(r.composerReports||[]),...(r.nestedNpmReports||[]),...(r.nugetReports||[])];
}
export function hasRootNpm(r:Report['stored']['report']){
 return r.rootNode??true;
}
export function rootLookupAllowed(inspection:Inspection|null){
 return !!inspection&&inspection.hasRootNpm!==false&&['npm','pnpm'].includes(inspection.ecosystem||'');
}
export function exactConsent(candidates:string[],selected:string[]){
 return [...new Set(selected.filter(n=>candidates.includes(n)))];
}
export function isAlternateManager(ecosystem:string){
 return ['yarn','bun'].includes(ecosystem.toLowerCase());
}
export function reportTotals(r:Report['stored']['report'],ignored=new Set<string>()){
 const root=summarizeRows(r.rows,ignored);
 const groups=reportGroups(r);
 const updates=groups.reduce((n,g)=>n+g.summary.updates,0);
 const unchecked=groups.reduce((n,g)=>n+g.summary.unchecked,0);
 return {root,groups,updates:root.updates+updates,unchecked:root.unchecked+unchecked,addOnUpdates:updates,addOnUnchecked:unchecked,total:r.rows.length+groups.reduce((n,g)=>n+g.summary.total,0)};
}
export function matchWorkspace(profiles:ProjectItem[],inspection:Inspection){
 if(!inspection.selectedBranch||inspection.status!=='valid')return [];
 return profiles.filter(p=>p.profile.repo===inspection.repo&&p.profile.branches.includes(inspection.selectedBranch!));
}

// Explain read-only and incomplete independently. Historic Alpha.4 reports may
// contain the old duplicate warning strings; retain every unrelated warning.
const redundantWarnings=new Set([
 'Working-tree report is read-only. Commit local changes and rescan before approving.',
 'Working-tree scan: read-only, no approval/prepare until changes are committed.',
 'Working-tree scan is read-only. Resolve local changes yourself and recheck a clean checkout before approval.',
 'Current working tree has changes. This scan reads the selected committed branch, not unsaved files.',
 'Scan incomplete: some packages were unresolved, unsupported or not checked; do not infer all are current.',
 'pnpm v9: resolved versions and public update comparison supported; applying upgrades remains disabled.',
]);
export function reportGate(report:Report|null){
 if(!report)return {fresh:false,canApprove:false,issues:[] as string[],warnings:[] as string[],working:false};
 const r=report.stored.report,working=r.mode==='working-tree',dirty=report.workingTreeDirty||working;
 const issues:string[]=[],rootExists=hasRootNpm(r),rootComplete=r.summary?!r.rootCoverageIncomplete&&r.summary.unchecked===0:report.complete;
 if(dirty)issues.push(working
  ?'This report reads your uncommitted working files. It is read-only. Finish or otherwise resolve the local changes yourself, then recheck a clean checkout.'
  :'Your current checkout has local changes. The selected committed branch was inspected, but approval requires a clean checkout. Resolve those changes yourself, then recheck.');
 if(report.stale)issues.push('The saved report no longer reflects the selected branch. Recheck before approval.');
 if(!rootComplete&&rootExists)issues.push(isAlternateManager(r.ecosystem)?'Some root packages were not checked or could not be resolved. Review the read-only root table and saved exact-name permissions; unknown packages are not current.':'Some root packages were not checked or could not be resolved. Review the Unchecked filter and saved public-lookup permissions; unknown packages are not current.');
 if(!report.complete&&rootComplete)issues.push('Overall coverage is incomplete. Review the read-only groups and coverage notes.'+(rootExists&&r.ecosystem==='npm'?' This does not independently block eligible root npm packages.':''));
 if(r.ecosystem==='pnpm')issues.push('pnpm v9 reports compare versions only; automated upgrades are not supported.');
 else if(isAlternateManager(r.ecosystem))issues.push('Yarn and Bun root reports are manual and read-only. No approvals or automatic checks.');
 else if(r.ecosystem!=='npm')issues.push('There is no supported root npm approval scope. Other package managers and nested roots are report-only.');
 const fresh=!dirty&&!report.stale&&rootComplete;
 return {fresh,canApprove:fresh&&rootExists&&r.ecosystem==='npm',issues,warnings:[...new Set([...r.warnings.filter(w=>!redundantWarnings.has(w)),...(r.coverageWarnings||[])])],working};

}
