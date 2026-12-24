import type {Inspection,ProjectItem,Row} from './types';

export function summarizeRows(rows:Row[],ignored:Set<string>){
 const available=rows.filter(r=>r.status==='update_available'&&!ignored.has(r.id));
 const counts={patch:available.filter(r=>r.updateType==='patch').length,minor:available.filter(r=>r.updateType==='minor').length,major:available.filter(r=>r.updateType==='major').length,other:available.filter(r=>!['patch','minor','major'].includes(r.updateType||'')).length};
 return {available,counts,updates:available.length,checkedCurrent:rows.filter(r=>r.status==='up_to_date'&&!ignored.has(r.id)).length,unchecked:rows.filter(r=>['unknown','lookup_failed','unsupported'].includes(r.status)).length,eligible:available.filter(r=>r.actionable).length};
}
export function matchWorkspace(profiles:ProjectItem[],inspection:Inspection){
 if(!inspection.selectedBranch||inspection.status!=='valid')return [];
 return profiles.filter(p=>p.profile.repo===inspection.repo&&p.profile.branches.includes(inspection.selectedBranch!));
}
