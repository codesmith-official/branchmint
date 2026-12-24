let token='';
export function initializeSession(){
 const hash=window.location.hash.slice(1);
 if(/^[a-f0-9]{64}$/.test(hash)&&location.hostname==='127.0.0.1'){token=hash;sessionStorage.setItem('branchmint.localSession',hash);localStorage.setItem('branchmint.localSession',hash);history.replaceState(null,'',location.pathname+location.search);}
 else if(location.hostname==='127.0.0.1')token=localStorage.getItem('branchmint.localSession')||sessionStorage.getItem('branchmint.localSession')||'';
 return !!token;
}
export async function api<T>(action:string,fields:Record<string,unknown>={},signal?:AbortSignal):Promise<T>{
 const res=await fetch('/api/action',{method:'POST',headers:{'Content-Type':'application/json','Authorization':'Bearer '+token},body:JSON.stringify({action,...fields}),cache:'no-store',signal});
 let value:{data?:T;error?:string};try{value=await res.json()}catch{throw new Error('Local Rust portal is unavailable. Launch it from BranchMint.')}
 if(res.status===403){token='';sessionStorage.removeItem('branchmint.localSession');localStorage.removeItem('branchmint.localSession');}if(!res.ok)throw new Error(value.error||'Request failed');return value.data as T;
}
