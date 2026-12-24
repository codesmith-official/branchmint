// Differential development fixture; no actual project, credentials or external contacts.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import assert from 'node:assert/strict';
import {execFileSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {scanRepo} from '../packages/core/src/index.mjs';
const here=path.dirname(fileURLToPath(import.meta.url));
const binary=process.argv[2]||path.join(here,'target','debug',process.platform==='win32'?'branchmint-native.exe':'branchmint-native');
const root=fs.realpathSync(os.tmpdir());
const temp=fs.mkdtempSync(path.join(root,'branchmint-native-parity-'));
const repo=path.join(temp,'repo');fs.mkdirSync(repo);
const git=(...a)=>execFileSync('git',['-C',repo,...a],{encoding:'utf8',stdio:['ignore','pipe','pipe']}).trim();
const write=(f,v)=>fs.writeFileSync(path.join(repo,f),JSON.stringify(v,null,2)+'\n');
const manifest=v=>({name:'fixture',version:'1.0.0',private:true,dependencies:{'is-number':'^'+v},devDependencies:{'is-buffer':'2.0.5'},overrides:{'is-buffer':'2.0.5'}});
const lock=(m,v)=>({lockfileVersion:3,packages:{'':{dependencies:m.dependencies,devDependencies:m.devDependencies},'node_modules/is-number':{version:v,resolved:'https://registry.npmjs.org/is-number/-/is-number-'+v+'.tgz',integrity:'sha512-'+Buffer.alloc(64).toString('base64')},'node_modules/is-buffer':{version:'2.0.5',resolved:'https://registry.npmjs.org/is-buffer/-/is-buffer-2.0.5.tgz',integrity:'sha512-'+Buffer.alloc(64).toString('base64')}}});
const catalog={'is-number':{versions:['5.0.0','5.1.0','6.0.0','7.0.0','8.0.0-beta.1'],latest:'7.0.0'},'is-buffer':{versions:['2.0.5'],latest:'2.0.5'}};
const catalogFile=path.join(temp,'catalog.json');fs.writeFileSync(catalogFile,JSON.stringify(catalog));
const writeBranch=v=>{const m=manifest(v);write('package.json',m);write('package-lock.json',lock(m,v));git('add','.');git('commit','-m','fixture '+v)};
const compare=(a,b)=>{
  for(const key of ['mode','registry','allowedScopes','framework','ecosystem','summary','sourceDigests','warnings'])assert.deepEqual(b[key],a[key],key);
  for(const key of ['branch','ref','commit','checkedOut','dirty','upstreamRemote'])assert.deepEqual(b.scope[key],a.scope[key],'scope.'+key);
  const props=['id','category','name','declared','locked','overridePath','observedVersions','registryEvidence','latest','wanted','recommended','updateType','status','actionable','reason','reasonCode','allowedTargets','registrySource'];
  const rows=r=>r.rows.map(row=>Object.fromEntries(props.map(key=>[key,row[key]]))).sort((x,y)=>x.id.localeCompare(y.id));
  assert.deepEqual(rows(b),rows(a),'row semantics');
};
try{
  git('init','-b','main');git('config','user.name','Fixture');git('config','user.email','fixture@example.invalid');writeBranch('6.0.0');git('switch','-c','feature');writeBranch('5.0.0');git('switch','main');
  fs.writeFileSync(path.join(repo,'dirty'),'preserve\n');
  const before=git('status','--porcelain');
  for(const branch of ['main','feature']){
    for(const offline of [true,false]){
      const js=await scanRepo({repo,branch,...(offline?{lookup:async n=>catalog[n]}:{})});
      const native=JSON.parse(execFileSync(binary,['scan',repo,branch,...(offline?['--offline-catalog',catalogFile]:[])],{encoding:'utf8'}));
      compare(js,native);
      console.log('Parity PASS: '+branch+' '+(offline?'offline catalog':'no registry permission'));
    }
  }
  assert.equal(git('status','--porcelain'),before);
  assert.equal(git('branch','--show-current'),'main');
  console.log('Differential scanner fixture PASS (4 matched scenarios; no repository mutation)');
}finally{
  const resolved=fs.realpathSync(temp);
  if(path.dirname(resolved)===root&&path.basename(resolved).startsWith('branchmint-native-parity-'))fs.rmSync(resolved,{recursive:true,force:true});
}
