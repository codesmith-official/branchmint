import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import crypto from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
const root=fileURLToPath(new URL('..',import.meta.url));
const script=path.join(root,'scripts','package-release.mjs');
const names=['branchmint-windows-x64.exe','branchmint-windows-arm64.exe','branchmint-macos-x64','branchmint-macos-arm64','branchmint-linux-x64','branchmint-linux-arm64'];
const hash=bytes=>crypto.createHash('sha256').update(bytes).digest('hex');
test('package builder rejects checksum mismatch and emits only allowlisted assets',()=>{
 const tmp=fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()),'branchmint-pack-fixture-'));
 const dist=path.join(root,'dist'),out=path.join(dist,'package-fixture-'+crypto.randomUUID()),partial=path.join(dist,'package-fixture-'+crypto.randomUUID());
 try{
  for(const name of names){const bytes=Buffer.from('synthetic NOT EXECUTABLE fixture: '+name);fs.writeFileSync(path.join(tmp,name),bytes);fs.writeFileSync(path.join(tmp,name+'.sha256'),hash(bytes)+'\n');}
  fs.writeFileSync(path.join(tmp,'private-fixture.txt'),'do not distribute');
  const bad=path.join(tmp,names[0]+'.sha256'),saved=fs.readFileSync(bad);
  fs.writeFileSync(bad,'0'.repeat(64)+'\n');
  const invoke=()=>spawnSync(process.execPath,[script,tmp,path.relative(root,out)],{cwd:root,encoding:'utf8',windowsHide:true});
  assert.notEqual(invoke().status,0);assert.equal(fs.existsSync(out),false);
  fs.writeFileSync(bad,saved);
  const good=invoke();assert.equal(good.status,0,good.stderr);
  assert.equal(fs.existsSync(path.join(out,'private-fixture.txt')),false);
  const manifest=JSON.parse(fs.readFileSync(path.join(out,'.claude-plugin','plugin.json'),'utf8'));assert.equal(manifest.name,'branchmint');assert(fs.existsSync(path.join(out,'apps','portal','dist','index.html')));
  for(const name of names)assert.equal(hash(fs.readFileSync(path.join(out,'bin',name))),fs.readFileSync(path.join(out,'bin',name+'.sha256'),'utf8').trim());
  assert.notEqual(invoke().status,0);
  const part=spawnSync(process.execPath,[script,tmp,path.relative(root,partial),'--platform','windows-x64'],{cwd:root,encoding:'utf8',windowsHide:true});
  assert.equal(part.status,0,part.stderr);assert.deepEqual(JSON.parse(fs.readFileSync(path.join(partial,'PLATFORMS.json'),'utf8')),{platforms:['windows-x64'],pilot:true});
  assert.deepEqual(fs.readdirSync(path.join(partial,'bin')).sort(),[names[0],names[0]+'.sha256'].sort());
  // Every user-facing skill must survive the explicit release allowlist.
  const commands=['help','dashboard','setup','scan','report','history','plan','notifications'].map(command=>'branchmint-'+command);
  for(const stage of [out,partial]) {
    const branding=JSON.parse(fs.readFileSync(path.join(stage,'.codex-plugin','plugin.json'),'utf8')).interface;
    for(const key of ['logo','composerIcon']) {assert.equal(branding[key],'./assets/branchmint-logo.svg');assert.deepEqual(fs.readFileSync(path.join(stage,branding[key])),fs.readFileSync(path.join(root,branding[key])));}
    assert.deepEqual(fs.readFileSync(path.join(stage,'assets','branchmint-logo.png')),fs.readFileSync(path.join(root,'assets','branchmint-logo.png')));
    assert.deepEqual(fs.readdirSync(path.join(stage,'skills')).sort(),['branchmint',...commands].sort());
    for(const skill of commands){
      const source=path.join(stage,'skills',skill);
      assert(fs.readFileSync(path.join(source,'SKILL.md'),'utf8').includes('name: '+skill+'\n'));
      assert(fs.readFileSync(path.join(source,'agents','openai.yaml'),'utf8').includes('allow_implicit_invocation: false'));
    }
  }
  assert(fs.existsSync(path.join(partial,'.claude-plugin','marketplace.json')));assert(fs.existsSync(path.join(partial,'docs','assets','workflow.gif')));
 }finally{
  // Delete only the disposable fixture directories we created, never caller paths.
  for(const [target,parent,prefix] of [[tmp,fs.realpathSync(os.tmpdir()),'branchmint-pack-fixture-'],[out,dist,'package-fixture-'],[partial,dist,'package-fixture-']]){
   if(!fs.existsSync(target))continue;
   const real=fs.realpathSync(target),base=fs.realpathSync(parent);
   assert.equal(path.dirname(real),base);assert(path.basename(real).startsWith(prefix));fs.rmSync(real,{recursive:true,force:false});
  }
 }
});
