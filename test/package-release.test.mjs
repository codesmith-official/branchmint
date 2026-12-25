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
// The catalog generator requires its existing output parent to match Python's
// own canonical path. Resolve only this test-owned directory with that same
// implementation instead of assuming Node and Python spell Windows temp
// aliases identically. The generator's non-reparse/exclusive-write guard stays intact.
function pythonCanonicalDirectory(directory){
 const result=spawnSync('python',['-c','import json,sys; from pathlib import Path; print(json.dumps(str(Path(sys.argv[1]).resolve(strict=True))))',directory],{encoding:'utf8',windowsHide:true,env:{...process.env,PYTHONDONTWRITEBYTECODE:'1'}});
 assert.equal(result.status,0,result.stderr||result.error?.message);
 const real=JSON.parse(result.stdout);
 assert(path.isAbsolute(real));
 const original=fs.statSync(directory,{bigint:true}),resolved=fs.statSync(real,{bigint:true});
 assert(original.isDirectory()&&resolved.isDirectory());
 assert.equal(resolved.dev,original.dev);assert.equal(resolved.ino,original.ino);
 return real;
}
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
    const c=JSON.parse(fs.readFileSync(path.join(stage,'.claude-plugin','marketplace.json'),'utf8'));
    assert.equal(c.name,'codesmith');assert.deepEqual(c.owner,{name:'CodeSmith'});
    assert.deepEqual(c.plugins,[{name:'branchmint',source:'./',description:'Local-first branch-aware dependency maintenance',version:manifest.version}]);
    const branding=JSON.parse(fs.readFileSync(path.join(stage,'.codex-plugin','plugin.json'),'utf8')).interface;
    for(const key of ['logo','composerIcon']) {assert.equal(branding[key],'./assets/branchmint-logo.svg');assert.deepEqual(fs.readFileSync(path.join(stage,branding[key])),fs.readFileSync(path.join(root,branding[key])));}
    assert.deepEqual(fs.readFileSync(path.join(stage,'assets','branchmint-logo.png')),fs.readFileSync(path.join(root,'assets','branchmint-logo.png')));
    const claudeManifest=JSON.parse(fs.readFileSync(path.join(stage,'.claude-plugin','plugin.json'),'utf8'));
    assert.equal(claudeManifest.icon,'./assets/branchmint-logo.png');
    const icon=fs.readFileSync(path.join(stage,claudeManifest.icon));
    assert.equal(hash(icon),'28ee81d9d710e6fb197780b05d35fb46eb73d6cd0574ef98bc6ba5f345fd86e2');
    assert.equal(icon.subarray(0,8).toString('hex'),'89504e470d0a1a0a');assert.equal(icon.readUInt32BE(16),512);assert.equal(icon.readUInt32BE(20),512);
    assert.deepEqual(fs.readdirSync(path.join(stage,'skills')).sort(),['branchmint',...commands].sort());
    for(const skill of commands){
      const source=path.join(stage,'skills',skill);
      assert(fs.readFileSync(path.join(source,'SKILL.md'),'utf8').includes('name: '+skill+'\n'));
      assert(fs.readFileSync(path.join(source,'agents','openai.yaml'),'utf8').includes('allow_implicit_invocation: false'));
    }
  }
  assert(fs.existsSync(path.join(partial,'docs','SIGNED-RELEASE-DESIGN.md')));assert(fs.existsSync(path.join(partial,'docs','PROVENANCE-DESIGN.md')));assert(fs.existsSync(path.join(partial,'docs','COMPOSER-REPORT-DESIGN.md')));assert(fs.existsSync(path.join(partial,'docs','YARN-BUN-REPORT-DESIGN.md')));assert(fs.existsSync(path.join(partial,'docs','NUGET-REPORTS.md')));assert(fs.existsSync(path.join(partial,'docs','UNIVERSAL-CLAUDE-MARKETPLACE.md')));assert(fs.existsSync(path.join(partial,'.claude-plugin','marketplace.json')));assert(fs.existsSync(path.join(partial,'docs','assets','workflow.gif')));
 }finally{
  // Delete only the disposable fixture directories we created, never caller paths.
  for(const [target,parent,prefix] of [[tmp,fs.realpathSync(os.tmpdir()),'branchmint-pack-fixture-'],[out,dist,'package-fixture-'],[partial,dist,'package-fixture-']]){
   if(!fs.existsSync(target))continue;
   const real=fs.realpathSync(target),base=fs.realpathSync(parent);
   assert.equal(path.dirname(real),base);assert(path.basename(real).startsWith(prefix));fs.rmSync(real,{recursive:true,force:false});
  }
 }
});

test('a previously pinned public remote catalog builds a self-contained exact-version platform archive',()=>{
 const tempRoot=pythonCanonicalDirectory(os.tmpdir()),temp=fs.mkdtempSync(path.join(tempRoot,'branchmint-pack-catalog-fixture-'));
 const fixture=path.join(temp,'source'),input=path.join(temp,'trusted'),generated=path.join(temp,'generated');
 fs.mkdirSync(fixture);fs.mkdirSync(input);fs.mkdirSync(generated);
 try{
  // Copy only files the separate source fixture needs, never the actual source
  // catalog or live installed plugin. The builder's root is its own script path.
  for(const name of ['scripts','skills','docs','assets','.claude-plugin','.codex-plugin','.agents','apps/portal/dist','apps/portal/package.json','package.json','plugin.json','mcp.json','.mcp.json','README.md','LICENSE','THIRD-PARTY-NOTICES.md','SECURITY.md']){
   const src=path.join(root,name),target=path.join(fixture,name);
   if(!fs.existsSync(src))continue;
   fs.mkdirSync(path.dirname(target),{recursive:true});
   fs.cpSync(src,target,{recursive:fs.lstatSync(src).isDirectory()});
  }
  const own=JSON.parse(fs.readFileSync(path.join(fixture,'.claude-plugin','plugin.json'),'utf8'));
  const fixtureCatalog=path.join(fixture,'.claude-plugin','marketplace.json');
  const actualCatalog=path.join(root,'.claude-plugin','marketplace.json');
  const original=fs.readFileSync(actualCatalog);
  const built=spawnSync('python',[path.join(fixture,'scripts','package-claude-universal.py'),'catalog','--distribution-ref','distribution/claude-v0.1.0-alpha.3','--distribution-commit','b'.repeat(40),'--output',path.join(pythonCanonicalDirectory(generated),'marketplace.json')],{cwd:fixture,encoding:'utf8',windowsHide:true,env:{...process.env,PYTHONDONTWRITEBYTECODE:'1'}});
  assert.equal(built.status,0,built.stderr||built.error?.message);
  const pinned=JSON.parse(fs.readFileSync(path.join(generated,'marketplace.json'),'utf8'));
  assert.equal(pinned.plugins[0].source.source,'git-subdir');
  assert.equal(pinned.plugins[0].version,'0.1.0-alpha.3');
  const name=names[0],bytes=Buffer.from('synthetic NOT EXECUTABLE catalog fixture');
  fs.writeFileSync(path.join(input,name),bytes);fs.writeFileSync(path.join(input,name+'.sha256'),hash(bytes)+'\n');
  const invoke=(label,catalog)=>{
   fs.writeFileSync(fixtureCatalog,JSON.stringify(catalog,null,2)+'\n');
   return spawnSync(process.execPath,[path.join(fixture,'scripts','package-release.mjs'),input,'dist/'+label,'--platform','windows-x64'],{cwd:fixture,encoding:'utf8',windowsHide:true});
  };
  const okay=invoke('pinned-stage',pinned);assert.equal(okay.status,0,okay.stderr);
  const stage=path.join(fixture,'dist','pinned-stage');
  const generatedCatalog=JSON.parse(fs.readFileSync(path.join(stage,'.claude-plugin','marketplace.json'),'utf8'));
  assert.deepEqual(generatedCatalog.plugins,[{name:'branchmint',source:'./',description:'Local-first branch-aware dependency maintenance',version:own.version}]);
  assert.equal(JSON.parse(fs.readFileSync(path.join(stage,'.mcp.json'),'utf8')).mcpServers.branchmint.command,'${CLAUDE_PLUGIN_ROOT}/bin/'+name);
  assert.deepEqual(fs.readFileSync(path.join(stage,'bin',name)),bytes);
  assert.deepEqual(JSON.parse(fs.readFileSync(fixtureCatalog,'utf8')),pinned);
  assert.deepEqual(fs.readFileSync(actualCatalog),original);
  const bad=(label,mutate)=>{
    const wrong=structuredClone(pinned);mutate(wrong);
    const result=invoke(label,wrong);assert.notEqual(result.status,0,result.stdout);
    assert.equal(fs.existsSync(path.join(fixture,'dist',label)),false);
  };
  bad('bad-sha',c=>c.plugins[0].source.sha='b'.repeat(39));
  bad('bad-source',c=>c.plugins[0].source.url='https://github.com/example/unrelated.git');
  bad('bad-path',c=>c.plugins[0].source.path='../plugins/branchmint');
  bad('bad-ref',c=>c.plugins[0].source.ref='distribution/claude-v0.1.0-alpha..3');
  bad('bad-version',c=>c.plugins[0].version='0.1.0-alpha.2');
  bad('wrong-local-version',c=>{c.plugins[0].source='./';c.plugins[0].version='0.1.0-alpha.3'});
  bad('extra-plugin',c=>c.plugins.push({...c.plugins[0]}));
  // Older catalog generators omitted version; a reviewed pin may omit it or include its exact older release version.
  const omittedVersion=structuredClone(pinned);delete omittedVersion.plugins[0].version;
  assert.equal(invoke('pinned-unversioned-stage',omittedVersion).status,0);
  const oldVersion=structuredClone(pinned);oldVersion.plugins[0].version='0.1.0-alpha.3';
  assert.equal(invoke('pinned-versioned-stage',oldVersion).status,0);
  const fixtureManifest=path.join(fixture,'.claude-plugin','plugin.json'),png=path.join(fixture,'assets','branchmint-logo.png');
  const savedManifest=fs.readFileSync(fixtureManifest),savedPng=fs.readFileSync(png);
  const badIcon=(label)=>{const run=invoke(label,pinned);assert.notEqual(run.status,0,run.stdout);assert.equal(fs.existsSync(path.join(fixture,'dist',label)),false);};
  const missing={...own};delete missing.icon;fs.writeFileSync(fixtureManifest,JSON.stringify(missing));badIcon('missing-icon-metadata');
  fs.writeFileSync(fixtureManifest,JSON.stringify({...own,icon:'../outside.png'}));badIcon('wrong-icon-path');
  fs.writeFileSync(fixtureManifest,savedManifest);
  fs.unlinkSync(png);badIcon('missing-icon-png');fs.writeFileSync(png,savedPng);
  const corrupt=Buffer.from(savedPng);corrupt[100]^=1;fs.writeFileSync(png,corrupt);badIcon('corrupt-icon-png');
  fs.writeFileSync(png,savedPng);assert.equal(invoke('reviewed-icon-png',pinned).status,0);
 }finally{
  const real=pythonCanonicalDirectory(temp);
  assert.equal(path.relative(tempRoot,path.dirname(real)),'');assert(path.basename(real).startsWith('branchmint-pack-catalog-fixture-'));
  fs.rmSync(real,{recursive:true,force:false});
 }
});

test('pinned catalog caller canonicalizes directory aliases but generator still rejects aliases and overwrite',()=>{
 const tempRoot=pythonCanonicalDirectory(os.tmpdir()),temp=fs.mkdtempSync(path.join(tempRoot,'branchmint-catalog-path-fixture-'));
 const real=path.join(temp,'real'),alias=path.join(temp,'alias');
 try{
  fs.mkdirSync(real);fs.symlinkSync(real,alias,process.platform==='win32'?'junction':'dir');
  const run=directory=>spawnSync('python',[path.join(root,'scripts','package-claude-universal.py'),'catalog','--distribution-ref','distribution/claude-v0.0.1','--distribution-commit','b'.repeat(40),'--output',path.join(directory,'marketplace.json')],{cwd:temp,encoding:'utf8',windowsHide:true,env:{...process.env,PYTHONDONTWRITEBYTECODE:'1'}});
  const denied=run(alias);assert.notEqual(denied.status,0);assert.match(denied.stderr,/Output must be new marketplace\.json/);
  assert(!fs.existsSync(path.join(real,'marketplace.json')));
  const canonical=pythonCanonicalDirectory(alias);
  assert.equal(path.relative(pythonCanonicalDirectory(real),canonical),'');
  const okay=run(canonical);assert.equal(okay.status,0,okay.stderr||okay.error?.message);
  const output=path.join(real,'marketplace.json'),saved=fs.readFileSync(output);
  assert.equal(JSON.parse(saved).plugins[0].version,'0.0.1');
  assert.notEqual(run(canonical).status,0);assert.deepEqual(fs.readFileSync(output),saved);
 }finally{
  const resolved=pythonCanonicalDirectory(temp);
  assert.equal(path.relative(tempRoot,path.dirname(resolved)),'');assert(path.basename(resolved).startsWith('branchmint-catalog-path-fixture-'));
  fs.rmSync(resolved,{recursive:true,force:false});
 }
});
