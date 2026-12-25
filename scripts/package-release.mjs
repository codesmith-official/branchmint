// Build a release staging directory from separately verified platform builds.
// This does not publish, install, fetch, or execute any binary.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import {fileURLToPath} from 'node:url';
const root=fileURLToPath(new URL('..',import.meta.url));
const [inputArg,outputArg,option,platform]=process.argv.slice(2);
if(!inputArg||!outputArg||![4,6].includes(process.argv.length)||process.argv.length===6&&option!=='--platform')throw Error('Usage: node scripts/package-release.mjs TRUSTED_ARTIFACT_DIR dist/PLUGIN_DIR [--platform windows-x64|windows-arm64|macos-x64|macos-arm64|linux-x64|linux-arm64]');
const input=fs.realpathSync(inputArg),out=path.resolve(root,outputArg),dist=path.resolve(root,'dist');
const relative=path.relative(dist,out);
if(!relative||relative==='..'||relative.startsWith('..'+path.sep)||path.isAbsolute(relative)||relative.includes(path.sep))throw Error('Output must be a new child directory of repo dist/');
if(fs.existsSync(out))throw Error('Output already exists; choose a new directory');
const allNames=['branchmint-windows-x64.exe','branchmint-windows-arm64.exe','branchmint-macos-x64','branchmint-macos-arm64','branchmint-linux-x64','branchmint-linux-arm64'];
const names=platform?allNames.filter(name=>name.replace(/^branchmint-/,'').replace(/\.exe$/,'')===platform):allNames;
if(!names.length)throw Error('Unsupported platform');
const digest=v=>crypto.createHash('sha256').update(v).digest('hex');
function realFile(file){
 const s=fs.lstatSync(file);
 if(!s.isFile()||s.isSymbolicLink()||s.size>100*1024*1024||s.size===0)throw Error('Invalid artifact '+path.basename(file));
 return fs.readFileSync(file);
}
// The public default catalog may pin a previous released distribution.
// A native archive must always register the exact plugin contained in itself.
const sourceJson=name=>JSON.parse(realFile(path.join(root,name)).toString('utf8'));
const own=sourceJson('.claude-plugin/plugin.json');
const validVersion=v=>typeof v==='string'&&/^(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$/.test(v);
if(own.name!=='branchmint'||!validVersion(own.version))throw Error('Invalid own Claude plugin manifest/version');
// Directory listing icon metadata only; the Claude Code UI may choose not to render it.
// Pin the reviewed existing PNG bytes so a missing, swapped or corrupted asset cannot ship.
if(own.icon!=='./assets/branchmint-logo.png')throw Error('Invalid Claude plugin icon path');
const icon=realFile(path.join(root,own.icon));
if(icon.length<33||icon.length>2*1024*1024||digest(icon)!=='28ee81d9d710e6fb197780b05d35fb46eb73d6cd0574ef98bc6ba5f345fd86e2'
 ||icon.subarray(0,8).toString('hex')!=='89504e470d0a1a0a'||icon.subarray(12,16).toString('ascii')!=='IHDR'
 ||icon.readUInt32BE(16)!==512||icon.readUInt32BE(20)!==512)throw Error('Invalid reviewed Claude plugin icon PNG');
for(const name of ['package.json','plugin.json','.codex-plugin/plugin.json','apps/portal/package.json']){
 if(sourceJson(name).version!==own.version)throw Error('Version mismatch: '+name);
}
const sourceCatalog=sourceJson('.claude-plugin/marketplace.json');
const entry=sourceCatalog.plugins?.[0];
if(sourceCatalog.name!=='codesmith'||sourceCatalog.owner?.name!=='CodeSmith'||!Array.isArray(sourceCatalog.plugins)||sourceCatalog.plugins.length!==1||entry?.name!=='branchmint')throw Error('Invalid BranchMint source marketplace');
if(entry.source==='./'){
 if(entry.version!==own.version)throw Error('Local source marketplace version mismatch');
}else{
 const pinned=entry.source,ref=pinned?.ref,prefix='distribution/claude-v';
 const pinnedVersion=typeof ref==='string'&&ref.startsWith(prefix)?ref.slice(prefix.length):'';
 if(!pinned||typeof pinned!=='object'||Array.isArray(pinned)||Object.keys(pinned).sort().join(',')!=='path,ref,sha,source,url'||pinned.source!=='git-subdir'||pinned.url!=='https://github.com/codesmith-official/branchmint.git'||pinned.path!=='plugins/branchmint'||!validVersion(pinnedVersion)||!/^[0-9A-Za-z.-]{1,80}$/.test(pinnedVersion)||pinnedVersion.includes('..')||pinnedVersion.endsWith('.')||pinnedVersion.endsWith('.lock')||!/^[a-f0-9]{40}$/.test(pinned.sha)||entry.version!==undefined&&entry.version!==pinnedVersion)throw Error('Invalid pinned BranchMint distribution catalog');
}
const localCatalog={name:'codesmith',description:'CodeSmith developer tools',owner:{name:'CodeSmith'},plugins:[{name:'branchmint',source:'./',description:'Local-first branch-aware dependency maintenance',version:own.version}]};
const audited=names.map(name=>{
 const bytes=realFile(path.join(input,name));
 const expected=realFile(path.join(input,name+'.sha256')).toString('utf8').trim();
 const actual=digest(bytes);
 if(!/^[a-f0-9]{64}$/.test(expected)||actual!==expected)throw Error('Build checksum mismatch: '+name);
 return {name,bytes,hash:actual};
});
if(!fs.existsSync(dist))fs.mkdirSync(dist);
if(fs.realpathSync(dist)!==dist)throw Error('Unexpected dist path');
fs.mkdirSync(out,{recursive:false});
const files=['assets/branchmint-logo.svg','assets/branchmint-logo.png','plugin.json','.codex-plugin/plugin.json','.agents/plugins/marketplace.json','mcp.json','scripts/branchmint-launch.mjs','.claude-plugin/plugin.json','.mcp.json','skills/branchmint/SKILL.md','skills/branchmint-help/SKILL.md','skills/branchmint-help/agents/openai.yaml','skills/branchmint-dashboard/SKILL.md','skills/branchmint-dashboard/agents/openai.yaml','skills/branchmint-setup/SKILL.md','skills/branchmint-setup/agents/openai.yaml','skills/branchmint-scan/SKILL.md','skills/branchmint-scan/agents/openai.yaml','skills/branchmint-report/SKILL.md','skills/branchmint-report/agents/openai.yaml','skills/branchmint-history/SKILL.md','skills/branchmint-history/agents/openai.yaml','skills/branchmint-plan/SKILL.md','skills/branchmint-plan/agents/openai.yaml','skills/branchmint-notifications/SKILL.md','skills/branchmint-notifications/agents/openai.yaml','scripts/branchmint-native.sh','scripts/launch-portal.sh','README.md','docs/ARCHITECTURE.md','docs/CHAT-WORKFLOWS.md','docs/DISTRIBUTION.md','docs/SIGNED-RELEASE-DESIGN.md','docs/PROVENANCE-DESIGN.md','docs/COMPOSER-REPORT-DESIGN.md','docs/YARN-BUN-REPORT-DESIGN.md','docs/NUGET-REPORTS.md','docs/USER-GUIDE.md','docs/ADDITIONAL-UPGRADE-GATES.md','docs/YARN-BERRY-UPGRADE-GATE.md','docs/NUGET-PROOF-DIAGNOSTIC.md','docs/UNIVERSAL-CLAUDE-MARKETPLACE.md','docs/PORTAL-RUST-REACT.md','docs/NOTIFICATION-ENGINE.md','docs/RUST-MIGRATION.md','docs/VERIFICATION.md','docs/SOURCE-ALPHA-GUIDE.md','docs/README-DESIGN-NOTES.md','docs/PILOT-INSTALL.md','docs/RELEASE-READINESS.md','docs/render-workflow.py','docs/render-showcase.py','docs/assets/showcase.png','docs/assets/banner.svg','docs/assets/dashboard-light.png','docs/assets/dashboard-dark.png','docs/assets/setup-repository.png','docs/assets/setup-preferences.png','docs/assets/setup-review.png','docs/assets/approval.png','docs/assets/prepare.png','docs/assets/validation.png','docs/assets/applied.png','docs/assets/check-history.png','docs/assets/historical-report.png','docs/assets/project-notifications.png','docs/assets/global-notifications.png','docs/assets/background-checker.png','docs/assets/workflow.gif'];
for(const name of ['LICENSE','NOTICE','THIRD-PARTY-NOTICES.md','SECURITY.md'])if(fs.existsSync(path.join(root,name)))files.push(name);
for(const name of files){
 const destination=path.join(out,name);fs.mkdirSync(path.dirname(destination),{recursive:true});
 const raw=realFile(path.join(root,name));
 fs.writeFileSync(destination,(name.endsWith('.sh')||name.startsWith('skills/'))?raw.toString('utf8').replace(/\r\n/g,'\n'):raw,{flag:'wx'});
 if(name.endsWith('.sh'))fs.chmodSync(destination,0o755);
}
fs.writeFileSync(path.join(out,'.claude-plugin','marketplace.json'),JSON.stringify(localCatalog,null,2)+'\n',{flag:'wx'});
// A platform-specific Codex package directly launches its verified native binary.
// The compatibility manifest points to mcp.json; Claude's legacy manifest retains its own launcher.
if(platform){
 const mcp=JSON.parse(fs.readFileSync(path.join(out,'mcp.json'),'utf8'));
 mcp.mcpServers.branchmint.command='./bin/'+names[0];
 mcp.mcpServers.branchmint.args=['host-mcp'];
 fs.writeFileSync(path.join(out,'mcp.json'),JSON.stringify(mcp,null,2)+'\n');
 const claude=JSON.parse(fs.readFileSync(path.join(out,'.claude-plugin','plugin.json'),'utf8'));
 delete claude.userConfig;
 fs.writeFileSync(path.join(out,'.claude-plugin','plugin.json'),JSON.stringify(claude,null,2)+'\n');
 const legacy={mcpServers:{branchmint:{command:'${CLAUDE_PLUGIN_ROOT}/bin/'+names[0],args:['host-mcp']}}};
 fs.writeFileSync(path.join(out,'.mcp.json'),JSON.stringify(legacy,null,2)+'\n');

}
const portalDist=path.join(root,'apps','portal','dist');
const portalOut=path.join(out,'apps','portal','dist');
const index=realFile(path.join(portalDist,'index.html'));
fs.mkdirSync(path.join(portalOut,'assets'),{recursive:true});
fs.writeFileSync(path.join(portalOut,'index.html'),index,{flag:'wx'});
for(const name of fs.readdirSync(path.join(portalDist,'assets'))){
 if(!/^[A-Za-z0-9_.-]{1,180}\.(?:js|css|svg|woff2)$/.test(name)||name.includes('..'))throw Error('Unexpected portal asset: '+name);
 fs.writeFileSync(path.join(portalOut,'assets',name),realFile(path.join(portalDist,'assets',name)),{flag:'wx'});
}
fs.mkdirSync(path.join(out,'bin'));
for(const a of audited){
 fs.writeFileSync(path.join(out,'bin',a.name),a.bytes,{flag:'wx',mode:0o755});
 fs.writeFileSync(path.join(out,'bin',a.name+'.sha256'),a.hash+'\n',{flag:'wx'});
}
fs.writeFileSync(path.join(out,'SHA256SUMS'),audited.map(a=>a.hash+'  bin/'+a.name).join('\n')+'\n',{flag:'wx'});
fs.writeFileSync(path.join(out,'PLATFORMS.json'),JSON.stringify({platforms:names.map(name=>name.replace(/^branchmint-/,'').replace(/\.exe$/,'')),pilot:!!platform},null,2)+'\n',{flag:'wx'});
console.log('Release staging directory created (not published): '+out);
