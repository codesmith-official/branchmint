// Multi-platform verified package launcher. Single-platform packages launch the native binary directly.
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import {spawn} from 'node:child_process';
import {fileURLToPath} from 'node:url';
const os={win32:'windows',darwin:'macos',linux:'linux'}[process.platform],arch=process.arch;
if(!os||!['x64','arm64'].includes(arch))throw Error('Unsupported BranchMint platform');
const root=fileURLToPath(new URL('..',import.meta.url));
const binary=path.join(root,'bin','branchmint-'+os+'-'+arch+(os==='windows'?'.exe':''));
if(!fs.existsSync(binary))throw Error('Use the matching verified BranchMint release package; source-only installation does not contain the native runtime');
const hash=crypto.createHash('sha256').update(fs.readFileSync(binary)).digest('hex');
if(hash!==fs.readFileSync(binary+'.sha256','utf8').trim())throw Error('BranchMint binary checksum mismatch');
const p=spawn(binary,process.argv.slice(2),{stdio:'inherit',windowsHide:true,cwd:process.cwd()});
p.on('error',()=>{console.error('Unable to start BranchMint');process.exitCode=1});
p.on('exit',(code)=>process.exit(code??1));
