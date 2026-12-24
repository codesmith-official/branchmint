import fs from 'node:fs';
import path from 'node:path';
import {execFileSync,spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
const root=fileURLToPath(new URL('..',import.meta.url));
const git=(...args)=>execFileSync('git',args,{cwd:root,encoding:'utf8',stdio:['ignore','pipe','pipe']}).trim();
try{
 const current=spawnSync('git',['config','--local','--get','core.hooksPath'],{cwd:root,encoding:'utf8'});
 if(current.status!==0&&current.status!==1)throw new Error('Cannot inspect repository hook configuration');
 const configured=current.stdout.trim();
 if(configured&&configured!=='.githooks')throw new Error('Existing custom hooks path; review before replacing it');
 // Do not silently replace an inherited hooks path or an existing user hook.
 const effective=spawnSync('git',['config','--get','core.hooksPath'],{cwd:root,encoding:'utf8'});
 if(effective.status!==0&&effective.status!==1)throw new Error('Cannot inspect effective hook configuration');
 if(effective.stdout.trim()&&effective.stdout.trim()!=='.githooks')throw new Error('Existing effective hooks path; manual integration required');
 const defaultHook=git('rev-parse','--path-format=absolute','--git-path','hooks/pre-push');
 if(!configured&&fs.existsSync(path.resolve(root,defaultHook)))throw new Error('Existing pre-push hook; integrate manually');
 if(!fs.existsSync(path.join(root,'.githooks','pre-push')))throw new Error('Tracked hook is missing');
 git('config','--local','core.hooksPath','.githooks');
 console.log('BranchMint local pre-push sanity gate enabled. No global Git settings changed.');
}catch(error){console.error(error.message);process.exitCode=1}
