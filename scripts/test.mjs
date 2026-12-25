// Limit discovery to this source checkout's deterministic test directory.
// Ignored dist/ may contain complete packaged or audit checkouts.
import fs from 'node:fs';
import path from 'node:path';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
const root=fileURLToPath(new URL('..',import.meta.url)),dir=path.join(root,'test');
const files=fs.readdirSync(dir,{withFileTypes:true}).filter(e=>e.isFile()&&e.name.endsWith('.test.mjs')).map(e=>path.join(dir,e.name)).sort();
if(!files.length)throw Error('No deterministic source test files found');
const result=spawnSync(process.execPath,['--test',...process.argv.slice(2),...files],{cwd:root,stdio:'inherit',windowsHide:true});
process.exitCode=result.status??1;
