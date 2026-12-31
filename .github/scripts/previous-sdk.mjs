// Execute the real previous release package, never a checkout of current SDK sources.
import {execFileSync} from 'node:child_process'
import {mkdirSync, mkdtempSync,readFileSync,rmSync,writeFileSync} from 'node:fs'
import {resolve,join} from 'node:path'
import {createHash} from 'node:crypto'
import assert from 'node:assert/strict'

const read=f=>readFileSync(f,'utf8')
const prior=JSON.parse(read('docs/protocol/compatibility.json')).version
assert.match(prior,/^\d+\.\d+\.\d+$/)
const name='dn7-id-sdk-'+prior
const entry=read('sdk/registry/index').trimEnd().split('\n').map(row=>JSON.parse(row)).find(row=>row.vers===prior)
const archive=resolve('sdk/registry/'+name+'.crate')
assert.equal(createHash('sha256').update(readFileSync(archive)).digest('hex'),entry.cksum)
const files=execFileSync('tar',['-tzf',archive],{encoding:'utf8'}).trimEnd().split('\n')
for(const file of files)assert.ok(file.startsWith(name+'/')&&!file.split('/').includes('..'))
mkdirSync('.local/tmp',{recursive:true})
const root=mkdtempSync(resolve('.local/tmp/previous-sdk-'))
try{
 execFileSync('tar',['-xzf',archive,'-C',root])
 const path=join(root,'Cargo.toml')
 const manifest=read('sdk/contract/Cargo.toml')
    .replace('path="../.."','path='+JSON.stringify(resolve('.')))
    .replace('path="../rust"','path='+JSON.stringify(join(root,name)))
 assert.ok(manifest.includes(join(root,name)))
 writeFileSync(path,manifest+'\n[[test]]\nname = "service"\npath = '+JSON.stringify(resolve('sdk/contract/tests/service.rs'))+'\n')
 const lock=read('sdk/contract/Cargo.lock').replace(/(name = "dn7-id-sdk"\nversion = )"[^"]+"/,(_,k)=>k+JSON.stringify(prior))
 writeFileSync(join(root,'Cargo.lock'),lock)
 const result=execFileSync('cargo',['test','--locked','--offline','--manifest-path',path,'--test','service','--','--include-ignored'],
    {encoding:'utf8',stdio:['ignore','pipe','inherit'],env:{...process.env,CARGO_TARGET_DIR:resolve(process.env.CARGO_TARGET_DIR||'target')}})
 assert.match(result,/internal_login_rotation_admission_and_signout \.\.\. ok/)
 console.log('Login, rotation, admission and logout verified against archived Rust SDK '+prior)
}finally{
 rmSync(root,{recursive:true,force:true})
}
