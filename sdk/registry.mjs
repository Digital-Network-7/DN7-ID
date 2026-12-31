// Run from the DN7 ID repository root. "pack" only appends a new version.
// CI checks all old digests and compares the current archive to its sources.
import {execFileSync} from 'node:child_process'
import {createHash} from 'node:crypto'
import {deepStrictEqual,ok,strictEqual} from 'node:assert'
import {existsSync,readFileSync,readdirSync,mkdirSync,writeFileSync} from 'node:fs'
import {join} from 'node:path'
const run=(command,args,extra={})=>execFileSync(command,args,{maxBuffer:4194304,...extra})
const meta=JSON.parse(run('cargo',['metadata','--locked','--manifest-path','sdk/rust/Cargo.toml','--no-deps','--format-version','1']))
const pkg=meta.packages[0],name='dn7-id-sdk',version=pkg.version
const dir='sdk/registry',index=dir+'/index'
const read=path=>readFileSync(path,'utf8')
const sha=buf=>createHash('sha256').update(buf).digest('hex')
strictEqual(pkg.name,name)
ok(/^\d+\.\d+\.\d+$/.test(version))
for(const path of ['web/package.json','sdk/browser/package.json']){
  strictEqual(JSON.parse(read(path)).version,version,path)
}
for(const path of ['Cargo.toml','sdk/contract/Cargo.toml']){
  strictEqual(read(path).match(/^version = "(.*)"/m)?.[1],version,path)
}
ok(read('sdk/browser/protocol.ts').includes("export const version='"+version+"'"))
const cratesIO='https://github.com/rust-lang/crates.io-index'
function entry(bytes){
  const deps=pkg.dependencies.map(d=>{
    strictEqual(d.source,'registry+'+cratesIO)
    return {name:d.rename||d.name,req:d.req,features:d.features,optional:d.optional,
      default_features:d.uses_default_features,target:d.target,kind:d.kind||'normal',registry:cratesIO,...(d.rename?{package:d.name}:{})}
  })
  return {name,vers:version,deps,cksum:sha(bytes),features:{},features2:pkg.features,
    yanked:false,links:null,rust_version:pkg.rust_version,v:2}
}
const archive=v=>name+'-'+v+'.crate'
function verifySource(file){
  const prefix=name+'-'+version+'/'
  const files=run('tar',['-tzf',file]).toString().trim().split('\n').sort()
  const sources=['README.md','Cargo.toml.orig',...readdirSync('sdk/rust/src',{recursive:true}).filter(n=>n.endsWith('.rs')).map(n=>'src/'+n)]
  deepStrictEqual(files,[...sources,'Cargo.toml','Cargo.lock','.cargo_vcs_info.json'].map(f=>prefix+f).sort())
  const get=f=>run('tar',['-xOzf',file,prefix+f])
  for(const src of sources){
    const local=readFileSync('sdk/rust/'+src.replace(/\.orig$/,''))
    strictEqual(sha(get(src)),sha(local),'packaged source differs: '+src)
  }
  const vcs=JSON.parse(get('.cargo_vcs_info.json'))
  ok(!vcs.git.dirty&&/^[a-f0-9]{40}$/.test(vcs.git.sha1))
  strictEqual(vcs.path_in_vcs,'sdk/rust')
  for(const path of ['Cargo.lock','Cargo.toml']){
    ok(!/(\/Users\/|\/Volumes\/|file:\/\/|\/home\/runner\/|\/private\/)/.test(get(path).toString()))
  }
}
const mode=process.argv[2]||'check'
if(mode==='pack'){
  mkdirSync(dir,{recursive:true})
  const next=join(dir,archive(version))
  ok(!existsSync(next),'A package for this version is already frozen')
  run('cargo',['package','--locked','--offline','--manifest-path','sdk/rust/Cargo.toml','--no-verify'],{env:{...process.env,CARGO_REGISTRIES_DN7_INDEX:'sparse+https://id.dn7.cn/sdk/cargo/'},stdio:'inherit'})
  const source=join(meta.target_directory,'package',archive(version))
  verifySource(source)
  const bytes=readFileSync(source)
  const row=JSON.stringify(entry(bytes))+'\n'
  writeFileSync(next,bytes,{flag:'wx'})
  writeFileSync(index,row,{flag:'a'})
}else strictEqual(mode,'check')
const seen=new Set()
for(const line of read(index).trimEnd().split('\n')){
  const row=JSON.parse(line)
  ok(row.name===name&&/^\d+\.\d+\.\d+$/.test(row.vers)&&!seen.has(row.vers))
  seen.add(row.vers)
  const file=join(dir,archive(row.vers)),bytes=readFileSync(file)
  strictEqual(row.cksum,sha(bytes))
  if(row.vers===version){
    deepStrictEqual(row,entry(bytes))
    verifySource(file)
  }
}
ok(seen.has(version),'Missing current SDK')
deepStrictEqual(readdirSync(dir).sort(),['index',...[...seen].map(archive)].sort())
console.log('Verified '+seen.size+' SDK archive(s), current '+version)
