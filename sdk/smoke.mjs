// Resolve the real sparse index with Cargo, including the optional Axum feature.
// A lock seed keeps this smoke test on the same third-party versions as the SDK.
import {readFileSync,mkdirSync,writeFileSync,mkdtempSync} from 'node:fs'
import {execFileSync} from 'node:child_process'
import {resolve,join} from 'node:path'
import {strictEqual,ok} from 'node:assert'
const origin=new URL(process.argv[2])
ok(origin.origin==='https://id.dn7.cn'||(origin.protocol==='http:'&&origin.hostname==='localhost'))
const sdk='dn7-id-sdk'
const registry='sparse+'+origin.origin+'/sdk/cargo/'
const version=JSON.parse(readFileSync('web/package.json')).version
const records=readFileSync('sdk/registry/index','utf8').trim().split('\n').map(row=>JSON.parse(row))
const {cksum}=records.find(row=>row.vers===version)
const base=resolve('.local/tmp')
mkdirSync(base,{recursive:true})
const cwd=mkdtempSync(join(base,'cargo-registry-'))
mkdirSync(join(cwd,'src'))
mkdirSync(join(cwd,'.cargo'))
const file=(path,text)=>writeFileSync(join(cwd,path),text+'\n',{flag:'wx'})
file('.cargo/config.toml',`[registries.dn7]
index = "${registry}"`)
file('Cargo.toml',`[package]
name = "sdk-consumer"
version = "1.0.0"
edition = "2024"
[dependencies]
dn7-id-sdk = { registry = "dn7", version = "=${version}", features = ["axum"] }`)
// Compile the exact public Rust fragments as a downstream consumer. This
// checks lifetime and API compatibility in addition to the registry digest.
const exampleSource=readFileSync('web/src/DocLab.tsx','utf8')
function example(name){
  const anchor='const '+name+'='+String.fromCharCode(96)
  const parts=exampleSource.split(anchor)
  strictEqual(parts.length,2)
  return parts[1].split(String.fromCharCode(96))[0]
}
file('src/main.rs',`use dn7_id_sdk::{Client, Error, VERSION, Screen};
#[allow(dead_code,unused_variables,clippy::too_many_arguments)]
async fn guide(store:impl dn7_id_sdk::Store,attempts:impl dn7_id_sdk::LoginStore,
    client_id:String,secret:String,callback:String,key:String,request:String,receipt:String,
    browser_key:[u8;32],configured_group_id:dn7_id_sdk::Uuid,app_deadline:u64,
    registered_logout_callback:String,raw_query:&str,pending:dn7_id_sdk::LogoutState,
    logout_tag:dn7_id_sdk::Uuid,saved:dn7_id_sdk::PendingFallback
) -> dn7_id_sdk::Result<()> {
    ${example('rust')}
    ${example('preflight')}
    ${example('fallback')}
    Ok(())
}
fn main(){
    let service=Client::new("demo","local-build-only","https://drive.dn7.cn/return").unwrap();
    let flow=service.authorization(&[],Screen::Login).unwrap();
    assert!(flow.url.starts_with("https://id.dn7.cn/oauth/authorize?"));
    assert!(Error::Uncertain.requires_login());
    assert_eq!(dn7_id_sdk::axum::status(Error::AccessDenied).as_u16(),403);
    let _ = (Client::discover,Client::clear_jwks_cache,Client::authorization_ticket,
             Client::end_session_ticket,dn7_id_sdk::Stored::expiring);
    assert_eq!(VERSION,"${version}");
    println!("verified dn7-id-sdk {VERSION}");
}`)
const needle=`name = "${sdk}"\nversion = "${version}"`
let lock=readFileSync('sdk/rust/Cargo.lock','utf8')
ok(lock.includes(needle))
lock=lock.replace(needle,needle+`\nsource = "${registry}"\nchecksum = "${cksum}"`)
file('Cargo.lock',lock+`\n[[package]]\nname = "sdk-consumer"\nversion = "1.0.0"\ndependencies = [ "dn7-id-sdk" ]`)
const env={...process.env,CARGO_TARGET_DIR:process.env.CARGO_TARGET_DIR||resolve('target'),CARGO_NET_OFFLINE:'false',CARGO_NET_RETRY:'1'}
const cargo=(...args)=>execFileSync('cargo',args,{env,cwd,encoding:'utf8',timeout:240000})
const output=cargo('run','--quiet')
const resolved=readFileSync(join(cwd,'Cargo.lock'),'utf8')
ok(resolved.includes(needle+'\nsource = "'+registry+'"\nchecksum = "'+cksum+'"'))
strictEqual(output.trim(),'verified dn7-id-sdk '+version)
strictEqual(cargo('run','--quiet','--locked','--offline'),output)
console.log(origin.origin,output.trim(),'and offline reuse')
