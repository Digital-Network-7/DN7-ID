import test from 'node:test'
import {readFileSync} from 'node:fs'
import assert from 'node:assert/strict'
import {docType,publicGuidePath,mockPath,runMock,readIssuer,scenarios} from '../src/docRequests.ts'

test('use the configured public issuer even behind a development proxy, without session cookies',async()=>{
 const requested:string[]=[]
 const transport:typeof fetch=async(input,options)=>{
   requested.push(String(input))
   assert.equal(options?.credentials,'omit')
   assert.equal(options?.redirect,'error')
   return Response.json({issuer:requested.length===1?'http://localhost:17170':'https://id.example.org/oidc'})
 }
 assert.equal(docType('?type=internal'),'internal')
 assert.equal(docType('?type=other'),'authorized')
 assert.equal(await readIssuer('internal',transport),'http://localhost:17170')
 assert.equal(await readIssuer('authorized',transport),'https://id.example.org')
 assert.deepEqual(requested,['/.well-known/openid-configuration','/oidc/.well-known/openid-configuration'])
 for(const issuer of ['javascript:void(0)','https://id.example.org/wrong','https://id.example.org/oidc?x=1']){
   await assert.rejects(()=>readIssuer('authorized',async()=>Response.json({issuer})))
 }
})
test('sharing the current guide keeps only its public integration type',()=>{
 assert.equal(publicGuidePath(),'/docs')
 assert.equal(publicGuidePath('https://id.dn7.cn/docs'),'/docs')
 assert.equal(publicGuidePath('https://id.dn7.cn/docs?type=internal&other=ignored#test'),'/docs?type=internal')
 assert.equal(publicGuidePath('http://localhost:17170/docs?type=authorized'),'/docs?type=authorized')
 assert.equal(publicGuidePath('https://id.dn7.cn/docs?type=unknown'),'/docs')
})

test('sample URLs only contain documented selections and switches clear incompatible scenarios',()=>{
 assert.equal(mockPath('authorized','userinfo','success',['profile','email']),'/api/v1/mock?app_type=authorized&endpoint=userinfo&scenario=success&scope=openid+profile+email')
 assert.ok(mockPath('internal','userinfo','denied',[]).endsWith('scope=openid'))
 assert.ok(scenarios('authorized','callback').includes('consent_required'))
 assert.ok(!scenarios('internal','callback').includes('consent_required'))
 assert.deepEqual(scenarios('authorized','id_token'),['success'])
 assert.deepEqual(scenarios('authorized','revoke'),['success','invalid_client'])
})
test('only internal apps can sample groups, access checks and events without user scopes',()=>{
 assert.deepEqual(scenarios('internal','groups'),['success','empty','invalid_client'])
 assert.deepEqual(scenarios('internal','events'),['success','invalid_client'])
 assert.deepEqual(scenarios('internal','access'),['success','denied','invalid_client'])
 assert.deepEqual(scenarios('internal','preflight'),['success','mismatch','invalid_client'])
 for(const endpoint of ['preflight','groups','access','events'] as const){
   assert.deepEqual(scenarios('authorized',endpoint),[])
   assert.throws(()=>mockPath('authorized',endpoint,'success',[]))
   for(const scenario of scenarios('internal',endpoint)){
     assert.equal(mockPath('internal',endpoint,scenario,['email']),`/api/v1/mock?app_type=internal&endpoint=${endpoint}&scenario=${scenario}`)
   }
 }
 assert.throws(()=>mockPath('internal','events','empty',[]))
})
test('the tester shows HTTP error responses and empty bodies and never submits user credentials',async()=>{
 const url=mockPath('authorized','userinfo','expired',[])
 let calls=0
 const result=await runMock(url,async(input,options)=>{
   calls++
   assert.equal(String(input),url)
   assert.equal(options?.credentials,'omit')
   assert.equal(options?.redirect,'error')
   assert.equal(options?.body,undefined)
   assert.equal(new Headers(options?.headers).has('authorization'),false)
   return Response.json({error:'invalid_token'},{status:401,headers:{'X-DN7-Mock':'true'}})
 })
 assert.equal(calls,1)
 assert.equal(result.status,401)
 assert.ok(result.text.includes('invalid_token'))
 const empty=await runMock(mockPath('authorized','revoke','success',[]),async()=>new Response(null,{headers:{'x-dn7-mock':'true'}}))
 assert.equal(empty.status,200)
 assert.equal(empty.text,'')
 await assert.rejects(()=>runMock(url,async()=>Response.json({arbitrary:'ignored'})))
 await assert.rejects(()=>runMock('/oidc/userinfo',async()=>{calls++;return Response.json({})}))
 assert.equal(calls,1)
})

test('internal role and debug samples never expose private scenarios to authorized apps',()=>{
 for(const endpoint of ['userinfo','introspect'] as const){
   for(const key of ['operator','system_admin','debug'] as const){
     assert.ok(scenarios('internal',endpoint).includes(key))
     assert.ok(!scenarios('authorized',endpoint).includes(key))
     assert.throws(()=>mockPath('authorized',endpoint,key,[]))
   }
 }
 for(const endpoint of ['token','userinfo','introspect'] as const){
   assert.throws(()=>mockPath('internal',endpoint,'debug',['email']))
   assert.equal(mockPath('internal',endpoint,'debug',[]),'/api/v1/mock?app_type=internal&endpoint='+endpoint+'&scenario=debug&scope=openid')
 }
 assert.throws(()=>mockPath('internal','events','debug',[]))
 assert.throws(()=>mockPath('internal','id_token','operator',[]))
})

test('custom SDK mock endpoints are scoped to internal apps with no real credentials',()=>{
 for(const endpoint of ['browser','direct','receipt'] as const){
   assert.equal(scenarios('authorized',endpoint).length,0)
   assert.throws(()=>mockPath('authorized',endpoint,'success',[]))
   assert.equal(mockPath('internal',endpoint,'success',['email']),'/api/v1/mock?app_type=internal&endpoint='+endpoint+'&scenario=success')
 }
 assert.ok(scenarios('internal','direct').includes('second'))
 assert.ok(scenarios('internal','direct').includes('official_required'))
})

test('the SDK simulator and new sign-out are internal-only and omit credentials and scopes',()=>{
 for(const kind of ['sdk','signout'] as const){
   assert.deepEqual(scenarios('authorized',kind),[])
   assert.throws(()=>mockPath('authorized',kind,'success',[]))
   assert.ok(scenarios('internal',kind).includes('session_changed'))
   assert.equal(mockPath('internal',kind,'session_changed',['email']),'/api/v1/mock?app_type=internal&endpoint='+kind+'&scenario=session_changed')
 }
})
test('the SDK generator accepts only same-app paths and never embeds client credentials',async()=>{
 const {initializer}=await import('../src/sdkExamples.ts')
 for(const mode of ['silent','frame','custom'] as const){
  for(const flavor of ['js','react'] as const){
   const code=initializer({mode,flavor,path:'/auth/desk'})
   assert.match(code,/\/auth\/desk\/start/)
   assert.match(code,/\/auth\/desk\/complete/)
   assert.match(code,/DN7ID/)
   assert.doesNotMatch(code,/client_secret|access_token|api\/v1\/auth|\.innerHTML/)
   if(mode==='custom')assert.match(code,/verify/)
   if(flavor==='react')assert.match(code,/DN7ID\.react/)
  }
 }
 for(const path of ['//outside.example','/foo"','/../auth','/a%2f','/a?key=value','/api//v1','https://drive.dn7.cn','/sdk#test']){
  assert.throws(()=>initializer({mode:'custom',flavor:'js',path}))
 }
})


test('all reference snippets parse as JS or JSX without issuing network calls',async()=>{
 const {initializer}=await import('../src/sdkExamples.ts')
 const ts=(await import('typescript')).default
 for(const mode of ['silent','frame','custom'] as const){
  for(const flavor of ['js','react'] as const){
   const source=initializer({mode,flavor,path:'/auth/dn7'})
   const result=ts.transpileModule(source,{fileName:flavor==='react'?'auth.jsx':'auth.js',reportDiagnostics:true,
     compilerOptions:{jsx:ts.JsxEmit.ReactJSX,allowJs:true,target:ts.ScriptTarget.ES2022}})
   assert.deepEqual(result.diagnostics,[])
  }
 }
})

test('hosted sign-out is initiated by a protected POST in both integration guides',()=>{
 for(const path of ['../src/DocSDK.tsx','../../docs/内部应用SDK.md']){
   const source=readFileSync(new URL(path,import.meta.url),'utf8')
   assert.doesNotMatch(source,/location\.assign\([^\n]*['"]\/auth\/logout/)
   assert.match(source,/fetch\('\/auth\/logout',\s*\{\s*method:\s*'POST'/)
   assert.match(source,/X-CSRF-Token/)
   assert.match(source,/\.syncSession\(\)/)
 }
})
