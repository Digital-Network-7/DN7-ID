import {test,after,type TestContext} from 'node:test'
import assert from 'node:assert/strict'
import {createServer} from 'vite'
import {resolve} from 'node:path'
const server=await createServer({server:{middlewareMode:true,hmr:false,ws:false,watch:null},appType:'custom',optimizeDeps:{noDiscovery:true}})
after(()=>server.close())
const origin='https://drive.dn7.cn',request='a'.repeat(43),receipt='b'.repeat(43)
async function setup(t:TestContext,here=origin){
  const location=new URL(here)
  const store=new Map<string,string>()
  const host=Object.assign(new EventTarget(),{location,localStorage:{
    getItem:(k:string)=>store.get(k)??null,setItem:(k:string,v:string)=>store.set(k,v),removeItem:(k:string)=>store.delete(k)
  }})
  Object.assign(host,{top:host})
  Object.assign(globalThis,{window:host,location,document:{}})
  t.after(()=>{for(const name of ['window','location','document'])Reflect.deleteProperty(globalThis,name)})
  const {install}=await server.ssrLoadModule('/@fs/'+resolve('../sdk/browser/index.ts'))
  const sdk=install(host)
  const events:string[]=[]
  const calls:RequestInit[]=[]
  let fail=false
  const start=t.mock.fn(async(data:Record<string,string>)=>{
    events.push('start')
    return {origin,action:data.action,ui:'custom',request,debug:false,expires_in:60}
  })
  const complete=t.mock.fn(async(data:Record<string,string>)=>{
    assert.deepEqual(data,{request,receipt})
    events.push('complete')
    return {status:'complete',reason:'signed_out'}
  })
  const onLocalLogout=t.mock.fn(()=>events.push('local'))
  const options={start,complete,onLocalLogout,logoutTag:'03167e59-4865-4132-b5c8-e63892dded62'}
  t.mock.method(globalThis,'fetch',async(url:string,init:RequestInit)=>{
    if(url===origin+'/auth/status'){
      calls.push(init)
      return Response.json({status:'signed_in'})
    }
    assert.equal(url,'https://id.dn7.cn/api/v1/auth/direct/logout')
    events.push('id')
    calls.push(init)
    if(fail)throw Error('offline')
    return Response.json({status:'complete',receipt})
  })
  return {sdk,options,events,start,complete,store,calls,host,offline:(v:boolean)=>{fail=v}}
}
test('explicit signout is single-flight, same-origin and keeps secret material out of browser storage',async t=>{
  const h=await setup(t)
  assert.equal(h.sdk.version,'0.1.14')
  assert.equal((await h.sdk.logout(h.options)).status,'confirmation_required')
  assert.equal((await h.sdk.logout({...h.options,confirm:()=>false})).status,'cancelled')
  assert.deepEqual(h.events,[])
  const options={...h.options,confirmed:true}
  const [a,b]=await Promise.all([h.sdk.logout(options),h.sdk.logout(options)])
  assert.deepEqual(a,b)
  assert.equal(a.status,'complete')
  assert.deepEqual(h.events,['local','start','id','complete'])
  const call=h.calls[0]
  assert.equal(call.credentials,'include')
  assert.equal(call.redirect,'error')
  assert.deepEqual(JSON.parse(String(call.body)),{request,confirmed:true,sdk:'dn7-id-browser',sdk_version:h.sdk.version,protocol:1})
  assert.equal(JSON.stringify([...h.store]).includes(request),false)
  assert.equal(JSON.stringify([...h.store]).includes(receipt),false)
})
test('an interrupted logout stays pending across instances, suppresses silent sign-in and supports explicit retry',async t=>{
  const h=await setup(t)
  h.offline(true)
  const app=h.sdk.init(h.options)
  const seen:string[]=[]
  const stop=app.subscribe(()=>seen.push(app.getSnapshot().status))
  assert.equal((await app.logout({confirmed:true})).status,'pending')
  const second=h.sdk.init(h.options)
  assert.equal((await second.silent()).status,'skipped')
  assert.equal(h.start.mock.callCount(),1)
  assert.ok(seen.includes('pending'))
  h.offline(false)
  assert.equal((await second.retryLogout()).status,'complete')
  assert.equal(h.complete.mock.callCount(),1)
  assert.equal((await app.retryLogout()).status,'skipped')
  stop();app.destroy();second.destroy()
})
test('an unrelated browser session is never presented as a successful global sign-out',async t=>{
  const h=await setup(t)
  const app=h.sdk.init({...h.options,complete:()=>({status:'complete',reason:'session_changed'})})
  const result=await app.logout({confirmed:true})
  assert.equal(result.status,'session_changed')
  assert.equal((await app.silent()).status,'skipped')
  app.destroy()
})
test('only a registered production site can initiate global sign-out',async t=>{
  const h=await setup(t,'https://localhost:8443')
  assert.equal((await h.sdk.logout({...h.options,confirmed:true})).status,'local_only')
  assert.deepEqual(h.events,['local'])
})
test('logout invalidates an unfinished silent request before any redemption',async t=>{
  const h=await setup(t)
  let resolveLogin!:(v:unknown)=>void
  const waiting=new Promise<unknown>(resolve=>{resolveLogin=resolve})
  const app=h.sdk.init({...h.options,start:(p:Record<string,string>)=>p.action==='login'?waiting:h.start(p)})
  const login=app.silent()
  assert.equal((await app.logout({confirmed:true})).status,'complete')
  resolveLogin({action:'login',origin,request,frame:'https://id.dn7.cn/embed/login?request='+request})
  assert.equal((await login).status,'cancelled')
  assert.equal(h.complete.mock.callCount(),1)
  app.destroy()
})
test('reject wrong origin and never silently open fallback or trust an invalid receipt',async t=>{
  const h=await setup(t)
  const fallback=t.mock.fn()
  const r=await h.sdk.logout({...h.options,confirmed:true,fallback,start:()=>({origin:origin+':443',action:'logout',ui:'custom',request,debug:false})})
  assert.equal(r.status,'pending')
  assert.equal(h.calls.length+h.complete.mock.callCount()+fallback.mock.callCount(),0)
})

test('a pending marker received from another tab cancels silent sign-in and never submits the old response',async t=>{
  const h=await setup(t)
  const app=h.sdk.init(h.options)
  h.store.set('dn7-id:logout:v1','pending')
  h.host.dispatchEvent(Object.assign(new Event('storage'),{key:'dn7-id:logout:v1'}))
  assert.equal((await app.silent()).status,'skipped')
  assert.equal(h.start.mock.callCount(),0)
  app.destroy()
})
test('React binding releases its sign-in client when unmounted',async t=>{
  const h=await setup(t)
  let client:DN7Browser.Client|undefined,cleanup:()=>void=()=>{}
  const {useDN7ID,useSession}=h.sdk.react({
    useEffect:(setup:()=>()=>void)=>{cleanup=setup()},
    useState:()=>[null,(instance:DN7Browser.Client)=>{client=instance}],
    useSyncExternalStore:(_:unknown,read:()=>DN7Browser.Snapshot)=>read()
  })
  useDN7ID(h.options)
  assert.equal(useSession().paused,false)
  assert.ok(client)
  cleanup()
  assert.equal((await client.logout({confirmed:true})).status,'cancelled')
  assert.equal(h.start.mock.callCount(),0)
})

test('debug logout requires a local handler and cannot promise a sign-out it never performed',async t=>{
  const h=await setup(t,'https://localhost:8443')
  const result=await h.sdk.logout({start:h.start,complete:h.complete,confirmed:true})
  assert.equal(result.status,'configuration_required')
  assert.deepEqual(h.events,[])
  assert.equal(h.store.size,0)
})


test('a later login during confirmation cancels the old dialog even when status stays signed_in',async t=>{
  const h=await setup(t)
  const {session}=await server.ssrLoadModule('/@fs/'+resolve('../sdk/browser/state.ts'))
  const bus=session(h.host)
  bus.publish('signed_in')
  const result=await h.sdk.logout({...h.options,confirm:async()=>{
    await Promise.resolve()
    bus.publish('signed_in')
    return true
  }})
  assert.equal(result.status,'cancelled')
  assert.equal(bus.getSnapshot().status,'signed_in')
  assert.deepEqual(h.events,[])
})
test('a failed first call retries the same logout tag and cannot follow a changed app cookie',async t=>{
  const h=await setup(t)
  const retryTag='12345678-0000-4000-a000-111111111111'
  const calls:Record<string,unknown>[]=[]
  const start=async (data:Record<string,string>)=>{
    calls.push(data)
    if(calls.length===1)throw Error('offline')
    return {status:'session_changed'}
  }
  const result=await h.sdk.logout({...h.options,start,confirmed:true})
  assert.equal(result.status,'pending')
  const retry=await h.sdk.retryLogout({...h.options,start,logoutTag:retryTag})
  assert.equal(retry.status,'session_changed')
  assert.equal(calls.length,2)
  for(const [i,call] of calls.entries()){
    assert.equal(call.logout_tag,h.options.logoutTag)
    assert.equal(call.retry,i===1)
  }
  assert.equal(h.calls.length,0)
})
test('missing application logout binding cannot initiate production sign-out',async t=>{
  const h=await setup(t)
  assert.equal((await h.sdk.logout({...h.options,logoutTag:undefined,confirmed:true})).status,'configuration_required')
  assert.deepEqual(h.events,[])
})
test('obsolete protocol gives a refresh instruction instead of starting a fallback',async t=>{
  const h=await setup(t)
  const result=await h.sdk.logout({...h.options,confirmed:true,start:()=>({error:'sdk_required'})})
  assert.equal(result.status,'pending')
  assert.equal(result.reason,'sdk_required')
  assert.match(result.message,/刷新|reload|refresh/i)
})

test('a reload keeps only the original random marker for retry and clears it after completion',async t=>{
  const h=await setup(t)
  h.offline(true)
  assert.equal((await h.sdk.logout({...h.options,confirmed:true})).status,'pending')
  assert.deepEqual([...h.store.values()],['pending:'+h.options.logoutTag])
  const next=await setup(t)
  for(const [key,value] of h.store)next.store.set(key,value)
  const r=await next.sdk.retryLogout({...next.options,logoutTag:undefined})
  assert.equal(r.status,'complete')
  assert.equal(next.start.mock.calls[0].arguments[0].logout_tag,h.options.logoutTag)
  assert.equal(next.store.size,0)
})
test('debug cleanup failure is never reported as local success',async t=>{
  const h=await setup(t,'https://localhost:8443')
  const r=await h.sdk.logout({...h.options,onLocalLogout:()=>false,confirmed:true})
  assert.equal(r.status,'pending')
  assert.equal(h.calls.length,0)
  assert.equal((await h.sdk.retryLogout(h.options)).status,'local_only')
})

test('a status endpoint uses a read-only same-origin POST and never calls ID',async t=>{
  const h=await setup(t)
  const app=h.sdk.init({...h.options,sessionStatus:'/auth/status'})
  assert.equal((await app.syncSession()).status,'complete')
  assert.equal(app.getSnapshot().status,'signed_in')
  assert.equal(h.calls.length,1)
  const [r]=h.calls
  assert.equal(r.method,'POST')
  assert.equal(r.credentials,'same-origin')
  assert.equal(r.redirect,'error')
  assert.equal(r.cache,'no-store')
  assert.equal(r.body,'{}')
  assert.equal(h.start.mock.callCount()+h.complete.mock.callCount(),0)
})
test('hosted return syncs only backend status across tabs and clears the pending retry marker',async t=>{
  const h=await setup(t)
  const sent:string[]=[]
  const storage=h.host.localStorage
  const set=storage.setItem
  storage.setItem=(key,value)=>{sent.push(value);return set(key,value)}
  const next=await setup(t)
  let data:Record<string,unknown>={status:'pending',logout_tag:h.options.logoutTag}
  const app=h.sdk.init({...h.options,sessionStatus:async(body:object)=>{assert.deepEqual(body,{});return data}})
  const other=next.sdk.init(next.options)
  assert.equal((await app.syncSession()).status,'complete')
  assert.equal(app.getSnapshot().paused,true)
  assert.deepEqual([...h.store.values()],['pending:'+h.options.logoutTag])
  data={status:'pending'}
  assert.equal((await app.syncSession()).status,'complete')
  assert.deepEqual([...h.store.values()],['pending:'+h.options.logoutTag])
  for(const status of ['signed_out','signed_in']){
    data={status,private_data:'must-not-be-stored'}
    assert.equal((await app.syncSession()).status,'complete')
    assert.deepEqual(app.getSnapshot(),{status,paused:false})
    assert.equal(h.store.size,0)
    next.host.dispatchEvent(Object.assign(new Event('storage'),{key:'dn7-id:logout:v1:change',newValue:sent.at(-1)}))
    assert.deepEqual(other.getSnapshot(),app.getSnapshot())
  }
  assert.deepEqual(sent,['pending:'+h.options.logoutTag,'signed_out','signed_in'])
  assert.equal(h.calls.length+h.start.mock.callCount()+h.complete.mock.callCount(),0)
})
test('failed, missing and stale status checks never release an outstanding logout',async t=>{
  const h=await setup(t)
  assert.equal((await h.sdk.init(h.options).syncSession()).status,'configuration_required')
  let finish!:(status:object)=>void
  const app=h.sdk.init({...h.options,sessionStatus:()=>new Promise(resolve=>{finish=resolve})})
  const read=app.syncSession()
  h.offline(true)
  await app.logout({confirmed:true})
  finish({status:'signed_in'})
  assert.equal((await read).status,'cancelled')
  for(const sessionStatus of [()=>({status:'complete'}),()=>({status:'pending',logout_tag:request}),()=>{throw Error('offline')},'https://other.example/status']){
    const check=h.sdk.init({...h.options,sessionStatus})
    assert.equal((await check.syncSession()).status,'failed')
    assert.equal(check.getSnapshot().paused,true)
  }
  const late=app.syncSession()
  app.destroy()
  finish({status:'signed_out'})
  assert.equal((await late).status,'cancelled')
  assert.equal(app.getSnapshot().paused,true)
})
test('latest backend read wins and sync cannot interrupt a sign-out in progress',async t=>{
  const h=await setup(t)
  const resolve:((v:unknown)=>void)[]=[]
  const app=h.sdk.init({...h.options,sessionStatus:()=>new Promise(r=>resolve.push(r))})
  const first=app.syncSession(),second=app.syncSession()
  resolve[1]({status:'signed_in'})
  assert.equal((await second).status,'complete')
  resolve[0]({status:'signed_out'})
  assert.equal((await first).status,'cancelled')
  assert.equal(app.getSnapshot().status,'signed_in')
  const logout=app.logout({confirmed:true})
  assert.equal((await app.syncSession()).status,'busy')
  assert.equal((await logout).status,'complete')
  assert.equal(app.getSnapshot().status,'signed_out')
})
