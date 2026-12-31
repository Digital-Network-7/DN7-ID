import {test,type TestContext} from 'node:test'
import assert from 'node:assert/strict'

import {wire} from '../../sdk/browser/protocol.ts'
const id='https://id.dn7.cn',origin='https://reader.dn7.cn'
const request='r'.repeat(43), receipt='s'.repeat(43)
function ticket(action='login'){return {origin,action,request,frame:id+'/embed/'+action+'?request='+request}}
class FakeFrame extends EventTarget{
  src=''
  style={}
  height=''
  removed=false
  sent:unknown[]=[]
  contentWindow={postMessage:(data:unknown,target:string)=>this.sent.push({data,target})}
  remove(){this.removed=true}
}

async function setup(t:TestContext,extra:Record<string,unknown>={}){
  t.mock.timers.enable({apis:['setTimeout','setInterval','Date'],now:1000})
  const doc=Object.assign(new EventTarget(),{hidden:false,createElement:(name:string)=>{
    assert.equal(name,'iframe')
    return new FakeFrame()
  }})
  const frames:FakeFrame[]=[]
  const win=Object.assign(new EventTarget(),{location:new URL(origin+'/home'),document:doc})
  Object.assign(win,{top:win,self:win})
  Object.assign(globalThis,{window:win,document:doc,location:win.location})
  t.after(()=>{for(const name of ['window','document','location'])Reflect.deleteProperty(globalThis,name)})
  const {frames:frameFactory}=await import(new URL('../../sdk/browser/frame.ts',import.meta.url).href)
  Object.assign(win,{DN7ID:{create:frameFactory(win)}})
  const calls:{url:string;init:RequestInit;body:Record<string,string>}[]=[]
  let answer:object={status:'login_required'}
  t.mock.method(globalThis,'fetch',async (url:string,init:RequestInit)=>{
    calls.push({url:String(url),init,body:JSON.parse(String(init.body))})
    return Response.json(answer)
  })
  const start=t.mock.fn(({action}:{action:string})=>ticket(action))
  const complete=t.mock.fn((_:unknown)=>{})
  const fallback=t.mock.fn((_:unknown)=>{})
  const onOpen=t.mock.fn(),onClose=t.mock.fn(),onResize=t.mock.fn()
  const client=Reflect.get(win,'DN7ID').create({container:{appendChild:(f:FakeFrame)=>frames.push(f)},
    start,complete,fallback,onOpen,onClose,onResize,...extra})
  t.after(()=>{client.destroy()})
  const event=(data:object,source:unknown=frames.at(-1)?.contentWindow,from=id)=>{
    win.dispatchEvent(Object.assign(new Event('message'),{origin:from,source,data:{request,...data}}))
  }
  return {client,start,complete,fallback,onOpen,onClose,onResize,frames,doc,event,calls,answer:(res:object)=>{answer=res}}
}
const settle=()=>new Promise<void>(resolve=>setImmediate(resolve))

test('public pages opt in to silent login and send only the receipt to their own completion endpoint',async t=>{
  const h=await setup(t,{complete:'/session/finish'})
  assert.equal((await h.client.init()).status,'skipped')
  assert.equal(h.start.mock.callCount(),0)
  assert.equal((await h.client.init({silent:true})).status,'login_required')
  assert.deepEqual(h.calls[0].body,{request,...wire})
  assert.equal(h.calls[0].init.credentials,'include')
  assert.equal(h.calls[0].init.redirect,'error')
  assert.equal(h.calls[0].url,id+'/api/v1/auth/silent')
  for(const status of ['interaction_required','access_denied']){
    h.answer({status})
    assert.equal((await h.client.init({silent:true})).status,status)
  }
  h.answer({status:'complete',receipt,code:'must-not-propagate'})
  assert.deepEqual(await h.client.init({silent:true}),{status:'complete'})
  assert.equal(h.calls.at(-1)?.url,origin+'/session/finish')
  assert.deepEqual(h.calls.at(-1)?.body,{request,receipt})
  assert.equal(h.frames.length+h.fallback.mock.callCount(),0)
  assert.equal((await h.client.init({silent:true})).status,'skipped')
})

test('protected pages use the same request for interactive login and check source, origin, request and type',async t=>{
  const h=await setup(t)
  const result=h.client.init({protected:true})
  await settle()
  const frame=h.frames[0]
  assert.equal(frame.src,ticket().frame)
  assert.equal(h.start.mock.callCount(),1)
  assert.equal(h.onOpen.mock.callCount(),1)
  frame.dispatchEvent(new Event('load'))
  assert.deepEqual(frame.sent[0],{target:id,data:{type:'dn7:init',request,...wire}})
  h.event({type:'dn7:ready'})
  h.client.setTheme({'--dn7-accent':'#234567','--dn7-gap':'14px','--dn7-text':'url(https://a)','--dn7-radius':'100px',display:'none'})
  assert.deepEqual(frame.sent.at(-1),{target:id,data:{type:'dn7:theme',request,theme:{'--dn7-accent':'#234567','--dn7-gap':'14px'}}})
  h.event({type:'dn7:resize',height:650})
  assert.equal(h.onResize.mock.calls[0].arguments[0],650)
  h.event({type:'dn7:resize',height:Infinity})
  assert.equal(h.onResize.mock.callCount(),1)
  const valid={type:'dn7:complete',receipt}
  h.event(valid,{},id)
  h.event(valid,frame.contentWindow,id+'.example.org')
  h.event({...valid,request:'not-this-request'})
  h.event({...valid,type:'submit'})
  h.event({...valid,receipt:'wrong'})
  assert.equal(frame.removed,false)
  assert.equal(h.complete.mock.callCount(),0)
  h.event(valid)
  h.event(valid)
  assert.deepEqual(await result,{status:'complete'})
  assert.deepEqual(h.complete.mock.calls[0].arguments[0],{action:'login',request,receipt,silent:false})
  assert.equal(h.complete.mock.callCount(),1)
  assert.equal(h.onClose.mock.callCount(),1)
  assert.equal(frame.removed,true)
})

test('explicit registration, logout, cancellation, denial and one-shot fallback remain distinct',async t=>{
  const h=await setup(t)
  const register=h.client.register()
  await settle()
  assert.deepEqual(h.start.mock.calls[0].arguments[0],{action:'login',screen_hint:'signup',silent:false,dn7_watch:false})
  h.event({type:'dn7:ready'})
  h.event({type:'dn7:cancel'})
  assert.equal((await register).status,'cancelled')
  const logout=h.client.logout()
  await settle()
  assert.equal(h.frames[1].src,ticket('logout').frame)
  h.event({type:'dn7:ready'})
  h.client.setTheme({'--dn7-gap':'18px'})
  assert.equal(h.frames[1].sent.length,0)
  h.event({type:'dn7:denied'})
  assert.equal((await logout).status,'access_denied')
  assert.equal(h.fallback.mock.callCount(),0)
  const stalled=h.client.login()
  await settle()
  t.mock.timers.tick(30000)
  h.event({type:'dn7:fallback'})
  assert.equal((await stalled).status,'fallback')
  assert.equal(h.fallback.mock.callCount(),1)
  assert.equal(h.complete.mock.callCount(),0)
})

test('invalid descriptors, extra query fields and cross-origin completion are rejected',async t=>{
  let bad:object={}
  const h=await setup(t,{start:()=>bad,complete:'https://other.dn7.cn/finish'})
  for(const overrides of [{origin:'https://other.dn7.cn'},{action:'logout'},{request:'123'},
    {frame:ticket().frame+'&next=evil'},{frame:ticket().frame.replace('id.dn7.cn','id.dn7.cn.evil.example')},
    {frame:ticket().frame.replace('login','logout')},{frame:ticket().frame.replace('https:','http:')}]){
    bad={...ticket(),...overrides}
    assert.equal((await h.client.init({silent:true})).status,'failed')
  }
  assert.equal(h.frames.length+h.calls.length,0)
  bad=ticket()
  h.answer({status:'complete',receipt})
  assert.equal((await h.client.init({silent:true})).status,'failed')
  assert.deepEqual(h.calls.map(c=>c.url),[id+'/api/v1/auth/silent'])
})

test('guest watch pauses when hidden and rechecks silently after a change, without replacing an active account',async t=>{
  let guest=true
  const saveWatch=t.mock.fn((_:unknown)=>{})
  const checkWatch=t.mock.fn(()=>({changed:true}))
  const h=await setup(t,{saveWatch,checkWatch,isGuest:()=>guest})
  h.answer({status:'login_required',dn7_watch:'opaque-watch'})
  assert.equal((await h.client.init({silent:true})).status,'login_required')
  assert.deepEqual(saveWatch.mock.calls[0].arguments[0],{dn7_watch:'opaque-watch'})
  const hide=(value:boolean)=>{h.doc.hidden=value;h.doc.dispatchEvent(new Event('visibilitychange'))}
  hide(true)
  t.mock.timers.tick(90000)
  assert.equal(checkWatch.mock.callCount(),0)
  hide(false)
  t.mock.timers.tick(25000)
  await settle()
  assert.equal(checkWatch.mock.callCount(),1)
  assert.equal(h.calls.length,2)
  guest=false
  t.mock.timers.tick(25000)
  await settle()
  assert.equal(checkWatch.mock.callCount(),1)
  assert.equal((await h.client.init({protected:true})).status,'skipped')
  assert.equal(h.frames.length+h.complete.mock.callCount(),0)
})

test('closing an in-flight attempt invalidates late callbacks',async t=>{
  let finish!:(value:object)=>void
  const h=await setup(t,{start:()=>new Promise(resolve=>{finish=resolve})})
  const result=h.client.login()
  await settle()
  h.client.close()
  finish(ticket())
  assert.equal((await result).status,'cancelled')
  assert.equal(h.frames.length+h.fallback.mock.callCount(),0)
})

test('neither a misconfigured endpoint nor a non-application host can receive a request',async t=>{
  const h=await setup(t,{start:undefined})
  assert.equal((await h.client.init({silent:true})).status,'failed')
  assert.equal(h.calls.length,0)
  const create=Reflect.get(window,'DN7ID').create
  for(const invalid of ['https://id.dn7.cn:7777','http://reader.dn7.cn','https://dn7.cn.example','https://notdn7.cn']){
    Object.assign(window,{location:new URL(invalid)})
    assert.throws(()=>create({start(){},complete(){}}))
  }
})

test('denial stops protected login, and an outstanding receipt cannot override a newly active account',async t=>{
  let guest=true
  const h=await setup(t,{isGuest:()=>guest})
  h.answer({status:'access_denied'})
  assert.deepEqual(await h.client.init({protected:true}),{status:'access_denied'})
  assert.equal(h.frames.length,0)
  h.answer({status:'interaction_required'})
  const result=h.client.init({protected:true})
  await settle()
  h.event({type:'dn7:ready'})
  guest=false
  h.event({type:'dn7:complete',receipt})
  assert.deepEqual(await result,{status:'cancelled'})
  assert.equal(h.complete.mock.callCount()+h.fallback.mock.callCount(),0)
})

test('a completion failure never starts another login and stale frames cannot finish a replacement request',async t=>{
  const h=await setup(t,{complete(){throw Error('backend unavailable')}})
  const first=h.client.login()
  await settle()
  const second=h.client.register()
  await settle()
  assert.deepEqual(await first,{status:'cancelled'})
  h.event({type:'dn7:ready'})
  h.event({type:'dn7:complete',receipt},h.frames[0].contentWindow)
  assert.equal(h.frames[1].removed,false)
  h.event({type:'dn7:complete',receipt})
  assert.deepEqual(await second,{status:'failed'})
  assert.equal(h.fallback.mock.callCount(),0)
})

test('a watch response arriving in the background waits for the next visible interval before rechecking',async t=>{
  let resolve!:(value:object)=>void
  const h=await setup(t,{isGuest:()=>true,saveWatch(){},checkWatch:()=>new Promise(done=>{resolve=done})})
  h.answer({status:'login_required',dn7_watch:'watch'})
  await h.client.init({silent:true})
  t.mock.timers.tick(25000)
  h.doc.hidden=true
  h.doc.dispatchEvent(new Event('visibilitychange'))
  resolve({changed:true})
  await settle()
  assert.equal(h.start.mock.callCount(),1)
  h.answer({status:'complete',receipt})
  h.doc.hidden=false
  h.doc.dispatchEvent(new Event('visibilitychange'))
  t.mock.timers.tick(1)
  await settle()
  assert.equal(h.start.mock.callCount(),2)
  assert.deepEqual(h.complete.mock.calls[0].arguments[0],{action:'login',request,receipt,silent:true})
})

test('callbacks reporting an access denial never trigger the redirect fallback',async t=>{
  let permitted=false
  const h=await setup(t,{start:()=>permitted?ticket():{error:'access_denied'},complete:()=>({error:'access_denied'})})
  assert.deepEqual(await h.client.login(),{status:'access_denied'})
  permitted=true
  h.answer({status:'complete',receipt})
  assert.deepEqual(await h.client.init({protected:true}),{status:'access_denied'})
  assert.equal(h.fallback.mock.callCount(),0)
})

test('obsolete SDK is surfaced to a silent caller with no fallback',async t=>{
  const h=await setup(t)
  h.answer({error:'sdk_required'})
  const result=await h.client.init({silent:true})
  assert.equal(result.reason,'sdk_required')
  assert.equal(result.status,'failed')
  assert.match(result.message,/刷新|reload|refresh/i)
  assert.equal(h.fallback.mock.callCount(),0)
})
