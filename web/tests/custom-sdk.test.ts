import {resolve} from 'node:path'
import {test,after,type TestContext} from 'node:test'
import assert from 'node:assert/strict'
import {createServer} from 'vite'
import {Host,setupHost} from './host.ts'
const server=await createServer({server:{middlewareMode:true,hmr:false,ws:false,watch:null},appType:'custom',optimizeDeps:{noDiscovery:true}})
after(()=>server.close())
const origin='https://drive.dn7.cn',id='https://id.dn7.cn'
const opaque=(ch:string)=>ch.repeat(43)
const initial={action:'login',ui:'custom',debug:false,origin,request:opaque('a')}
const ready={stage:'passed',ticket:opaque('v')}
const receipt={status:'complete',receipt:opaque('z')}
const settle=()=>new Promise<void>(resolve=>setImmediate(resolve))
async function env(t:TestContext,config:Record<string,unknown>={},here=origin){
  const {doc,body}=setupHost(t)
  const box=body.appendChild(doc.createElement('div'))
  let shadow:Host|undefined
  Object.assign(Host.prototype,{
    append(this:Host,...nodes:Host[]){for(const n of nodes)this.appendChild(n)},
    remove(this:Host){this.parentNode?.removeChild(this)},
    replaceChildren(this:Host,...nodes:Host[]){this.children=[];for(const n of nodes)this.appendChild(n)},
    attachShadow(this:Host,options:object){assert.deepEqual(options,{mode:'closed'});shadow=doc.createElement('shadow');return shadow}
  })
  const location=new URL(here+'/signin')
  Object.assign(window,{location,top:window,isSecureContext:true})
  Object.assign(doc,{currentScript:{nonce:'test-style-nonce'}})
  Object.assign(globalThis,{location})
  const previous=Object.getOwnPropertyDescriptor(globalThis,'navigator')
  Object.defineProperty(globalThis,'navigator',{configurable:true,value:{languages:['en-US']}})
  t.after(()=>{
    if(previous)Object.defineProperty(globalThis,'navigator',previous)
    else Reflect.deleteProperty(globalThis,'navigator')
    Reflect.deleteProperty(globalThis,'location')
    for(const name of ['append','remove','replaceChildren','attachShadow'])Reflect.deleteProperty(Host.prototype,name)
  })
  const calls:{url:string;init:RequestInit;body:Record<string,unknown>}[]=[]
  const responses:Record<string,object>={begin:{status:'login',hint:'sky'},verify:ready,login:{status:'signed_in',resume:opaque('x')},continue:receipt}
  t.mock.method(globalThis,'fetch',async(url:string,init:RequestInit)=>{
    const body=JSON.parse(String(init.body))
    calls.push({url:String(url),init,body})
    const data=responses[body.step]
    assert.ok(data,'unexpected '+body.step)
    return Response.json(data,{status:'error' in data?400:200})
  })
  const complete=t.mock.fn((_:unknown)=>({status:'complete'}))
  const fallback=t.mock.fn((_:unknown)=>{})
  const start=t.mock.fn((_:unknown)=>initial)
  const onChange=t.mock.fn((_:Record<string,unknown>)=>{})
  const {custom}=await server.ssrLoadModule('/@fs/'+resolve('../sdk/browser/custom.ts'))
  const form=custom({verify:box,start,complete,onChange,fallback,...config})
  t.after(()=>form.destroy())
  return {form,calls,responses,complete,start,onChange,fallback,box,get shadow(){return shadow!}}
}
test('silent session completes before verification, without any credential form or iframe',async t=>{
  const h=await env(t)
  h.responses.begin=receipt
  const r=await h.form.init()
  assert.equal(r.status,'complete')
  assert.equal(h.calls.length,1)
  assert.equal(h.complete.mock.callCount(),1)
  assert.deepEqual(h.complete.mock.calls[0].arguments[0],{request:initial.request,receipt:receipt.receipt})
  assert.equal(h.box.all('iframe').length,0)
})
test('the public API never accepts an application verification ticket or passes secrets to its backend',async t=>{
  const h=await env(t)
  const readyState=await h.form.init()
  assert.equal(readyState.status,'ready')
  assert.equal(readyState.hint,'sky')
  assert.ok(h.shadow)
  assert.equal((h.shadow.all('style')[0] as Host & {nonce:string}).nonce,'test-style-nonce')
  assert.ok(h.shadow.all('span').some(el=>el.text==='DN7 Verify'))
  const first=h.form.login({login:'sky',password:'test-only',remember:true,human_ticket:'untrusted',recovery_code:'not-accepted'})
  assert.equal((await h.form.login({login:'other'})).status,'busy')
  assert.equal((await first).status,'complete')
  assert.deepEqual(h.calls.map(c=>c.body.step),['begin','verify','login','continue'])
  const p=h.calls[2].body
  assert.equal(p.human_ticket,ready.ticket)
  assert.equal(p.remember,true)
  assert.equal(p.recovery_code,undefined)
  assert.equal(h.calls[3].body.resume,opaque('x'))
  for(const c of h.calls){
    assert.equal(c.url,id+'/api/v1/auth/direct')
    assert.equal(c.init.credentials,'include')
    assert.equal(c.init.redirect,'error')
    assert.equal(c.init.cache,'no-store')
  }
  const visible=JSON.stringify([h.start.mock.calls,h.complete.mock.calls,h.onChange.mock.calls].flatMap(group=>group.map(c=>c.arguments)))
  for(const secret of ['test-only',ready.ticket,opaque('x')])assert.ok(!visible.includes(secret))
  assert.equal(h.fallback.mock.callCount(),0)
})
test('the verification component drives click, image and audio checks before registration',async t=>{
  const h=await env(t)
  h.responses.verify={stage:'click',ticket:opaque('c')}
  assert.equal((await h.form.init('register')).status,'verify')
  await h.form.register({username:'demo',password:'local-example',accepted:true})
  assert.equal(h.calls.length,2)
  h.responses.solve={stage:'challenge',method:'slide',image:'data:image/png;base64,AA==',ticket:opaque('b')}
  h.shadow.all('button')[0].fire('click')
  await settle()
  assert.equal(h.calls.at(-1)?.body.step,'solve')
  assert.equal(h.shadow.all('input').length,1)
  h.responses.solve={stage:'challenge',method:'audio',ticket:opaque('e'),audio:'data:audio/wav;base64,AA=='}
  h.shadow.all('button').find(el=>el.text==='Use audio')!.fire('click')
  await settle()
  assert.equal(h.calls.at(-1)?.body.alternative,true)
  assert.equal(h.shadow.all('audio').length,1)
  h.responses.solve={...ready,email_required:true}
  const input=h.shadow.all('input')[0];input.value='1234';input.fire('input')
  h.shadow.all('button').at(-1)!.fire('click')
  await settle()
  assert.equal(h.calls.at(-1)?.body.answer,'1234')
  h.responses.register_email={ticket:opaque('s')}
  assert.equal((await h.form.sendEmail('hello@example.org')).status,'email_sent')
  h.responses.register={status:'signed_in',resume:opaque('r')}
  const done=await h.form.register({email:'hello@example.org',email_code:'123456',username:'sky',nickname:'Sky',password:'sample',confirm:'sample',accepted:true})
  assert.equal(done.status,'complete')
  assert.equal(h.calls.find(c=>c.body.step==='register')!.body.email_ticket,opaque('s'))
})
test('wrong MFA can retry the same step, and the user can choose the official recovery flow',async t=>{
  const h=await env(t)
  await h.form.init()
  h.responses.login={status:'second',ticket:opaque('s')}
  const pending=await h.form.login({login:'sky',password:'test-only'})
  assert.equal(pending.status,'second')
  assert.equal(pending.ticket,undefined)
  h.responses.second={error:'invalid_credentials',reason:'otp_incorrect',message:'动态验证码不正确，请输入验证器中当前显示的验证码。'}
  const wrong=await h.form.code('123456')
  assert.equal(wrong.status,'second')
  assert.equal(wrong.reason,'otp_incorrect')
  assert.match(wrong.message,/code/i)
  await h.form.official()
  assert.equal(h.fallback.mock.callCount(),1)
  assert.equal(h.calls.at(-1)?.body.step,'second')
})
test('wrong origin, failure after redemption and an unmounted view cannot trigger a second login',async t=>{
  const h=await env(t)
  h.start.mock.mockImplementationOnce(()=>({...initial,origin:'https://other.dn7.cn'}))
  assert.equal((await h.form.init()).status,'failed')
  assert.equal(h.calls.length,0)
  h.responses.begin=receipt
  h.complete.mock.mockImplementationOnce(()=>{throw Error('application error')})
  assert.equal((await h.form.init()).status,'failed')
  assert.equal(h.fallback.mock.callCount(),0)
  const pending=h.form.init()
  h.form.destroy()
  await pending
  assert.equal(h.complete.mock.callCount(),1)
  assert.equal(h.box.children.length,0)
})

test('localhost cannot use silent sign-in and only the confirmed official window can answer',async t=>{
  const here='https://localhost:8443'
  const h=await env(t,{start:()=>({...initial,origin:here,debug:true})},here)
  const popup={closed:false,close(){this.closed=true}}
  const open=t.mock.fn(()=>popup)
  Object.assign(window,{open})
  assert.equal((await h.form.init()).status,'local_confirmation')
  assert.equal(open.mock.callCount(),0)
  const outcome=h.form.confirmLocal()
  assert.equal(open.mock.callCount(),1)
  const channel=new MessageChannel()
  t.after(()=>{channel.port1.close();channel.port2.close()})
  const handshake=(source:unknown,origin:string)=>window.dispatchEvent(Object.assign(new Event('message'),{
    source,origin,data:{type:'dn7:local',request:initial.request},ports:[channel.port1]}))
  handshake(popup,here)
  handshake({},id)
  assert.equal(channel.port1.onmessage,null)
  channel.port2.onmessage=e=>{
    assert.equal(e.data.type,'connected')
    channel.port2.postMessage({id:0,reply:receipt})
  }
  handshake(popup,id)
  assert.equal((await outcome).status,'complete')
  assert.equal(h.calls.length,0)
  assert.equal(h.complete.mock.callCount(),1)
  assert.equal(popup.closed,true)
})
test('inactive form and unsupported origins never start authentication',async t=>{
  const h=await env(t)
  const {custom}=await server.ssrLoadModule('/@fs/'+resolve('../sdk/browser/custom.ts'))
  const old=location.href
  for(const url of ['https://id.dn7.cn','https://other.example.org','http://localhost:8080','https://192.0.2.12']){
    location.href=url
    assert.throws(()=>custom({verify:h.box,start:h.start,complete:h.complete}))
  }
  location.href=old
  h.box.parentNode!.removeChild(h.box)
  Object.assign(h.box,{isConnected:false})
  assert.equal((await h.form.init()).status,'cancelled')
  assert.equal(h.start.mock.callCount(),0)
  assert.equal(h.calls.length,0)
})
test('the ID page keeps the local permission private and rejects commands outside the sign-in flow',async()=>{
  const {relay}=await server.ssrLoadModule('/src/LocalApproval.tsx')
  const submit=async(data:Record<string,unknown>)=>{
    assert.equal(data.permit,'private')
    assert.equal(data.request,'valid')
    assert.equal(data.step,'verify')
    return {stage:'passed',ticket:'ticket'}
  }
  const result=await relay({id:1,step:'verify',data:{request:'other',step:'review',permit:'not-authoritative'}},'valid','private',submit)
  assert.deepEqual(result,{id:1,reply:{stage:'passed',ticket:'ticket'}})
  for(const step of ['approve','review','begin','logout','passkey_start','passkey_finish','setup','restore']){
    assert.equal(await relay({id:2,step,data:{}},'valid','private',submit),undefined)
  }
})

test('ending a flow reports the real outcome and removes an obsolete checking state',async t=>{
  const h=await env(t)
  h.responses.begin=receipt
  assert.equal((await h.form.init()).status,'complete')
  assert.ok(!h.shadow.all('span').some(el=>/checking/i.test(el.text)))
  h.fallback.mock.mockImplementationOnce(()=>{throw Error('not configured')})
  assert.equal((await h.form.official()).status,'failed')
  assert.equal(h.onChange.mock.calls.at(-1)?.arguments[0].status,'failed')
})
test('a stale request cannot submit credentials and retry obtains a new request',async t=>{
  const h=await env(t)
  await h.form.init()
  const before=Date.now()
  const clock=t.mock.method(Date,'now',()=>before+300001)
  const r=await h.form.login({login:'demo',password:'not-used'})
  assert.equal(r.status,'expired')
  assert.equal(h.calls.length,2)
  clock.mock.restore()
  assert.equal((await h.form.init()).status,'ready')
  assert.equal(h.start.mock.callCount(),2)
})
test('email sign-in code can retry without resending the original credentials',async t=>{
  const h=await env(t)
  await h.form.init()
  h.responses.login={status:'mail_check',ticket:opaque('m')}
  assert.equal((await h.form.login({login:'demo',password:'test-only'})).status,'mail_check')
  h.responses.mail_check={error:'invalid_credentials',reason:'login_code_incorrect',message:'登录验证码不正确，请重新输入。'}
  assert.equal((await h.form.code('111111')).reason,'login_code_incorrect')
  h.responses.mail_check={status:'signed_in',resume:opaque('r')}
  assert.equal((await h.form.code('222222')).status,'complete')
  assert.deepEqual(h.calls.map(c=>c.body.step),['begin','verify','login','mail_check','mail_check','continue'])
  assert.equal(h.calls[4].body.code,'222222')
  assert.equal(h.calls[4].body.ticket,opaque('m'))
  assert.equal(h.calls[4].body.password,undefined)
})
test('an active password submission cancels conditional Passkey suggestions without a duplicate request',async t=>{
  const h=await env(t)
  let release:()=>void=()=>{}
  const previous=Object.getOwnPropertyDescriptor(globalThis,'PublicKeyCredential')
  class Credential {
    static isConditionalMediationAvailable(){return Promise.resolve(true)}
    static parseRequestOptionsFromJSON(v:unknown){return v}
    toJSON(){return {}}
  }
  t.after(()=>{
    if(previous)Object.defineProperty(globalThis,'PublicKeyCredential',previous)
    else Reflect.deleteProperty(globalThis,'PublicKeyCredential')
  })
  Object.defineProperty(globalThis,'PublicKeyCredential',{value:Credential,configurable:true})
  let signal:AbortSignal|undefined
  Object.assign(navigator,{credentials:{get(o:{signal:AbortSignal}){signal=o.signal;return new Promise(resolve=>{release=()=>resolve(new Credential())})}}})
  h.responses.verify={...ready,passkey:{publicKey:{rpId:'id.dn7.cn'}}}
  assert.equal((await h.form.init()).status,'ready')
  await settle()
  assert.equal(signal?.aborted,false)
  const pending=h.form.login({login:'demo',password:'test-only'})
  assert.equal(signal?.aborted,true)
  release()
  assert.equal((await pending).status,'complete')
  await settle()
  assert.equal(h.calls.some(c=>c.body.step==='passkey_finish'),false)
  assert.equal(h.complete.mock.callCount(),1)
})
test('the local relay can translate a localized ID error without falling back to a generic failure',async t=>{
  const {translate}=await server.ssrLoadModule('/@fs/'+resolve('../sdk/browser/text.ts'))
  const tr=translate()
  const localized=tr('登录验证码不正确，请重新输入。')
  assert.match(localized,/code/i)
  assert.equal(tr(localized),localized)
  assert.equal(tr('arbitrary application text'),tr('本次操作未完成，请稍后重试'))
})

test('closing the local consent window offers a fresh user-initiated retry, without opening it again',async t=>{
  const here='https://localhost:8443'
  const h=await env(t,{start:()=>({...initial,origin:here,debug:true})},here)
  const popup={closed:false,close(){this.closed=true}}
  const open=t.mock.fn(()=>popup)
  Object.assign(window,{open})
  t.mock.timers.enable({apis:['setInterval']})
  assert.equal((await h.form.init()).status,'local_confirmation')
  const pending=h.form.confirmLocal()
  popup.closed=true
  t.mock.timers.tick(600)
  assert.equal((await pending).status,'cancelled')
  assert.equal(h.onChange.mock.calls.at(-1)?.arguments[0].status,'cancelled')
  assert.equal(open.mock.callCount(),1)
  h.shadow.all('button')[0].fire('click')
  await settle()
  assert.equal(h.onChange.mock.calls.at(-1)?.arguments[0].status,'local_confirmation')
  assert.equal(open.mock.callCount(),1)
})
