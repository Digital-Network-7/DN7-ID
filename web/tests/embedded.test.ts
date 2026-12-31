import {test,after,type TestContext} from 'node:test'
import assert from 'node:assert/strict'
import {createServer} from 'vite'
import {act,createElement as h} from 'react'
import {createRoot} from 'react-dom/client'
import {setupHost,type Host} from './host.ts'

import {wire} from '../../sdk/browser/protocol.ts'
const server=await createServer({server:{middlewareMode:true,hmr:false,ws:false,watch:null},appType:'custom',optimizeDeps:{noDiscovery:true}})
after(()=>server.close())
const {Authorize}=await server.ssrLoadModule('/src/Auth.tsx')
const {Context}=await server.ssrLoadModule('/src/api.ts')
const origin='https://reader.dn7.cn',id='https://id.dn7.cn'
const request='x'.repeat(43),receipt='y'.repeat(43)
const app={name:'Reader',domain:'reader.dn7.cn',icon:'/mark.svg',app_type:'internal'}
const user={id:10001,current:'session-a',nickname:'小雨'}
const login={origin,status:'login',app}
const confirm={origin,status:'confirm',app:'Reader',current:user.current}
const complete={origin,status:'complete',receipt}
const text=(el:Host):string=>el.textContent+el.children.map(text).join('')
function temp(t:TestContext,name:string,value:unknown){
  const original=Object.getOwnPropertyDescriptor(globalThis,name)
  Object.defineProperty(globalThis,name,{value,configurable:true})
  t.after(()=>{if(original)Object.defineProperty(globalThis,name,original);else Reflect.deleteProperty(globalThis,name)})
}
async function mount(t:TestContext,path:string,answers:object[],signedIn=false,framed=true){
  t.after(async()=>{await act(()=>root.unmount())})
  const {body,doc}=setupHost(t)
  const box=body.appendChild(doc.createElement('div'))
  const calls:{path:string;data:Record<string,unknown>}[]=[]
  const sent:{data:Record<string,unknown>;target:string}[]=[]
  const parent={postMessage:(data:Record<string,unknown>,target:string)=>sent.push({data,target})}
  const url=new URL(id+path+'?request='+request)
  temp(t,'location',url)
  temp(t,'BroadcastChannel',undefined)
  temp(t,'FormData',class extends FormData{constructor(){super();this.set('code','123456')}})
  Object.assign(window,{self:window,parent:framed?parent:window,top:framed?parent:window,location:url})
  const session={user:signedIn?user:null,mail:true,setup_required:false}
  t.mock.method(globalThis,'fetch',async (url:string,init:RequestInit)=>{
    const path=url.replace('/api/v1/','')
    const data=JSON.parse(String(init.body||'{}'))
    calls.push({path,data})
    if(path==='session')return Response.json(session)
    if(path==='auth/verify/start')return Response.json({stage:'passed',ticket:'human'})
    if(path==='auth/login')return Response.json({status:'second',otp:true,ticket:'first'})
    if(path==='auth/second')return Response.json({status:'ok',user})
    return Response.json(answers.shift())
  })
  const root=createRoot(box as unknown as HTMLElement)
  if(path==='/authorize'){
    await act(async()=>root.render(h(Context.Provider,{value:{session,broadcast(){},toast(){}}},h(Authorize))))
  }else{
    const {Embedded}=await server.ssrLoadModule('/src/Embedded.tsx')
    await act(async()=>root.render(h(Embedded)))
  }
  const event=(data:object={},from=origin,source:unknown=parent)=>act(async()=>{
    window.dispatchEvent(Object.assign(new Event('message'),{origin:from,source,data:{type:'dn7:init',request,...wire,...data}}))
  })
  return {calls,sent,box,event}
}
test('local debug login shows a warning even before the user signs in',async t=>{
  const {box}=await mount(t,'/authorize',[{...login,app:{...app,debug:true}}])
  assert.match(text(box),/本地调试/)
  assert.match(text(box),/登录 DN7 ID/)
})

test('debug confirmation displays the full callback and binds the confirmation to the current session',async t=>{
  const callback='https://localhost:3344/callback/path?a=1&b=2'
  const reply={status:'debug_confirm',current:user.current,app:{...app,debug:true,callback}}
  const {box,calls}=await mount(t,'/authorize',[reply,reply],true)
  assert.ok(text(box).includes(callback))
  assert.match(text(box),/本地调试/)
  assert.match(text(box),/Reader/)
  assert.equal(calls.length,1)
  await act(async()=>box.all('button').find(b=>text(b).includes('确认登录'))!.fire('click'))
  assert.equal(calls[1].data.debug_confirm,true)
  assert.equal(calls[1].data.request,request)
  assert.equal(calls[1].data.current,user.current)
})

test('a top-level embed URL cannot open the login form or start an API call',async t=>{
  const {box,calls,event,sent}=await mount(t,'/embed/login',[login],false,false)
  await event({},origin,window)
  assert.equal(calls.length+sent.length+box.all('form').length,0)
})

test('an untrusted parent cannot open a form or receive a reply',async t=>{
  const {box,calls,event,sent}=await mount(t,'/embed/login',[login])
  await event({},origin,{})
  await event({},origin+'.invalid')
  await event({request:'wrong'})
  await event({type:'dn7:theme'})
  assert.equal(calls.length,0)
  await event({},'https://other.dn7.cn')
  assert.equal(box.all('form').length,0)
  assert.equal(sent.length,0)
})

test('password and OTP login stay in the iframe and only the receipt leaves it',async t=>{
  const {box,calls,event,sent}=await mount(t,'/embed/login',[login,complete])
  await event()
  assert.equal(sent[0].data.type,'dn7:ready')
  assert.match(text(box),/Reader/)
  assert.match(text(box),/DN7 ID/)
  for(const path of ['/forgot','/appeal','/account/security']){
    const link=box.all('a').find(a=>a.attrs.get('href')===path)!
    assert.equal(link.attrs.get('target'),'_blank')
    assert.match(link.attrs.get('rel')!,/noreferrer/)
  }
  await act(async()=>box.all('form')[0].fire('submit'))
  assert.match(text(box),/二次验证/)
  await act(async()=>box.all('form')[0].fire('submit'))
  assert.equal(calls.at(-1)?.path,'embed/login')
  assert.equal(calls.at(-1)?.data.current,user.current)
  assert.deepEqual(sent.filter(m=>m.data.type==='dn7:complete'),[{target:origin,data:{type:'dn7:complete',request,receipt}}])
  assert.doesNotMatch(JSON.stringify(sent),/小雨|session-a|human|first/)
})

test('signup and standalone fallback do not navigate the frame',async t=>{
  const {box,event,sent}=await mount(t,'/embed/login',[{...login,screen_hint:'signup'}])
  await event()
  assert.match(text(box),/创建 DN7 ID/)
  assert.equal(box.all('input').some(e=>e.attrs.get('id')==='register-email'),true)
  await act(async()=>box.all('button').find(b=>text(b).includes('返回登录'))!.fire('click'))
  await act(async()=>box.all('button').find(b=>text(b).includes('独立页面'))!.fire('click'))
  assert.deepEqual(sent.at(-1),{data:{type:'dn7:fallback',request},target:origin})
})

test('logout ignores commands, theme messages and synthetic clicks, then binds user confirmation to current',async t=>{
  const {box,event,calls,sent}=await mount(t,'/embed/logout',[confirm,{...complete,status:'done',ended:true}],true)
  await event()
  assert.match(text(box),/确认全域退出/)
  await event({type:'dn7:theme',theme:{'--dn7-text':'#ffffff'}})
  await event({type:'dn7:confirm',confirmed:true})
  await event({confirmed:true})
  const button=box.all('button').find(b=>text(b).includes('确认全域退出'))!
  await act(async()=>button.fire('click'))
  assert.equal(calls.filter(c=>c.path==='embed/logout').length,1)
  const trusted=Object.defineProperty(new Event('click',{bubbles:true}),'isTrusted',{value:true})
  await act(async()=>{button.dispatchEvent(trusted)})
  assert.deepEqual(calls.at(-1),{path:'embed/logout',data:{request,confirmed:true,current:user.current}})
  assert.deepEqual(sent.at(-1),{target:origin,data:{type:'dn7:complete',request,receipt}})
})

test('in-frame style values are validated individually, even when the parent bypasses the SDK',async()=>{
  const {safeTheme}=await server.ssrLoadModule('/src/Embedded.tsx')
  const values={'--dn7-surface':'#233244','--dn7-text':'#ffffff','--dn7-accent':'#123abc','--dn7-radius':'0px','--dn7-gap':'24px','--dn7-font-size':'14px'}
  const clean=safeTheme(values)
  for(const [key,value] of Object.entries(values))assert.equal(clean[key],value)
  for(const value of ['#abcd','#ffffff00','var(--text)','red','url(https://example.invalid)','1px;display:none','calc(0px)','25px','-2px',10,null,{}]){
    assert.deepEqual(safeTheme({'--dn7-gap':value,'--dn7-accent':value,'--dn7-danger':'#000000',display:'none'}),{})
  }
})

test('failed identity checks do not silently change the account or expose a logout receipt',async t=>{
  const {box,event,sent}=await mount(t,'/embed/logout',[{...confirm,current:'another-session'}],true)
  await event()
  assert.doesNotMatch(text(box),/确认全域退出/)
  assert.deepEqual(sent.at(-1),{target:origin,data:{type:'dn7:denied',request}})
})

test('required email verification completes in place and resumes the original request',async t=>{
  const email={origin,status:'verify_email',app:{...app,requires_email:true},current:user.current}
  const {box,event,calls,sent}=await mount(t,'/embed/login',[email,{ticket:'mail-ticket'},{status:'ok'},complete],true)
  await event()
  assert.match(text(box),/先验证邮箱/)
  assert.doesNotMatch(text(box),/稍后验证邮箱/)
  await act(async()=>box.all('form')[0].fire('submit'))
  assert.match(text(box),/邮箱验证码/)
  assert.equal(calls.at(-1)?.path,'account/email/start')
  await act(async()=>box.all('form')[0].fire('submit'))
  assert.deepEqual(calls.at(-2),{path:'account/email/finish',data:{code:'123456',ticket:'mail-ticket'}})
  assert.equal(calls.at(-1)?.path,'embed/login')
  assert.equal(calls.at(-1)?.data.request,request)
  assert.deepEqual(sent.at(-1),{target:origin,data:{type:'dn7:complete',request,receipt}})
  assert.doesNotMatch(JSON.stringify(sent),/mail-ticket|session-a|123456/)
})

test('server-rejected and debug requests never show internal iframe controls',async t=>{
  const {box,event,sent}=await mount(t,'/embed/login',[{...login,app:{...app,debug:true}}])
  await event()
  assert.equal(box.all('form').length,0)
  assert.deepEqual(sent.at(-1),{target:origin,data:{type:'dn7:denied',request}})
})
