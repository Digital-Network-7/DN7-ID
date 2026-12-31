import assert from 'node:assert/strict'
import {test,after,type TestContext} from 'node:test'
import {createServer} from 'vite'
import {createElement as h,act} from 'react'
import {createRoot} from 'react-dom/client'
import {renderToStaticMarkup} from 'react-dom/server'
import {setupHost,type Host} from './host.ts'

const server=await createServer({server:{middlewareMode:true,hmr:false,ws:false,watch:null},appType:'custom',optimizeDeps:{noDiscovery:true}})
after(()=>server.close())
const {Auth,AuthFields}=await server.ssrLoadModule('/src/Auth.tsx')
const {Context}=await server.ssrLoadModule('/src/api.ts')

test('login, registration and reset inputs expose distinct, semantic names and autofill hints',()=>{
  const render=(mode:string,resetUsername?:string)=>renderToStaticMarkup(h(AuthFields,{mode,resetUsername}))
  const inputs=(mode:string)=>render(mode).match(/<input [^>]*>/g)!
  assert.match(inputs('login')[0],/id="login-username"/)
  assert.match(inputs('login')[0],/autoComplete="username webauthn"/i)
  assert.match(inputs('login')[1],/id="login-password"/)
  assert.match(inputs('forgot')[0],/autoComplete="username"/i)
  for (const mode of ['reset','register']){
    const passwords=inputs(mode).filter(tag=>tag.includes('type="password"'))
    assert.equal(passwords.length,2)
    for(const tag of passwords)assert.match(tag,/autocomplete="new-password"/i)
    assert.notEqual(passwords[0].match(/ id="([^"]+)"/)?.[1],passwords[1].match(/ id="([^"]+)"/)?.[1])
  }
  assert.doesNotMatch(render('reset'),/autocomplete="username"/i)
  assert.match(render('reset','KnownMember'),/value="KnownMember"/)
})
function temporary(t:TestContext,key:string,value:unknown){
 const prev=Object.getOwnPropertyDescriptor(globalThis,key)
 Object.defineProperty(globalThis,key,{value,configurable:true})
 t.after(()=>{if(prev)Object.defineProperty(globalThis,key,prev);else Reflect.deleteProperty(globalThis,key)})
}
function name(el:Host){return Reflect.get(el,'name')||el.attrs.get('name')}
async function mount(t:TestContext,supported=true){
  t.after(async()=>{await act(()=>root.unmount())})
  const {doc,body}=setupHost(t)
  const box=body.appendChild(doc.createElement('div'))
  const calls:{path:string;data:Record<string,unknown>}[]=[]
  const gets:CredentialRequestOptions[]=[]
  class Credential {
    static async isConditionalMediationAvailable(){return supported}
    static parseRequestOptionsFromJSON(data:object){return data}
    toJSON(){return {id:'chosen'}}
  }
  let select!:(value:Credential)=>void
  const selection=new Promise<Credential>(resolve=>{select=resolve})
  Object.assign(window,{isSecureContext:true})
  temporary(t,'PublicKeyCredential',Credential)
  temporary(t,'location',{pathname:'/',hash:'',search:''})
  temporary(t,'navigator',{credentials:{get(opts:CredentialRequestOptions){
    gets.push(opts)
    return opts.mediation==='conditional'?selection:new Credential()
  }}})
  temporary(t,'FormData',class extends FormData{
    constructor(form:Host){
      super()
      for(const el of form.all('input'))if(name(el)&&name(el)!=='remember')this.append(name(el),el.value)
    }
  })
  const create=doc.createElement.bind(doc)
  doc.createElement=(tag:string)=>{
    const el=create(tag)
    if(tag==='form')Object.assign(el,{elements:{namedItem:(key:string)=>el.all('input').find(x=>name(x)===key)}})
    if(tag==='button')Object.defineProperty(el,'form',{get:()=>el.closest('form')})
    return el
  }
  t.mock.method(globalThis,'fetch',async (url:string,init:RequestInit)=>{
    const path=url.replace('/api/v1/auth/','')
    const data=JSON.parse(String(init.body))
    calls.push({path,data})
    if(path==='verify/start')return Response.json({stage:'passed',ticket:'check',passkey:data.conditional?{publicKey:{challenge:'first'}}:undefined})
    if(path==='passkey/start')return Response.json({ticket:'manual',options:{publicKey:{challenge:'second'}}})
    if(path==='login'||path==='passkey/finish')return Response.json({status:'second',ticket:'next',otp:true})
    throw Error(path)
  })
  const value={session:{setup_required:false,mail:true,user:null,hint:null},broadcast(){},toast(){}}
  const root=createRoot(box as unknown as HTMLElement)
  await act(async()=>root.render(h(Context.Provider,{value},h(Auth))))
  const choose=()=>act(async()=>{select(new Credential())})
  return {box,calls,gets,choose}
}
test('conditional suggestions stay non-blocking and use the checkbox at selection time',async t=>{
  const {box,calls,gets,choose}=await mount(t)
  assert.deepEqual(calls.map(x=>x.path),['verify/start'])
  assert.equal(gets[0]?.mediation,'conditional')
  assert.equal(box.all('button').some(el=>el.disabled),false)
  Object.assign(box.all('input').find(e=>name(e)==='remember')!,{checked:true})
  await choose()
  assert.deepEqual(calls[1],{path:'passkey/finish',data:{human_ticket:'check',remember:true,credential:{id:'chosen'}}})
  assert.ok(box.all('input').some(e=>name(e)==='otp'))
})
test('normal submit cancels a pending suggestion and ignores a late response',async t=>{
  const {box,calls,gets,choose}=await mount(t)
  await act(async()=>box.all('form')[0].fire('submit'))
  assert.equal(gets[0]?.signal?.aborted,true)
  await choose()
  assert.deepEqual(calls.map(x=>x.path),['verify/start','login'])
  assert.equal(calls[1].data.human_ticket,'check')
})
test('explicit passkey button cancels suggestions and keeps its own fresh challenge',async t=>{
  const {box,calls,gets,choose}=await mount(t)
  const button=box.all('button').find(el=>el.attrs.get('class')==='secondary')!
  await act(async()=>button.fire('click'))
  await choose()
  assert.equal(gets[0]?.signal?.aborted,true)
  assert.equal(gets[1]?.mediation,undefined)
  assert.deepEqual(calls.map(x=>x.path),['verify/start','passkey/start','passkey/finish'])
  assert.equal(calls[2].data.ticket,'manual')
})
test('without conditional mediation password login remains available',async t=>{
  const {box,calls,gets}=await mount(t,false)
  assert.equal(gets.length,0)
  await act(async()=>box.all('form')[0].fire('submit'))
  assert.deepEqual(calls.map(x=>x.path),['verify/start','login'])
})
