import {after,test,type TestContext} from 'node:test'
import assert from 'node:assert/strict'
import {act,createElement as h} from 'react'
import {createRoot} from 'react-dom/client'
import {createServer} from 'vite'
import {setupHost,type Host} from './host.ts'

const server=await createServer({server:{middlewareMode:true,hmr:false,ws:false,watch:null},appType:'custom',optimizeDeps:{noDiscovery:true}})
after(()=>server.close())
const {Context}=await server.ssrLoadModule('/src/api.ts')
const {default:Account}=await server.ssrLoadModule('/src/Account.tsx')
const {ToastProvider}=await server.ssrLoadModule('/src/Toasts.tsx')

function text(el:Host):string{return el.textContent+el.children.map(text).join('')}
function name(input:Host){return Reflect.get(input,'name')||input.attrs.get('name')}
function field(box:Host,key:string){
  const input=box.all('input').find(el=>name(el)===key)
  assert.ok(input,key)
  return input
}
async function click(box:Host,label:string){
  const button=box.all('button').find(el=>text(el).includes(label)||el.attrs.get('aria-label')===label)
  assert.ok(button,label)
  await act(async()=>button.fire('click'))
}
async function submit(box:Host,fields:Record<string,string>={}){
  const form=box.all('form').at(-1)!
  for(const [key,value] of Object.entries(fields))field(form,key).value=value
  await act(async()=>form.fire('submit'))
}

async function account(t:TestContext,methods:string[],section='security'){
  t.after(async()=>{await act(()=>root.unmount())})
  const {body,doc}=setupHost(t)
  const create=doc.createElement.bind(doc)
  Object.assign(doc,{getElementById:()=>null,createElement:(tag:string)=>{
    const element=create(tag)
    if(tag==='dialog')Object.assign(element,{showModal(){},close(){}})
    return element
  }})
  const original=globalThis.FormData
  Object.assign(globalThis,{FormData:class extends original{
    constructor(form:Host){
      super()
      for(const input of form.all('input'))if(name(input))this.append(name(input),input.value)
    }
  }})
  t.after(()=>{globalThis.FormData=original})
  const calls:[string,object][]=[]
  const replies:Record<string,()=>Response|Promise<Response>>={
    'verify/start':()=>Response.json({required:!!methods.length,methods}),
    'verify/passkey':()=>Response.json({ticket:'challenge-ticket',options:{publicKey:{}}}),
    'verify/finish':()=>Response.json({verification:'operation-token',extra:'ignored'}),
    'email/start':()=>Response.json({ticket:'mail-ticket',old_required:true}),
    'totp/start':()=>Response.json({ticket:'setup-ticket',secret:'setup'}),
    codes:()=>Response.json({codes:['one','two']})
  }
  t.mock.method(globalThis,'fetch',async(url:string,init:RequestInit)=>{
    if(init.method==='GET')return Response.json({remaining:3,items:[]})
    const path=url.replace('/api/v1/account/','')
    calls.push([path,JSON.parse(String(init.body))])
    return replies[path]?.()??Response.json({})
  })
  const user={id:10123,username:'demo',email:'old@example.org',passkeys:0,totp_enabled:true}
  const toast=t.mock.fn()
  const value={session:{user,mail:true},broadcast(){},toast,refresh:async()=>{}}
  const box=body.appendChild(doc.createElement('div'))
  const root=createRoot(box as unknown as HTMLElement)
  await act(async()=>root.render(h(ToastProvider,null,h(Context.Provider,{value},h(Account,{user,section})))))
  return {box,calls,replies,toast}
}

test('cancel keeps the original form and a retry sends only the returned proof with the chosen username',async t=>{
  const {box,calls,replies}=await account(t,['password_otp'])
  await click(box,'用户名')
  assert.deepEqual(box.all('input').map(name),['username'])
  const username='New_Name'
  const target={action:'username',target:username}
  await submit(box,{username})
  const dialog=box.all('dialog').at(-1)!
  assert.match(text(dialog),/确认是你本人/)
  assert.doesNotMatch(text(dialog),/使用其他方式/)
  await click(dialog,'关闭')
  assert.equal(field(box,'username').value,username)
  assert.deepEqual(calls,[['verify/start',target]])
  await submit(box)
  const success=replies['verify/finish']
  replies['verify/finish']=()=>Response.json({error:'invalid_credentials',reason:'current_password_incorrect',message:'请检查当前密码后重试。'},{status:401})
  const credentials={password:'test-only',otp:'123456'}
  await submit(box,credentials)
  assert.match(text(box.all('dialog').at(-1)!),/当前密码.*请检查当前密码后重试。.*动态验证码/)
  replies['verify/finish']=()=>Response.json({error:'invalid_credentials',reason:'otp_incorrect',message:'动态验证码不正确，请输入验证器中当前显示的验证码。'},{status:401})
  await submit(box,credentials)
  assert.match(text(box.all('dialog').at(-1)!),/动态验证码.*动态验证码不正确/)
  assert.doesNotMatch(text(box),/请检查当前密码后重试。/)
  assert.equal(field(box,'username').value,username)
  replies['verify/finish']=success
  await submit(box,credentials)
  assert.deepEqual(calls.slice(1),[
    ['verify/start',target],
    ['verify/finish',{...target,method:'password_otp',...credentials}],
    ['verify/finish',{...target,method:'password_otp',...credentials}],
    ['verify/finish',{...target,method:'password_otp',...credentials}],
    ['username',{username,verification:'operation-token'}]
  ])
  assert.equal(box.all('dialog').length,0)
})

test('switching methods discards unrelated credentials, and both email codes stay separate',async t=>{
  const {box,calls,toast}=await account(t,['password','otp'])
  const email='New@example.org'
  const target={action:'email',target:email}
  await click(box,'绑定邮箱')
  await submit(box,{email})
  field(box,'password').value='discard'
  await click(box,'使用其他方式')
  await click(box,'动态验证码')
  assert.deepEqual(box.all('input').map(name),['email','otp'])
  await submit(box,{otp:'123456'})
  assert.deepEqual(toast.mock.calls[0]?.arguments,['验证码已加入发送队列','info'])
  assert.match(text(box),/10 分钟内有效/)
  assert.deepEqual(box.all('input').map(name),['old_code'])
  await submit(box,{old_code:'012345'})
  assert.equal(calls.length,3)
  assert.deepEqual(box.all('input').map(name),['code'])
  assert.equal(field(box,'code').value,'')
  await click(box,'上一步')
  assert.equal(field(box,'old_code').value,'')
  await submit(box,{old_code:'654321'})
  await submit(box,{code:'123123'})
  assert.deepEqual(calls,[
    ['verify/start',target],
    ['verify/finish',{...target,method:'otp',otp:'123456'}],
    ['email/start',{email,verification:'operation-token'}],
    ['email/finish',{ticket:'mail-ticket',old_code:'654321',code:'123123'}]
  ])
})

test('password changes check both new fields before verification and keep the current password out of the change request',async t=>{
  const {box,calls,replies}=await account(t,['password'])
  // An expected destination failure keeps the caller on the form instead of navigating away.
  replies.password=()=>Response.json({error:'invalid',message:'请检查必填项或字段长度'},{status:400})
  await click(box,'登录密码')
  assert.equal(box.all('input').find(el=>!name(el))?.value,'demo')
  await submit(box,{new_password:'abc',confirm:'abc'})
  assert.match(text(box),/密码需为 6 至 128 个字符/)
  assert.deepEqual(calls,[])
  const new_password='example-new'
  await submit(box,{new_password,confirm:'different'})
  assert.match(text(box),/两次输入的密码不一致/)
  assert.deepEqual(calls,[])
  await submit(box,{confirm:new_password})
  await submit(box,{password:'example-current'})
  assert.deepEqual(calls,[
    ['verify/start',{action:'password'}],
    ['verify/finish',{action:'password',method:'password',password:'example-current'}],
    ['password',{new_password,confirm:new_password,verification:'operation-token'}]
  ])
  assert.equal(field(box,'new_password').value,new_password)
})

test('an unsupported passkey falls back to a method offered by the service before removing TOTP',async t=>{
  const {box,calls}=await account(t,['passkey','password_otp'])
  await click(box,'移除验证器')
  await submit(box)
  assert.deepEqual(box.all('input').map(name).filter(Boolean),['password','otp'])
  const hint=box.all('input').find(node=>!name(node))
  assert.equal(hint?.value,'demo')
  assert.doesNotMatch(text(box),/使用其他方式/)
  const credentials={password:'example-current',otp:'123456'}
  await submit(box,credentials)
  assert.deepEqual(calls,[
    ['verify/start',{action:'totp_remove'}],
    ['verify/finish',{action:'totp_remove',method:'password_otp',...credentials}],
    ['factors/remove',{id:'totp',verification:'operation-token'}]
  ])
})

test('a waived step continues immediately, preserving the new authenticator code on the setup endpoint',async t=>{
  const {box,calls}=await account(t,[])
  await click(box,'更换验证器')
  await submit(box)
  assert.doesNotMatch(text(box),/确认是你本人/)
  await submit(box,{otp:'012345'})
  assert.deepEqual(calls,[
    ['verify/start',{action:'totp'}],['totp/start',{}],['totp/finish',{ticket:'setup-ticket',otp:'012345'}]
  ])
})

test('recovery codes are delivered after passkey verification, with no assertion data in the business request',async t=>{
  const {box,calls}=await account(t,['passkey','password_otp'])
  class Credential {
    static parseRequestOptionsFromJSON(){return {}}
    toJSON(){return {id:'test-key'}}
  }
  Object.assign(window,{isSecureContext:true})
  Object.assign(globalThis,{PublicKeyCredential:Credential})
  Object.assign(navigator,{credentials:{get:async()=>new Credential()}})
  t.after(()=>{Reflect.deleteProperty(globalThis,'PublicKeyCredential');Reflect.deleteProperty(navigator,'credentials')})
  await click(box,'恢复码')
  await submit(box)
  assert.match(text(box),/使用通行密钥验证/)
  await submit(box)
  const request={action:'codes'}
  assert.deepEqual(calls,[
    ['verify/start',request],['verify/passkey',request],
    ['verify/finish',{...request,method:'passkey',ticket:'challenge-ticket',credential:{id:'test-key'}}],
    ['codes',{verification:'operation-token'}]
  ])
  assert.match(text(box),/保存恢复码/)
})

test('emergency exit is independent of incident cleanup, which needs a separate fresh approval',async t=>{
  const {box,calls,replies}=await account(t,['password'])
  replies.exit=()=>Response.json({error:'stale'},{status:400})
  await click(box,'紧急处理')
  await click(box.all('dialog')[0],'退出全部设备')
  assert.deepEqual(calls,[['exit',{target:'all'}]])
  await click(box,'退出并撤销授权')
  assert.equal(box.all('dialog').length,1)
  await submit(box,{password:'test-only'})
  assert.deepEqual(calls.slice(1),[
    ['verify/start',{action:'compromised'}],
    ['verify/finish',{action:'compromised',method:'password',password:'test-only'}],
    ['exit',{target:'compromised',confirm:true,verification:'operation-token'}]
  ])
})

test('closing during verification prevents late completion from submitting account deletion',async t=>{
  const {box,calls,replies}=await account(t,['password'],'delete')
  assert.ok(box.all('input').some(el=>el.attrs.has('required')||Reflect.get(el,'required')))
  assert.doesNotMatch(text(box),/当前密码/)
  let complete!:(result:Response)=>void
  replies['verify/finish']=()=>new Promise(resolve=>{complete=resolve})
  await submit(box)
  await submit(box,{password:'test-only'})
  await click(box,'关闭')
  await act(async()=>complete(Response.json({verification:'late-proof'})))
  assert.deepEqual(calls,[
    ['verify/start',{action:'delete'}],
    ['verify/finish',{action:'delete',method:'password',password:'test-only'}]
  ])
  assert.equal(box.all('dialog').length,0)
})

test('copying the generated codes gives feedback inside the recovery sheet without repeating the codes',async t=>{
  const {box}=await account(t,[])
  const writeText=t.mock.fn(async(_text:string)=>{})
  Object.assign(navigator,{clipboard:{writeText}})
  t.after(()=>{Reflect.deleteProperty(navigator,'clipboard')})
  await click(box,'恢复码')
  await submit(box)
  const sheet=box.all('dialog')[0]
  const messages=()=>sheet.all('div').filter(el=>el.attrs.get('class')==='toast').map(text)
  await click(sheet,'全部复制')
  assert.deepEqual(writeText.mock.calls[0].arguments,['one\ntwo'])
  assert.deepEqual(messages(),['已复制'])
  writeText.mock.mockImplementation(async()=>{throw new Error('example')})
  await click(sheet,'全部复制')
  assert.ok(messages().includes('复制失败，请手动复制或下载。'))
  assert.doesNotMatch(messages().join(''),/one|two|example/)
})
