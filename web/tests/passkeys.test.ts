import {after,test,type TestContext} from 'node:test'
import assert from 'node:assert/strict'
import {act,createElement as h} from 'react'
import {createRoot} from 'react-dom/client'
import {createServer} from 'vite'
import {type Host,setupHost} from './host.ts'

const server=await createServer({server:{middlewareMode:true,hmr:false,ws:false,watch:null},appType:'custom',optimizeDeps:{noDiscovery:true}})
after(()=>server.close())
const {Context}=await server.ssrLoadModule('/src/api.ts')
const {Passkeys,PasskeyManager}=await server.ssrLoadModule('/src/Passkeys.tsx')

const first={id:'one',label:'Apple Password',created_at:'2026-01-01T10:30:00Z',last_used_at:null,skip_second:false,current:false,current_skipped:false}
const second={...first,id:'two',label:'USB key',last_used_at:'2026-12-24T08:00:00Z',skip_second:true,current:true,current_skipped:true}
function text(el:Host):string{return el.textContent+el.children.map(text).join('')}
function button(box:Host,title:string,index=0){
  const node=box.all('button').filter(el=>text(el)===title||el.attrs.get('aria-label')===title)[index]
  assert.ok(node,title)
  return node
}
function click(el:Host){return act(async()=>el.fire('click'))}
function replaceGlobal(t:TestContext,name:string,value:unknown){
  const previous=Object.getOwnPropertyDescriptor(globalThis,name)
  Object.defineProperty(globalThis,name,{configurable:true,value})
  t.after(()=>{if(previous)Object.defineProperty(globalThis,name,previous);else Reflect.deleteProperty(globalThis,name)})
}

async function mount(t:TestContext,manager=true,passkeys=2,totp_enabled=true,role?:'system_admin'|'operator'){
  t.after(async()=>{await act(()=>root.unmount())})
  const {doc,body}=setupHost(t)
  const create=doc.createElement.bind(doc)
  Object.assign(doc,{getElementById:()=>null,createElement:(tag:string)=>{
    const el=create(tag)
    if(tag==='dialog')Object.assign(el,{showModal(){},close(){}})
    return el
  }})
  const box=body.appendChild(doc.createElement('div'))
  const root=createRoot(box as unknown as HTMLElement)
  const events:string[]=[]
  const posts:unknown[]=[]
  const errors:string[]=[]
  const options={signedOut:false,attachment:'platform',required:true,nativeCancel:false}
  Object.assign(window,{isSecureContext:true})
  replaceGlobal(t,'FormData',class extends FormData{
    constructor(form:Host){
      super()
      for(const input of form.all('input'))this.append(Reflect.get(input,'name')||input.attrs.get('name'),input.value)
    }
  })
  replaceGlobal(t,'location',{replace:(href:string)=>events.push(href)})
  class Credential{
    static parseCreationOptionsFromJSON(value:unknown){return value}
    toJSON(){return {id:'device-key',authenticatorAttachment:options.attachment}}
  }
  replaceGlobal(t,'PublicKeyCredential',Credential)
  replaceGlobal(t,'navigator',{platform:'MacIntel',maxTouchPoints:0,credentials:{
    create:async()=>{
      events.push('create')
      if(options.nativeCancel)throw new DOMException('Private device error','NotAllowedError')
      return new Credential()
    }
  }})
  t.mock.method(Date,'now',()=>Date.parse('2026-12-24T10:10:00Z'))
  t.mock.method(globalThis,'fetch',async(path:string,init:RequestInit)=>{
    const name=path.replace('/api/v1/account/','')
    if(name==='verify/start'){
      const {action,target}=JSON.parse(String(init.body))
      events.push([action,target].filter(Boolean).join(':'))
      return Response.json({required:options.required,methods:['otp']})
    }
    if(name==='verify/finish'){
      events.push('verified')
      return Response.json({verification:'test-proof'})
    }
    events.push(name)
    if(init.body)posts.push(JSON.parse(String(init.body)))
    if(name==='passkeys')return Response.json({items:Array.from({length:passkeys},(_,i)=>
      i===0?first:i===1?second:{...first,id:String(i)})})
    if(name==='passkeys/start')return Response.json({ticket:'registration',options:{publicKey:{}}})
    if(name==='passkeys/finish')return Response.json({id:'saved-id'})
    return Response.json({signed_out:options.signedOut})
  })
  const user={totp_enabled,passkeys,system_admin:role==='system_admin',operator:role==='operator'}
  const value={session:{user},toast:(message:string,kind?:string)=>{if(kind==='error')errors.push(message)},broadcast:(s:string)=>events.push(s),refresh:async()=>{events.push('refresh')}}
  await act(async()=>root.render(h(Context.Provider,{value},h(manager?PasskeyManager:Passkeys,{user}))))
  const more=(index=0)=>click(button(box,'更多操作',index))
  const toggle=()=>click(box.all('input')[0])
  async function verify(cancel=false){
    const dialog=box.all('dialog').at(-1)!
    assert.match(text(dialog),/确认是你本人/)
    if(cancel)return click(button(dialog,'关闭'))
    dialog.all('input')[0].value='123456'
    await act(()=>dialog.all('form')[0].fire('submit'))
  }
  return {box,events,posts,options,more,toggle,verify,errors}
}

test('security exposes one management link and no inline list request even at the ten-key limit',async t=>{
  const {box,events}=await mount(t,false,10)
  assert.match(text(box),/通行密钥.*已添加 10 把通行密钥.*管理/)
  assert.equal(box.all('a')[0].attrs.get('href'),'/account/security/passkeys')
  assert.equal(box.all('input').length,0)
  assert.deepEqual(events,[])
})

test('manager shows relative usage and only the current sign-in, with exact dates and named controls in details',async t=>{
  const {box,more}=await mount(t)
  assert.equal(box.all('a')[0].attrs.get('href'),'/account/security')
  assert.match(text(box),/通行密钥登录与勾选「记住我」的登录有效期相同/)
  assert.match(text(box),/Apple Password.*尚未使用.*不跳过二次验证.*USB key.*当前登录.*最近使用.*2小时前.*可跳过二次验证/)
  assert.doesNotMatch(text(box),/当前设备|添加于|2026|同步|重命名|移除/)
  assert.equal(box.all('input').length,0)
  for(const [i,item] of [first,second].entries()){
    const trigger=button(box,'更多操作',i)
    assert.ok(box.all('strong').some(el=>el.attrs.get('id')===trigger.attrs.get('aria-describedby')&&text(el)===item.label))
    await more(i)
    const details=box.all('dialog')[0]
    assert.deepEqual(details.all('time').map(el=>el.attrs.get('dateTime')??el.attrs.get('datetime')),[item.created_at,item.last_used_at].filter(Boolean))
    const control=details.all('input')[0]
    assert.equal(control.attrs.get('role'),'switch')
    assert.equal(control.disabled,false)
    assert.equal(Reflect.get(control,'checked'),item.skip_second)
    const ids=control.attrs.get('aria-labelledby')?.split(' ')??[]
    assert.ok(details.all('strong').some(el=>ids.includes(el.attrs.get('id')??'')&&text(el)===item.label))
    const hint=details.all('small').find(el=>el.attrs.get('id')===control.attrs.get('aria-describedby')&&el.attrs.has('id'))
    assert.ok(hint)
    assert.match(text(hint),/同步.*异常登录/)
    await click(button(details,'关闭'))
  }
})

for(const role of ['system_admin','operator'] as const){
  test(role+' cannot enable a passkey exemption even when a stale flag is returned',async t=>{
    const {box,more}=await mount(t,true,2,true,role)
    assert.doesNotMatch(text(box),/可跳过二次验证/)
    await more(1)
    const details=box.all('dialog')[0]
    assert.match(text(details),/管理员登录时必须完成二次验证/)
    assert.equal(details.all('input').length,0)
    assert.ok(button(details,'重命名'))
    assert.ok(button(details,'移除'))
  })
}

test('cannot opt in to skipping a code before setting up an authenticator',async t=>{
  const {box,more}=await mount(t,true,1,false)
  await more()
  assert.equal(box.all('input')[0].disabled,true)
  assert.match(text(box),/请先设置验证器/)
})

test('adding first verifies, creates and saves a named key before offering a cancellable rename',async t=>{
  const {box,events,posts,verify}=await mount(t,false,0)
  assert.equal(box.all('input').length,0)
  await click(box.all('button')[0])
  assert.deepEqual(events,['passkey_add'])
  await verify()
  assert.deepEqual(events.slice(0,5),['passkey_add','verified','passkeys/start','create','passkeys/finish'])
  assert.deepEqual(posts,[{verification:'test-proof'},{ticket:'registration',credential:{id:'device-key',authenticatorAttachment:'platform'},label:'Mac 上的通行密钥'}])
  assert.equal(box.all('input').length,1)
  assert.equal(box.all('input')[0].value,'Mac 上的通行密钥')
  await click(button(box,'取消'))
  assert.equal(box.all('dialog').length,0)
  assert.equal(posts.length,2)
  assert.ok(events.includes('refresh'))
})

test('cancelled step-up stops creation, and external authenticators never inherit the host platform name',async t=>{
  const {box,events,posts,options,verify}=await mount(t,true,0)
  await click(button(box,'添加通行密钥'))
  await verify(true)
  assert.deepEqual(events,['passkeys','passkey_add'])
  options.required=false
  options.attachment='cross-platform'
  await click(button(box,'添加通行密钥'))
  assert.equal(box.all('input')[0].value,'默认通行密钥')
  assert.deepEqual(posts[0],{})
  box.all('input')[0].value='  USB  '
  await act(async()=>box.all('form')[0].fire('submit'))
  assert.deepEqual(posts[2],{id:'saved-id',label:'USB'})
  assert.equal(events.filter(e=>e.startsWith('passkey_')).length,2)
})

test('enabling requires confirmation and key-bound verification while disabling only confirms affected sign-ins',async t=>{
  const {box,events,posts,more,toggle,options,verify}=await mount(t)
  await more()
  await toggle()
  assert.match(text(box),/使用此通行密钥登录时，无需再次输入动态验证码。此设置适用于同步后的同一把通行密钥。异常登录仍需额外验证。/)
  assert.deepEqual(events,['passkeys'])
  await click(button(box,'确认开启'))
  assert.equal(events[1],'passkey_enable:one')
  await verify()
  assert.deepEqual(posts,[{id:'one',skip_second:true,verification:'test-proof'}])
  await more(1)
  await toggle()
  assert.match(text(box),/将退出使用这把密钥免二次验证登录的会话。.*当前会话也将退出。/)
  assert.equal(box.all('input').length,0)
  options.signedOut=true
  await click(button(box,'确认关闭'))
  assert.deepEqual(posts[1],{id:'two',skip_second:false})
  assert.deepEqual(events.slice(-3),['passkeys/update','logout','/'])
})

test('removal warns about affected sessions, uses only the selected key proof and respects cancellation',async t=>{
  const {box,events,posts,more,verify}=await mount(t)
  await more(1)
  await click(button(box,'移除'))
  assert.match(text(box),/将退出使用这把密钥登录的会话。.*当前会话也将退出。/)
  await click(button(box,'确认移除'))
  await verify(true)
  assert.deepEqual(events,['passkeys','passkey_remove:two'])
  assert.deepEqual(posts,[])
  await click(button(box,'确认移除'))
  await verify()
  assert.deepEqual(posts,[{id:'two',verification:'test-proof'}])
  assert.ok(events.includes('passkeys/remove'))
})

test('renaming an existing key never sends an empty label, other settings or credentials',async t=>{
  const {box,events,posts,more}=await mount(t)
  await more()
  await click(button(box,'重命名'))
  const [field]=box.all('input')
  assert.equal(box.all('input').length,1)
  assert.equal(field.value,first.label)
  const pattern=new RegExp(field.attrs.get('pattern')!,'v')
  assert.ok(!pattern.test('  ')&&pattern.test('钥匙'))
  field.value='  '
  await act(()=>box.all('form')[0].fire('submit'))
  assert.deepEqual(posts,[])
  field.value='  钥匙  '
  await act(()=>box.all('form')[0].fire('submit'))
  assert.deepEqual(posts,[{id:first.id,label:'钥匙'}])
  assert.deepEqual(events.slice(0,2),['passkeys','passkeys/update'])
})

test('native cancellation never finishes registration and does not expose platform error messages',async t=>{
  const {box,events,errors,options}=await mount(t,false,0)
  options.required=false
  options.nativeCancel=true
  await click(box.all('button')[0])
  assert.deepEqual(events,['passkey_add','passkeys/start','create'])
  assert.equal(box.all('dialog').length,0)
  assert.equal(errors.length,1)
  assert.match(errors[0],/未完成通行密钥添加/)
  assert.doesNotMatch(errors[0],/Private device error/)
})

test('ten keys disables adding but preserves access to each key',async t=>{
  const {box}=await mount(t,true,10)
  assert.ok(button(box,'已达 10 把上限').disabled)
  assert.equal(button(box,'更多操作',9).disabled,false)
})

test('session expiry stays with the shared sign-in prompt',async t=>{
  const {box,errors}=await mount(t,false,0)
  let expired=false
  window.addEventListener('session-expired',()=>{expired=true})
  t.mock.method(globalThis,'fetch',async()=>Response.json({error:'login_required'},{status:401}))
  await click(box.all('button')[0])
  assert.ok(expired)
  assert.deepEqual(errors,[])
})
