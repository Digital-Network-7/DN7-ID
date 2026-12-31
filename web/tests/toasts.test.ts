import {after,test,type TestContext} from 'node:test'
import assert from 'node:assert/strict'
import {act,createElement as h,type ReactNode} from 'react'
import {createRoot} from 'react-dom/client'
import {createServer} from 'vite'
import {Host,setupHost} from './host.ts'

const server=await createServer({server:{middlewareMode:true,hmr:false,ws:false,watch:null},appType:'custom',optimizeDeps:{noDiscovery:true}})
after(()=>server.close())
const {ToastProvider,useToasts}=await server.ssrLoadModule('/src/Toasts.tsx')
const {Clip,Dialog}=await server.ssrLoadModule('/src/ui.tsx')
const {api,useAction}=await server.ssrLoadModule('/src/api.ts')

function mounted(t:TestContext){
  t.after(async()=>{await act(()=>root.unmount())})
  const {doc,body}=setupHost(t)
  Object.assign(doc,{getElementById:()=>body})
  const root=createRoot(body as unknown as HTMLElement)
  t.mock.timers.enable({apis:['Date','setTimeout']})
  const tick=async(ms:number)=>act(()=>{t.mock.timers.tick(ms)})
  let feedback!:ReturnType<typeof useToasts>
  function ReadContext(){feedback=useToasts();return null}
  const render=async(content?:ReactNode)=>act(()=>root.render(h(ToastProvider,null,h(ReadContext),content)))
  const messages=(el=body)=>el.all('div').filter(node=>node.attrs.get('class')==='toast')
  const texts=()=>messages().map(node=>node.all('span')[0].text)
  return {body,tick,render,messages,texts,get toast(){return feedback.toast}}
}

test('each tone expires independently, identical messages refresh, and at most three are shown',async t=>{
  const view=mounted(t)
  await view.render()
  await act(()=>{view.toast('saved');view.toast('sent','info');view.toast('failed','error')})
  assert.equal(view.messages().length,3)
  await view.tick(2499)
  assert.equal(view.messages().length,3)
  await view.tick(1)
  assert.deepEqual(view.texts().sort(),['failed','sent'])
  await view.tick(500)
  assert.deepEqual(view.texts(),['failed'])
  await act(()=>{view.toast('warning','warning')})
  await view.tick(2000)
  assert.deepEqual(view.texts(),['warning'])
  await view.tick(3000)
  assert.deepEqual(view.texts(),[])
  await act(()=>{view.toast('one');view.toast('two');view.toast('three');view.toast('four')})
  assert.deepEqual(view.texts().sort(),['four','three','two'])
  await view.tick(2000)
  await act(()=>{view.toast('two')})
  assert.equal(view.messages().length,3)
  await view.tick(500)
  assert.deepEqual(view.texts(),['two'])
  await view.tick(2000)
  assert.deepEqual(view.texts(),[])
})

test('an action survives navigation and overflow and follows the topmost native modal',async t=>{
  const view=mounted(t)
  Object.assign(Host.prototype,{showModal(this:Host){this.setAttribute('open','')},close(this:Host){this.removeAttribute('open')}})
  t.after(()=>{for(const key of ['showModal','close'])Reflect.deleteProperty(Host.prototype,key)})
  await view.render()
  let calls=0
  let dismiss!:()=>void
  await act(()=>{
    dismiss=view.toast('expired','warning',{label:'Sign in',run:()=>{calls++}})
    view.toast('one');view.toast('two');view.toast('three')
  })
  assert.deepEqual(view.texts().sort(),['expired','three','two'])
  const modal=(key:string)=>h(Dialog,{key,title:key,close:()=>{}},key)
  await view.tick(2000)
  Object.assign(view.body,{inert:true})
  await view.render([modal('first'),modal('last')])
  const [first,last]=view.body.all('dialog')
  assert.equal(last.attrs.has('open'),false)
  Object.assign(view.body,{inert:false})
  await act(()=>view.body.fire('dn7-ready'))
  assert.equal(last.attrs.has('open'),true)
  assert.equal(view.messages(first).length,0)
  assert.equal(view.messages(last).length,3)
  await view.tick(500)
  assert.deepEqual(view.texts(),['expired'])
  const [action]=view.messages(last)[0].all('button')
  assert.equal(action.text,'Sign in')
  await act(()=>{action.fire('click')})
  assert.equal(calls,1)
  await view.render([modal('first')])
  assert.equal(view.messages(first).length,1)
  await view.render(h('main',null,'next page'))
  await view.tick(60000)
  assert.deepEqual(view.texts(),['expired'])
  await act(()=>dismiss())
  assert.deepEqual(view.texts(),[])
})

test('copy feedback works on public pages without a session and never exposes the copied value',async t=>{
  const view=mounted(t)
  const previous=Object.getOwnPropertyDescriptor(globalThis,'navigator')
  const writeText=t.mock.fn(async()=>{})
  Object.defineProperty(globalThis,'navigator',{configurable:true,value:{clipboard:{writeText}}})
  t.after(()=>{
    if(previous)Object.defineProperty(globalThis,'navigator',previous)
    else Reflect.deleteProperty(globalThis,'navigator')
  })
  await view.render(h(Clip,{text:'sample',subject:'编号'}))
  const [button]=view.body.all('button')
  await act(async()=>{button.fire('click')})
  assert.equal(writeText.mock.callCount(),1)
  assert.deepEqual(view.texts(),['已复制'])
  assert.equal(button.attrs.get('aria-label'),'复制编号')
  await view.tick(2500)
  Object.defineProperty(globalThis,'navigator',{configurable:true,value:{}})
  await act(async()=>{button.fire('click')})
  assert.deepEqual(view.texts(),['无法复制，请手动复制。'])
  assert.equal(view.messages()[0].attrs.get('data-kind'),'error')
})

test('actions route network and service errors to the stack, leaving validation and load retries inline',async t=>{
  const view=mounted(t)
  let task!:ReturnType<typeof useAction>
  function Action({loading=false}){task=useAction({loading});return null}
  await view.render(h(Action))
  let reply:Response|undefined
  t.mock.method(globalThis,'fetch',async()=>{
    if(!reply)throw new TypeError('offline')
    return reply
  })
  const run=async()=>act(()=>task.run(()=>api('auth/login',{})))
  await run()
  assert.equal(task.error,'')
  assert.deepEqual(view.texts(),['无法连接到身份服务，请检查网络后重试'])
  await view.tick(5000)
  reply=Response.json({error:'unavailable',message:'unavailable'},{status:503})
  await run()
  assert.equal(task.error,'')
  assert.deepEqual(view.texts(),['unavailable'])
  assert.equal(view.messages()[0].attrs.get('data-kind'),'error')
  assert.equal(view.messages()[0].parentNode?.attrs.get('role'),'alert')
  await view.tick(5000)
  reply=new Response('not JSON')
  await run()
  assert.deepEqual(view.texts(),['服务暂时不可用，请稍后重试'])
  await view.tick(5000)
  reply=new Response(null,{status:413})
  await run()
  assert.equal(task.error,'文件过大')
  assert.deepEqual(view.texts(),[])
  reply=Response.json({error:'invalid_credentials',reason:'invalid_credentials'},{status:401})
  await run()
  assert.match(task.error,/登录信息不正确/)
  assert.deepEqual(view.texts(),[])
  let expired=0
  window.addEventListener('session-expired',()=>expired++)
  reply=Response.json({error:'login_required'},{status:401})
  await run()
  assert.equal(expired,1)
  assert.equal(task.error,'')
  assert.deepEqual(view.texts(),[])
  await view.render(h(Action,{loading:true}))
  reply=undefined
  await run()
  assert.match(task.error,/检查网络/)
  assert.deepEqual(view.texts(),[])
})
test('changing modal hosts preserves the same toast node, draft, scroll and focus with only one modal open',async t=>{
  const view=mounted(t)
  let opened=0,peak=0
  Object.assign(Host.prototype,{
    showModal(this:Host){this.setAttribute('open','');peak=Math.max(peak,++opened);this.focus()},
    close(this:Host){if(this.attrs.has('open'))opened--;this.removeAttribute('open')}
  })
  t.after(()=>{for(const key of ['showModal','close'])Reflect.deleteProperty(Host.prototype,key)})
  const modal=(key:string)=>h(Dialog,{key,title:key,close:()=>{}},h('input'))
  await view.render()
  await act(()=>{view.toast('saved')})
  const [notice]=view.messages()
  await view.tick(1800)
  await view.render([modal('edit')])
  const [first]=view.body.all('dialog')
  const [field]=first.all('input')
  field.value='draft'
  field.focus()
  first.scrollTop=77
  assert.ok(view.messages(first)[0]===notice,'moving feedback must not mount it a second time')
  await view.render([modal('edit'),modal('verify')])
  const second=view.body.all('dialog')[1]
  assert.equal(peak,1)
  assert.equal(first.attrs.has('open'),false)
  assert.ok(view.messages(second)[0]===notice)
  await view.render([modal('edit')])
  assert.equal(opened,1)
  assert.equal(field.value,'draft')
  assert.ok(document.activeElement===field as unknown as Element)
  assert.equal(first.scrollTop,77)
  await view.render()
  assert.equal(opened,0)
  assert.ok(view.messages()[0]===notice)
  await view.tick(700)
  assert.equal(view.messages().length,0)
})

test('nested content stays outside the suspended parent and restores its draft on cancel',async t=>{
  const view=mounted(t)
  Object.assign(Host.prototype,{showModal(this:Host){this.setAttribute('open','')},close(this:Host){this.removeAttribute('open')}})
  t.after(()=>{for(const key of ['showModal','close'])Reflect.deleteProperty(Host.prototype,key)})
  const modal=(nested:boolean)=>h(Dialog,{title:'profile',close:()=>{}},h('input'),nested&&h(Dialog,{title:'verify',close:()=>{}},'verify'))
  await view.render(modal(false))
  const [first]=view.body.all('dialog')
  const [field]=first.all('input')
  field.value='draft'
  await view.render(modal(true))
  assert.equal(first.attrs.has('open'),false)
  const child=view.body.all('dialog').find(d=>d!==first)!
  assert.ok(!first.contains(child),'a suspended parent must not hide a nested dialog')
  assert.equal(child.attrs.has('open'),true)
  await view.render(modal(false))
  assert.equal(field.value,'draft')
  assert.equal(first.attrs.has('open'),true)
})
