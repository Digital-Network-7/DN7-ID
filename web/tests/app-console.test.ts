import {after,test,type TestContext} from 'node:test'
import assert from 'node:assert/strict'
import {act,createElement as h} from 'react'
import {createRoot} from 'react-dom/client'
import {createServer} from 'vite'
import {setupHost,type Host} from './host.ts'

const server=await createServer({server:{middlewareMode:true,hmr:false,ws:false,watch:null},appType:'custom',optimizeDeps:{noDiscovery:true}})
after(()=>server.close())
const {Context}=await server.ssrLoadModule('/src/api.ts')
const {ToastProvider}=await server.ssrLoadModule('/src/Toasts.tsx')
const {default:Applications}=await server.ssrLoadModule('/src/Apps.tsx')
const local=['https://localhost:8443/callback','https://192.168.0.12:8443/login']
const demo={id:'dn7_example',name:'工具',app_type:'internal',service_key:'desk',enabled:true,home:'https://example.org',
  callbacks:['https://example.org/login'],icon:'https://example.org/tool.png',users:8,
  debug:{id:'dn7_developer',enabled:true,callbacks:local,expires_at:'2099-01-01T00:00:00Z'}}
const external={...demo,id:'dn7_forum',app_type:'authorized',policy:'open',required_scopes:[],sector:'forum.example.org',debug:null}
function text(el:Host):string{return el.textContent+el.children.map(text).join('')}
function button(box:Host,label:string){
  const el=box.all('button').find(n=>text(n)===label||n.attrs.get('aria-label')===label)
  assert.ok(el,label)
  return el
}
async function click(box:Host,label:string){await act(async()=>button(box,label).fire('click'))}
async function mount(t:TestContext,app:Record<string,unknown>=demo,delayReveal?:Promise<void>){
  t.after(async()=>{await act(()=>root.unmount())})
  const {body,doc}=setupHost(t)
  const create=doc.createElement.bind(doc)
  Object.assign(doc,{getElementById:()=>null,createElement:(tag:string)=>{
    const el=create(tag)
    if(tag==='dialog')Object.assign(el,{
      showModal(){
        assert.ok(!body.all('dialog').some(item=>item.attrs.has('open')),'only one active dialog')
        el.setAttribute('open','')
      },
      close(){el.removeAttribute('open')}
    })
    return el
  }})
  const calls:[string,Record<string,unknown>][]=[]
  const reads:string[]=[]
  t.mock.method(globalThis,'fetch',async(path:string,init:RequestInit)=>{
    const route=path.replace('/api/v1/admin/','')
    if(init.method==='GET'){
      reads.push(route)
      return Response.json({items:route==='apps'?[app,external]:[]})
    }
    const data=JSON.parse(String(init.body))
    calls.push([route,data])
    if(route==='apps/debug'&&data.action==='reveal'){
      await delayReveal
      return Response.json({id:'dn7_developer',secret:'revealed-on-demand'})
    }
    if(route==='apps/change'&&data.action==='rotate')return Response.json({id:app.id,secret:'production-once'})
    if(route==='apps/preview')return Response.json({preview:'form-ticket'})
    return Response.json({ok:true})
  })
  const box=body.appendChild(create('div'))
  const root=createRoot(box as unknown as HTMLElement)
  await act(async()=>root.render(h(ToastProvider,null,h(Context.Provider,{value:{toast(){}}},h(Applications)))))
  return {box,calls,reads,dialog:()=>body.all('dialog').find(node=>node.attrs.has('open'))!}
}

test('new apps start in the selected tab and never inherit the previous draft',async t=>{
  const {box,dialog}=await mount(t)
  await click(box,'创建应用')
  assert.match(text(dialog()),/全部有效身份组/)
  assert.doesNotMatch(text(dialog()),/准入规则|接入环境/)
  await click(dialog(),'取消')
  await click(box,'授权应用')
  await click(box,'创建应用')
  assert.doesNotMatch(text(dialog()),/全部有效身份组/)
  assert.match(text(dialog()),/准入规则/)
  await click(dialog(),'取消')
  await click(box,'内部应用')
  await click(box,'创建应用')
  assert.match(text(dialog()),/全部有效身份组/)
})

test('an internal edit has no admission step and posts no obsolete or credential metadata',async t=>{
  const {box,dialog,calls,reads}=await mount(t,{...demo,policy:'any',groups:['prior'],environment:'production'})
  await click(box,'编辑')
  const advance=async()=>act(async()=>dialog().all('form')[0].fire('submit'))
  assert.ok(dialog().all('select')[0].disabled)
  await advance()
  assert.doesNotMatch(text(dialog()),/接入环境|允许哪些用户进入/)
  await advance()
  assert.doesNotMatch(text(dialog()),/允许哪些用户进入|新增准入|预计可访问用户|身份组规则/)
  assert.match(text(dialog()),/登录回调地址https:\/\/example.org\/login/)
  await advance()
  assert.deepEqual(reads.filter(k=>k==='groups'),[])
  assert.deepEqual(calls.map(([k])=>k),['apps/preview','apps'])
  for(const [,data] of calls){
    for(const field of ['policy','groups','environment','migration_from','debug','users','previous_until','required_scopes','sector'])assert.ok(!(field in data),field)
    assert.equal(data.enabled,true)
    assert.equal(data.app_type,'internal')
    assert.deepEqual(data.callbacks,demo.callbacks)
  }
  assert.equal(calls[1][1].preview,'form-ticket')
})

test('authorized clients keep their access settings and have no local credentials',async t=>{
  const {box,dialog,calls}=await mount(t)
  await click(box,'授权应用')
  await click(box,'管理凭据')
  assert.doesNotMatch(text(dialog()),/调试/)
  assert.match(text(dialog()),/dn7_forum/)
  assert.equal(dialog().all('button').some(b=>b.attrs.get('role')==='tab'),false)
  await click(dialog(),'关闭')
  await click(box,'编辑')
  const advance=async()=>act(async()=>dialog().all('form')[0].fire('submit'))
  await advance()
  assert.doesNotMatch(text(dialog()),/接入环境/)
  await advance()
  assert.match(text(dialog()),/允许哪些用户进入/)
  await advance()
  assert.equal(calls[0][1].policy,'open')
  assert.ok(!('webhook' in calls[0][1]))
})

test('cards show the app icon and keep rotation and disclosure off the list',async t=>{
  const {box,dialog,calls}=await mount(t)
  const card=box.all('article')[0]
  assert.doesNotMatch(text(card),/全部有效身份组|轮换密钥|迁移/)
  assert.equal(card.all('img')[0].attrs.get('referrerPolicy')??card.all('img')[0].attrs.get('referrerpolicy'),'no-referrer')
  assert.equal(card.all('button').some(b=>b.attrs.get('title')==='轮换密钥'),false)
  await click(card,'管理凭据')
  assert.match(text(dialog()),/dn7_example/)
  assert.doesNotMatch(text(dialog()),/dn7_developer|查看|续期/)
  await click(dialog(),'本地调试')
  assert.match(text(dialog()),/dn7_developer/)
  assert.doesNotMatch(text(dialog()),/dn7_example|轮换密钥/)
  assert.deepEqual(calls,[])
  await click(dialog(),'查看')
  assert.deepEqual(calls,[['apps/debug',{id:'dn7_example',action:'reveal'}]])
  assert.match(text(dialog()),/revealed-on-demand/)
  await click(dialog(),'隐藏')
  assert.doesNotMatch(text(dialog()),/revealed-on-demand/)
  await click(dialog(),'关闭')
  await click(card,'管理凭据')
  assert.match(text(dialog()),/dn7_example/)
  assert.doesNotMatch(text(dialog()),/dn7_developer|revealed-on-demand/)
  await click(dialog(),'轮换密钥')
  assert.match(text(dialog()),/一小时/)
  await click(dialog(),'取消')
  assert.equal(calls.length,1)
})

test('credential tabs support keyboard navigation and preserve callbacks without retaining revealed secrets',async t=>{
  const {box,dialog,calls}=await mount(t)
  await click(box,'管理凭据')
  const production=button(dialog(),'正式凭据'),debug=button(dialog(),'本地调试')
  function selected(active:Host,inactive:Host){
    assert.equal(active.attrs.get('role'),'tab')
    assert.equal(active.attrs.get('aria-selected'),'true')
    assert.equal(inactive.attrs.get('aria-selected'),'false')
    const panel=dialog().all('div').find(node=>node.attrs.get('id')===active.attrs.get('aria-controls'))
    assert.equal(panel?.attrs.get('role'),'tabpanel')
    assert.equal(panel?.attrs.get('aria-labelledby'),active.attrs.get('id'))
  }
  selected(production,debug)
  await act(async()=>production.fire('keydown','ArrowRight'))
  selected(debug,production)
  assert.ok(Reflect.get(box.ownerDocument,'activeElement')===debug)
  const area=dialog().all('textarea')[0]
  area.value=local[0]
  await act(async()=>area.fire('input'))
  await click(dialog(),'查看')
  assert.match(text(dialog()),/revealed-on-demand/)
  await act(async()=>debug.fire('keydown','Home'))
  selected(production,debug)
  assert.ok(Reflect.get(box.ownerDocument,'activeElement')===production)
  assert.doesNotMatch(text(dialog()),/dn7_developer|revealed-on-demand/)
  await act(async()=>production.fire('keydown','End'))
  selected(debug,production)
  assert.doesNotMatch(text(dialog()),/revealed-on-demand/)
  assert.deepEqual(calls,[['apps/debug',{id:'dn7_example',action:'reveal'}]])
  await act(async()=>dialog().all('form')[0].fire('submit'))
  assert.deepEqual(calls.at(-1),['apps/debug',{action:'save',id:'dn7_example',callbacks:[local[0]]}])
  await act(async()=>debug.fire('keydown','ArrowLeft'))
  selected(production,debug)
})

test('late debug disclosures cannot restore a secret after switching tabs',async t=>{
  let respond!:()=>void
  const pending=new Promise<void>(resolve=>{respond=resolve})
  const {box,dialog}=await mount(t,demo,pending)
  await click(box,'管理凭据')
  await click(dialog(),'本地调试')
  await click(dialog(),'查看')
  await click(dialog(),'正式凭据')
  await click(dialog(),'本地调试')
  await act(async()=>respond())
  assert.doesNotMatch(text(dialog()),/revealed-on-demand/)
  assert.equal(button(dialog(),'查看').disabled,false)
  await click(dialog(),'查看')
  assert.match(text(dialog()),/revealed-on-demand/)
  await act(async()=>{window.dispatchEvent(new Event('pagehide'))})
  assert.doesNotMatch(text(dialog()),/revealed-on-demand/)
})

test('production rotation opens a dedicated one-time disclosure outside the tabs',async t=>{
  const {box,dialog,calls}=await mount(t)
  await click(box,'管理凭据')
  await click(dialog(),'轮换密钥')
  await click(dialog(),'轮换密钥')
  assert.deepEqual(calls,[['apps/change',{id:'dn7_example',action:'rotate',confirm:true,name:''}]])
  assert.match(text(dialog()),/production-once/)
  assert.doesNotMatch(text(dialog()),/本地调试/)
  await click(dialog(),'已安全保存')
  await click(box,'管理凭据')
  assert.doesNotMatch(text(dialog()),/production-once/)
})

test('expired debug credentials can be renewed without changing the production secret',async t=>{
  const {box,dialog,calls}=await mount(t,{...demo,debug:{...demo.debug,enabled:false,expires_at:'2001-01-01T00:00:00Z'}})
  await click(box,'管理凭据')
  await click(dialog(),'本地调试')
  assert.match(text(dialog()),/已过期/)
  assert.equal(button(dialog(),'启用调试').disabled,true)
  await click(dialog(),'续期 30 天')
  assert.deepEqual(calls,[['apps/debug',{action:'renew',id:'dn7_example'}]])
})

test('closing the card menu restores focus, and pause and delete require confirmation',async t=>{
  const {box,dialog,calls}=await mount(t)
  const menu=box.all('details')[0],summary=menu.all('summary')[0]
  const element=Object.assign(menu,{open:true})
  await act(async()=>summary.fire('keydown','Escape'))
  assert.equal(element.open,false)
  assert.ok(Reflect.get(box.ownerDocument,'activeElement')===summary)
  element.open=true
  await click(menu,'暂停应用')
  assert.equal(element.open,false)
  assert.match(text(dialog()),/停止本应用/)
  await click(dialog(),'取消')
  element.open=true
  await click(menu,'永久删除')
  assert.equal(dialog().all('input').length,1)
  await click(dialog(),'取消')
  assert.deepEqual(calls,[])
})

test('first-time setup sends only local callbacks and the parent client identifier',async t=>{
  const {box,calls,dialog}=await mount(t,{...demo,debug:null})
  await click(box,'管理凭据')
  await click(dialog(),'本地调试')
  assert.ok(button(dialog(),'启用调试').disabled)
  const area=dialog().all('textarea')[0]
  area.value=' '+local[0]+'\n\n'+local[1]+' '
  await act(async()=>area.fire('input'))
  assert.ok(!button(dialog(),'启用调试').disabled)
  await act(async()=>dialog().all('form')[0].fire('submit'))
  assert.deepEqual(calls,[['apps/debug',{action:'enable',id:'dn7_example',callbacks:local}]])
})

test('debug rotation and disabling require confirmation and always use the parent ID',async t=>{
  const {box,calls,dialog}=await mount(t)
  await click(box,'管理凭据')
  await click(dialog(),'本地调试')
  for(const [action,label] of [['rotate','轮换调试密钥'],['disable','关闭调试']]){
    const before=calls.length
    const credentials=dialog()
    await click(dialog(),label)
    assert.equal(calls.length,before)
    assert.ok(!credentials.attrs.has('open'))
    assert.ok(!credentials.contains(dialog()))
    assert.match(text(dialog()),/调试令牌.*立即失效/)
    await click(dialog(),label)
    assert.deepEqual(calls.at(-1),['apps/debug',{action,id:'dn7_example'}])
  }
})

test('a change to debug callbacks warns before invalidating debug sessions',async t=>{
  const {box,calls,dialog}=await mount(t)
  await click(box,'管理凭据')
  await click(dialog(),'本地调试')
  const area=dialog().all('textarea')[0]
  area.value=local[0]
  await act(async()=>area.fire('input'))
  assert.match(text(dialog()),/保存.*调试令牌.*失效/)
  await act(async()=>dialog().all('form')[0].fire('submit'))
  assert.deepEqual(calls,[['apps/debug',{action:'save',id:'dn7_example',callbacks:[local[0]]}]])
})

test('old production credentials stop offering revocation when the overlap expires',async t=>{
  t.mock.timers.enable({apis:['Date','setTimeout'],now:Date.UTC(2026,11,31,8,0,0)})
  const previous_until='2026-12-31T08:01:00Z'
  const {box,dialog}=await mount(t,{...demo,previous_until})
  await click(box,'管理凭据')
  assert.match(text(dialog()),/吊销旧密钥/)
  await act(async()=>t.mock.timers.tick(60_001))
  assert.doesNotMatch(text(dialog()),/吊销旧密钥/)
})

test('the local secret disappears automatically a minute after explicit disclosure',async t=>{
  t.mock.timers.enable({apis:['setTimeout']})
  const {box,dialog}=await mount(t)
  await click(box,'管理凭据')
  await click(dialog(),'本地调试')
  await click(dialog(),'查看')
  assert.match(text(dialog()),/revealed-on-demand/)
  await act(async()=>t.mock.timers.tick(60_001))
  assert.doesNotMatch(text(dialog()),/revealed-on-demand/)
})

test('service credentials and the directory use an immutable key without a product field',async t=>{
  const {box,dialog,calls}=await mount(t,{...demo,can_call:true,manual_origins:['https://desk.dn7.cn'],protocol_version:3})
  assert.match(text(box),/desk/)
  await click(box,'编辑')
  assert.doesNotMatch(text(dialog()),/所属产品/)
  assert.ok(dialog().all('input').some(input=>input.value==='desk'&&(input.disabled)))
  const advance=async()=>act(async()=>dialog().all('form')[0].fire('submit'))
  await advance()
  assert.match(text(dialog()),/服务配置/)
  await advance()
  await advance()
  for(const [,body] of calls){
    assert.equal(body.service_key,'desk')
    assert.equal(body.protocol_version,3)
    assert.deepEqual(body.manual_origins,['https://desk.dn7.cn'])
    assert.equal(body.can_call,true)
    assert.equal(body.can_provide,false)
    assert.ok(!('product' in body))
  }
})
test('managed ID cannot be disabled, deleted or assigned a client secret',async t=>{
  const {box}=await mount(t,{...demo,builtin:true,service_key:'id',name:'DN7 ID',id:'dn7_identity'})
  assert.doesNotMatch(text(box),/编辑|管理凭据|暂停应用|永久删除/)
  assert.match(text(box),/管理实例/)
})

async function confirmationPage(t:TestContext,request:string) {
  t.after(async()=>{await act(()=>root.unmount())})
  const {body,doc}=setupHost(t)
  Object.assign(globalThis,{location:{search:'?request='+request}})
  t.after(()=>{Reflect.deleteProperty(globalThis,'location')})
  const {default:Page}=await server.ssrLoadModule('/src/Delegations.tsx')
  const calls:string[]=[]
  t.mock.method(globalThis,'fetch',async(path:string,init:RequestInit)=>{
    calls.push(String(init.method))
    assert.ok(path.startsWith('/api/v1/account/delegations/confirmation'))
    return Response.json(init.method==='GET'?{source:'Desk',target:'Drive',origin:'https://desk.dn7.cn'}:
      {confirmed:JSON.parse(String(init.body)).confirm,origin:'https://desk.dn7.cn'})
  })
  const box=body.appendChild(doc.createElement('div'))
  const root=createRoot(box as unknown as HTMLElement)
  await act(async()=>root.render(h(ToastProvider,null,h(Context.Provider,{value:{session:{user:{id:10001}}}},h(Page)))))
  return {box,calls}
}
test('confirmation never attempts to authorize a missing ticket',async t=>{
  const {box,calls}=await confirmationPage(t,'bad')
  assert.match(text(box),/重新发起授权/)
  assert.deepEqual(calls,[])
})
test('confirmation needs an explicit choice and never posts on load',async t=>{
  const {box,calls}=await confirmationPage(t,'z'.repeat(43))
  assert.match(text(box),/Desk → Drive/)
  assert.equal(text(box).includes('https://desk.dn7.cn'),true)
  assert.deepEqual(calls,['GET'])
  await click(box,'取消')
  assert.deepEqual(calls,['GET','POST'])
  assert.match(text(box),/已取消/)
})
