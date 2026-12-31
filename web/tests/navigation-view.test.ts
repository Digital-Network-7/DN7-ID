import {after,test} from 'node:test'
import assert from 'node:assert/strict'
import {createElement as h} from 'react'
import {renderToStaticMarkup} from 'react-dom/server'
import {createServer} from 'vite'
import {applicationLink, readRoute} from '../src/navigation.ts'

const server=await createServer({server:{middlewareMode:true,hmr:false,ws:false,watch:null},appType:'custom',optimizeDeps:{noDiscovery:true}})
after(async()=>{await server.close()})
const {api,Context}=await server.ssrLoadModule('/src/api.ts')
const {RouteContext}=await server.ssrLoadModule('/src/router.ts')
const {default:Account}=await server.ssrLoadModule('/src/Account.tsx')
const {default:Admin}=await server.ssrLoadModule('/src/Admin.tsx')
const {Setting}=await server.ssrLoadModule('/src/ui.tsx')
const origin='https://id.dn7.cn'
function render(path:string){
  const route=readRoute(new URL(path,origin))
  const user={id:10123,username:'sample',nickname:'测试账号',created_at:'2026-01-01',totp_enabled:false,keys:0,system_admin:true}
  const app={session:{user,mail:true},signOut:()=>{},broadcast:()=>{},toast:()=>{}}
  const component=route.path.startsWith('/admin')?Admin:Account
  return renderToStaticMarkup(h(Context.Provider,{value:app},h(RouteContext.Provider,{value:{...route,revision:1}},
    h(component,{user,section:route.path.split('/')[2]||'overview'}))))
}

test('the same navigation links serve profile, legacy profile, deletion and management subpages',()=>{
  const click={button:0,defaultPrevented:false,metaKey:false,ctrlKey:false,shiftKey:false,altKey:false}
  for(const url of ['/account/','/account/profile','/account/security','/account/security/passkeys','/account/delete','/account/history',
    '/admin/','/admin/security?tab=manual','/admin/security?tab=jobs','/admin/apps','/admin/users/10001']){
    const markup=render(url)
    assert.match(markup,/<main[^>]+data-workspace/)
    for(const [,href] of markup.matchAll(/<a [^>]*href="([^"]+)"/g)){
      if(href==='https://beian.miit.gov.cn/')continue
      const anchor={href,target:'',rel:'',hasAttribute:()=>false}
      assert.equal(applicationLink(click,anchor,origin),href,href)
    }
  }
  const security=render('/account/security')
  assert.match(security,/href="\/account\/delete"/)
  assert.match(security,/href="\/account\/security" aria-current="page"/)
  const passkeys=render('/account/security/passkeys')
  assert.match(passkeys,/href="\/account\/security" aria-current="page"/)
  assert.match(passkeys,/<h1>[^<]*通行密钥[^<]*<\/h1>/)
  assert.doesNotMatch(passkeys,/账号被盗|注销账号/)
  const task=renderToStaticMarkup(h(Setting,{title:'通知投递',href:'/admin/security?tab=jobs'}))
  assert.match(task,/<a [^>]*href="\/admin\/security\?tab=jobs"/)
  assert.doesNotMatch(task,/<button/)
})

test('admin docs keep the workspace, with the public address above an inline guide',t=>{
  Object.assign(globalThis,{location:new URL('/admin/docs',origin)})
  t.after(()=>{Reflect.deleteProperty(globalThis,'location')})
  const page=render('/admin/docs')
  assert.match(page,/<a title="技术文档" href="\/admin\/docs" aria-current="page"/)
  assert.match(page,/<header class="admin-top">.*<strong>技术文档<\/strong>.*账号菜单.*<\/header><main/s)
  const content=page.split('<main')[1]
  assert.match(content,/<button[^>]*aria-label="复制技术文档链接"[^>]*>.*https:\/\/id\.dn7\.cn\/docs.*<\/button>.*<iframe[^>]*src="\/docs"/s)
  assert.match(content,/<iframe[^>]*title="DN7 ID 技术文档"/)
  assert.match(page,/class="admin-shell admin-guide"/)
  assert.match(content,/<section class="guide-view"/)
  assert.doesNotMatch(render('/admin/apps'),/admin-guide/)
  assert.doesNotMatch(page,/<dialog|target="_blank"/)
  assert.doesNotMatch(render('/admin/apps'),/<iframe/)
})

test('URL snapshots choose the management tab and user detail instead of global location',()=>{
  for(const [key,title] of [['events','安全中心'],['appeals','账号申诉'],['jobs','通知投递'],['manual','注销处理']]){
    const markup=render('/admin/security?tab='+key)
    assert.ok(markup.includes('aria-current="page" href="/admin/security?tab='+key+'"'))
    assert.ok(markup.includes('<h1>'+title+'</h1>'))
  }
  assert.match(render('/admin/users'),/ID、用户名、昵称或完整邮箱/)
  assert.doesNotMatch(render('/admin/users/10001'),/ID、用户名、昵称或完整邮箱/)
  assert.match(render('/admin/security?tab=other'),/<h1>安全中心<\/h1>/)
})

test('return tickets and binding steps remain confined to their original entry',()=>{
  const ticket='b'.repeat(43)
  const source=render('/account/security?from='+ticket)
  assert.match(source,/返回来源应用/)
  assert.ok(!source.includes(ticket))
  assert.doesNotMatch(render('/account/security'),/返回来源应用|注册成功，邮箱暂未绑定/)
  assert.match(render('/account/security?pending=1'),/注册成功，邮箱暂未绑定/)
})

test('leaving a page cancels the protected read and a late answer cannot update the next view',async t=>{
  const controller=new AbortController()
  let sent:AbortSignal|null|undefined
  let finish!:(r:Response)=>void
  const reply=new Promise<Response>(r=>{finish=r})
  t.mock.method(globalThis,'fetch',(_path:string,init:RequestInit)=>{sent=init.signal;return reply})
  const request=api('account/history?page=1',undefined,controller.signal)
  assert.equal(sent?.aborted,false)
  controller.abort()
  assert.equal(sent?.aborted,true)
  finish(Response.json({items:[{id:'old'}]}))
  await assert.rejects(request,{name:'AbortError'})
})

test('only explicit protected response failures signal a session or administrator recheck',async t=>{
  const signals:string[]=[]
  const events=new EventTarget()
  for(const name of ['session-expired','admin-recheck'])events.addEventListener(name,()=>signals.push(name))
  Object.assign(globalThis,{window:events})
  t.after(()=>{Reflect.deleteProperty(globalThis,'window')})
  let status=403
  t.mock.method(globalThis,'fetch',async()=>Response.json({error:status===403?'access_denied':'login_required'},{status}))
  await assert.rejects(api('account/devices'))
  assert.deepEqual(signals,[])
  await assert.rejects(api('admin/users'))
  status=401
  await assert.rejects(api('account/history'))
  assert.deepEqual(signals,['admin-recheck','session-expired'])
  const reasons:string[]=[]
  events.addEventListener('session-expired',e=>reasons.push((e as CustomEvent).detail))
  await assert.rejects(api('session/activity',{}))
  await assert.rejects(api('account/history'))
  assert.deepEqual(reasons,['idle','action'])
})
