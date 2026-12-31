import test from 'node:test'
import assert from 'node:assert/strict'
import {readFile} from 'node:fs/promises'
import {
  adminPerson, applicationLink, createNavigation, createVisits, needsSession, readRoute, securityTab, sessionReader
} from '../src/navigation.ts'

const origin='https://id.dn7.cn'
const route=(path:string)=>readRoute(new URL(path,origin))
const left={button:0,defaultPrevented:false,ctrlKey:false,metaKey:false,altKey:false,shiftKey:false}
const link=(href:string)=>({href:new URL(href,origin).href,target:'',rel:'',hasAttribute:(key:string)=>key==='href'})

test('signed-in account, management, detail and security tab links stay in one document',()=>{
  const paths=['/','/account/','/account/overview','/account/profile','/account/security','/account/devices',
    '/account/grants','/account/history','/account/delete','/account/security/passkeys','/admin/','/admin/overview','/admin/docs','/admin/apps',
    '/admin/users','/admin/users/10001','/admin/groups','/admin/records','/admin/security','/admin/risk',
    '/admin/audit','/admin/settings','/terms','/privacy',
    ...['events','appeals','manual','jobs'].map(k=>'/admin/security?tab='+k)]
  for(const path of paths)assert.equal(applicationLink(left,link(path),origin),path,path)
  assert.equal(adminPerson('/admin/users/10001'),'10001')
  assert.equal(adminPerson('/admin/users'),undefined)
  assert.equal(adminPerson('/admin/users/10001/other'),undefined)
  assert.equal(securityTab('?tab=jobs'),'jobs')
  assert.equal(securityTab('?tab=manual'),'manual')
  assert.equal(securityTab('?tab=unknown'),'events')
})

test('only ordinary local clicks are handled, leaving protocol endpoints, external links and native gestures alone',()=>{
  const a=link('/account/')
  for(const key of ['ctrlKey','metaKey','altKey','shiftKey','defaultPrevented']){
    assert.equal(applicationLink({...left,[key]:true},a,origin),null)
  }
  for(const button of [1,2])assert.equal(applicationLink({...left,button},a,origin),null)
  for(const extra of [{target:'_blank'},{target:'_top'},{rel:'external noopener'},{hasAttribute:(k:string)=>k==='download'||k==='href'}]){
    assert.equal(applicationLink(left,{...a,...extra},origin),null)
  }
  for(const path of ['/docs','/authorize?request=example','/logout/confirm','/oauth/authorize','/api/v1/session',
    '/register','/appeal','/reset','/forgot','/account/security?verify=1','/account/#section',
    '/account/security/passkeys/unknown','/account/security/passkeys?from=private',
    '/admin/security?tab=manual&tab=jobs','/admin/users/other','/admin/tools','/account-extra',
    'https://example.org/account/','http://id.dn7.cn/admin/','mailto:hello@example.org']){
    assert.equal(applicationLink(left,link(path),origin),null,path)
  }
})

test('switches update history once, back and forward do not push, and no private state is serialized',()=>{
  const entries:string[]=[]
  const seen:string[]=[]
  const current=route('/account/?from=private')
  const nav=createNavigation(current,{pushState:(state:unknown,_title:string,url?:string|URL|null)=>{
    assert.equal(state,null)
    entries.push(String(url))
  }},(next,kind)=>seen.push(kind+' '+next.path+next.search))
  nav.push('/account/devices')
  nav.push('/account/devices')
  nav.push('/admin/security?tab=appeals')
  nav.push('/admin/security?tab=jobs')
  nav.restore(route('/admin/security?tab=appeals'))
  nav.restore(route('/admin/security?tab=jobs'))
  nav.push('/admin/security?tab=jobs')
  assert.deepEqual(entries,['/account/devices','/admin/security?tab=appeals','/admin/security?tab=jobs'])
  assert.deepEqual(seen,['push /account/devices','push /admin/security?tab=appeals','push /admin/security?tab=jobs',
    'pop /admin/security?tab=appeals','pop /admin/security?tab=jobs'])
})

test('fresh in-area navigation does not add session reads, crossing a protected boundary and stale sessions do',()=>{
  for(const [from,to] of [['/account/','/account/devices'],['/account/security','/account/security/passkeys'],['/admin/users/10001','/admin/users'],['/admin/security','/admin/security?tab=jobs']]){
    assert.equal(needsSession(route(from),route(to),1200),false)
    assert.equal(needsSession(route(from),route(to),20000),true)
  }
  for(const [from,to] of [['/account/','/admin/'],['/admin/','/account/'],['/terms','/account/security']]){
    assert.equal(needsSession(route(from),route(to),0),true)
  }
  assert.equal(needsSession(route('/account/'),route('/privacy'),60000),false)
})

test('ordinary navigation in both workspaces is expressed as real links',async()=>{
  for(const name of ['Account','Admin']){
    const source=await readFile(new URL('../src/'+name+'.tsx',import.meta.url),'utf8')
    assert.doesNotMatch(source,/location\.assign\(|location\.reload\(|location\.pathname\.split/)
    assert.doesNotMatch(source,/location\.search/)
  }
})

test('concurrent checks share a read and a newer profile refresh wins over an older reply',async()=>{
  const resolve:Array<(s:string)=>void>=[]
  const status=sessionReader(()=>new Promise<string>(r=>resolve.push(r)))
  const first=status(),second=status()
  assert.equal(first,second)
  assert.equal(resolve.length,1)
  const fresh=status(true)
  assert.equal(resolve.length,2)
  resolve[1]('current')
  assert.equal(await fresh,'current')
  resolve[0]('old')
  assert.equal(await first,'current')
  assert.equal(await second,'current')
  const last=status()
  assert.equal(resolve.length,3)
  resolve[2]('checked')
  assert.equal(await last,'checked')
})

test('confirmed expiry supersedes any pending read without another network round trip',async()=>{
  let resolve!:(value:string)=>void
  const status=sessionReader(()=>new Promise<string>(r=>{resolve=r}))
  const old=status()
  status.replace('guest')
  resolve('signed-in')
  assert.equal(await old,'guest')
})

test('a late management check cannot undo Back or a newer selection; shutdown ignores late work',async()=>{
  const seen:string[]=[]
  const pending:Array<(s:string)=>void>=[]
  const events=createVisits<string>(
    next=>next.path.startsWith('/admin')?new Promise(r=>pending.push(r)):undefined,
    (page,session)=>seen.push([page.path,page.move,session].join(' '))
  )
  const delayed=events.visit(route('/admin/apps'),'push')
  await events.visit(route('/account/security'),'pop')
  pending[0]('old')
  await delayed
  assert.deepEqual(seen,['/account/security pop '])
  const a=events.visit(route('/admin/users/10001'),'push')
  const b=events.visit(route('/admin/records'),'push')
  pending[2]('valid')
  pending[1]('superseded')
  await Promise.all([a,b])
  const last=events.visit(route('/admin/users'),'pop')
  events.stop()
  pending[3]('after unmount')
  await last
  assert.deepEqual(seen,['/account/security pop ','/admin/records push valid'])
})

test('an interrupted permission check must be retried against the server, with no extra history entry',async()=>{
  const checks:boolean[]=[],shown:string[]=[]
  const visits=createVisits<string>((_,retry)=>{
    checks.push(retry)
    return retry?Promise.resolve('checked'):Promise.reject(new Error('offline'))
  },(page,result)=>shown.push(page.failed?'offline':page.move+' '+result))
  await visits.visit(route('/admin/groups'),'push')
  assert.deepEqual(shown,['offline'])
  await visits.retry()
  await visits.retry()
  assert.deepEqual(checks,[false,true])
  assert.deepEqual(shown,['offline','pop checked'])
})

test('the active workspace intercepts a real link action once, handles popstate and cleans up its listeners',async()=>{
  const {bindWorkspace}=await import('../src/navigation.ts')
  const shown:string[]=[]
  const destination=new URL('/account/',origin)
  const history={pushState:(_state:unknown,_title:string,url?:string|URL|null)=>{destination.href=new URL(String(url),origin).href}}
  const host=Object.assign(new EventTarget(),{history,location:destination})
  let selected=link('/admin/security?tab=appeals'),closed=0
  // EventTarget fixtures exercise the event wiring without launching a browser.
  const surface=Object.assign(new EventTarget(),{
    closest:()=>selected,querySelectorAll:()=>[{removeAttribute:()=>{closed++}}]
  })
  const fire=(extra={})=>surface.dispatchEvent(Object.assign(new Event('click',{cancelable:true}),
    {button:0,altKey:false,shiftKey:false,metaKey:false,ctrlKey:false},extra))
  const stop=bindWorkspace(surface as unknown as HTMLElement,host as unknown as Window,true,
    (view,kind)=>shown.push(kind+' '+view.path+view.search))
  assert.equal(fire({ctrlKey:true}),true)
  assert.equal(fire(),false)
  assert.equal(destination.pathname,'/admin/security')
  assert.equal(destination.search,'?tab=appeals')
  assert.equal(fire(),false)
  assert.equal(shown.length,1)
  selected=link('/account/delete')
  assert.equal(fire(),false)
  destination.href=new URL('/admin/security?tab=appeals',origin).href
  host.dispatchEvent(new Event('popstate'))
  assert.deepEqual(shown,['push /admin/security?tab=appeals','push /account/delete','pop /admin/security?tab=appeals'])
  assert.ok(closed>0)
  stop()
  assert.equal(fire(),true)
  destination.href=new URL('/admin/users',origin).href
  host.dispatchEvent(new Event('popstate'))
  assert.equal(shown.length,3)
  const leave=bindWorkspace(surface as unknown as HTMLElement,host as unknown as Window,false,()=>assert.fail('guest click intercepted'))
  assert.equal(fire(),true)
  leave()
})
