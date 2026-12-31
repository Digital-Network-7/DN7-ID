// Only signed-in workspace views share a document. Protocol endpoints, actions
// and links carrying a confirmation ticket keep their native navigation.
export type Route = Readonly<{path:string;search:string}>
export type Move = 'push'|'pop'
export type View=Route&{revision:number;move?:Move;failed?:boolean}
type Click=Pick<MouseEvent,'button'|'defaultPrevented'|'altKey'|'ctrlKey'|'metaKey'|'shiftKey'>
type Link=Pick<HTMLAnchorElement,'href'|'target'|'rel'|'hasAttribute'>

export function readRoute(url:Pick<Location,'pathname'|'search'>):Route{
  return {path:url.pathname.replace(/\/+$/,'')||'/',search:url.search}
}
const account=/^\/account(?:\/(?:overview|profile|security(?:\/passkeys)?|devices|grants|history|delete))?$/
const admin=/^\/admin(?:\/(?:overview|users(?:\/[1-9]\d{0,9})?|groups|docs|apps|records|security|risk|audit|settings))?$/
const tabQuery=/^\?tab=(events|appeals|manual|jobs)$/

export function workspace(path:string){
  if(path==='/'||account.test(path))return 'account'
  if(admin.test(path))return 'admin'
  if(path==='/terms'||path==='/privacy')return 'legal'
  return null
}
export function areaDestination(from:string,to:string){
  const a=workspace(from.replace(/\/+$/,'')||'/'),b=workspace(to.replace(/\/+$/,'')||'/')
  return a==='account'&&b==='admin'||a==='admin'&&b==='account'?b:null
}
export function securityTab(search:string){
  return tabQuery.exec(search)?.[1]??'events'
}
export function adminPerson(path:string){
  return /^\/admin\/users\/([1-9]\d{0,9})$/.exec(path)?.[1]
}

export function applicationLink(click:Click,link:Link,origin:string):string|null{
  if(click.defaultPrevented||click.button!==0||click.metaKey||click.ctrlKey||click.altKey||click.shiftKey)return null
  if((link.target&&link.target.toLowerCase()!=='_self')||link.hasAttribute('download')||/\bexternal\b/i.test(link.rel))return null
  let url:URL
  try{url=new URL(link.href,origin)}catch{return null}
  if(url.origin!==origin||url.username||url.password||url.href.includes('#')||url.pathname.startsWith('//'))return null
  const route=readRoute(url)
  if(!workspace(route.path))return null
  if(route.search&&!(route.path==='/admin/security'&&tabQuery.test(route.search)))return null
  return url.pathname+url.search
}

export const sessionInterval=20000
export function needsSession(from:Route,to:Route,age:number){
  const target=workspace(to.path)
  return target!=='legal'&&(target!==workspace(from.path)||age>=sessionInterval)
}

// Do not put session, form or page data into browser history. On popstate
// the address bar is authoritative and must not receive another entry.
export function createNavigation(initial:Route,history:Pick<History,'pushState'>,visit:(route:Route,move:Move)=>void){
  let current=initial
  function move(next:Route,kind:Move,href?:string){
    if(current.path===next.path&&current.search===next.search)return
    if(kind==='push')history.pushState(null,'',href)
    current=next
    visit(next,kind)
  }
  return {
    push(href:string){
      const [pathname,query]=href.split('?')
      move(readRoute({pathname,search:query?'?'+query:''}),'push',href)
    },
    restore(next:Route){move(next,'pop')}
  }
}

// Coalesce polling and route checks only while the request is running.
// A profile/security update must supersede the earlier, pre-change response.
export function sessionReader<T>(load:()=>Promise<T>){
  let latest:Promise<T>|undefined
  let pending=false
  function read(force=false):Promise<T>{
    if(pending&&latest&&!force)return latest
    pending=true
    const request:Promise<T>=load().then(
      value=>latest===request?value:latest!,
      error=>{if(latest!==request)return latest!;throw error}
    ).finally(()=>{if(latest===request)pending=false})
    latest=request
    return request
  }
  return Object.assign(read,{replace(value:T){
    latest=Promise.resolve(value)
    pending=false
  }})
}

// The most recent click or history traversal owns the result. In particular,
// a failed cross-area transition never makes its destination a trusted page.
export function createVisits<T>(
  check:(to:Route,retry:boolean,revision:number)=>Promise<T>|undefined,
  display:(view:View,session?:T)=>void
){
  let revision=0,stopped=false
  let failed:Route|undefined
  async function visit(route:Route,move:Move){
    if(stopped)return
    const view={...route,move,revision:++revision}
    const current=()=>!stopped&&view.revision===revision
    const retry=!!failed
    failed=undefined
    let session:T|undefined
    try{
      const read=check(route,retry,view.revision)
      if(read)session=await read
    }catch{
      if(current()){
        failed=route
        display({...view,failed:true})
      }
      return
    }
    if(current())display(view,session)
  }
  return {visit,retry:()=>failed&&visit(failed,'pop'),stop:()=>{stopped=true;failed=undefined}}
}

// Listen inside the React root, not on unrelated network or authentication flows.
export function bindWorkspace(root:HTMLElement,host:Window,signedIn:boolean,visit:(route:Route,kind:Move)=>void){
  const navigation=createNavigation(readRoute(host.location),host.history,visit)
  const closeMenus=()=>root.querySelectorAll('details.popup[open]').forEach(el=>el.removeAttribute('open'))
  function follow(event:MouseEvent){
    const link=(event.target as Element|null)?.closest?.<HTMLAnchorElement>('a[href]')
    if(!link)return
    const href=applicationLink(event,link,host.location.origin)
    if(href===null)return
    event.preventDefault()
    closeMenus()
    navigation.push(href)
  }
  function restore(){
    closeMenus()
    navigation.restore(readRoute(host.location))
  }
  if(signedIn)root.addEventListener('click',follow)
  host.addEventListener('popstate',restore)
  return ()=>{
    root.removeEventListener('click',follow)
    host.removeEventListener('popstate',restore)
  }
}
