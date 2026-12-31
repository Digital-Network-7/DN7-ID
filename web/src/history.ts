import type {Items, Row} from './api'

import {language,tr} from './locale.ts'

// These are fixed activity headings, never user data. Send the matching
// canonical labels along with the original query so pagination stays exact.
const labels=[
  "退出登录",
  "从应用退出登录",
  "登录账号",
  "创建账号",
  "登录未成功",
  "登录应用",
  "切换登录账号",
  "应用登录未完成",
  "撤销资料授权",
  "撤销委托",
  "重新授权",
  "远程退出设备",
  "修改用户名",
  "更新昵称",
  "修改密码",
  "更新绑定邮箱",
  "申诉动态码核验未通过",
  "验证失败",
  "异常登录验证",
  "确认账号被盗，退出全部设备",
  "设置动态验证",
  "移除验证器",
  "添加通行密钥",
  "移除通行密钥",
  "重命名通行密钥",
  "开启通行密钥免二次验证",
  "关闭通行密钥免二次验证",
  "申请注销账号",
  "撤销注销申请",
  "恢复账号",
  "使用恢复码",
  "重新生成恢复码",
  "对账号申诉提出异议"
]

export function historyPath(page:number,query:string,cursor?:string) {
  const params=new URLSearchParams({page:String(page)})
  if(cursor)params.set('cursor',cursor)
  const term=query.trim()
  if(term){
    params.set('q',term)
    if(language!=='zh-CN'){
      const search=term.toLocaleLowerCase(language)
      const matches=labels.filter(k=>tr(k).toLocaleLowerCase(language).includes(search))
      if(matches.length)params.set('labels',matches.join(','))
    }
  }
  return 'account/history?'+params
}

type HistoryState = {
  items: Row[]
  page: number
  cursor?: string
  phase: 'loading' | 'ready' | 'done' | 'error'
  error?: string
}
type HistoryAction =
  | {type:'load'}
  | {type:'success'; data:Items; append?:Row[]}
  | {type:'failure'; error:string}

export const initialHistory: HistoryState = {items:[],page:1,cursor:'start',phase:'loading'}

export function historyReducer(state:HistoryState, action:HistoryAction):HistoryState {
  if(action.type==='load'){
    if(state.phase!=='ready' && state.phase!=='error') return state
    return {items:state.items,page:state.page,cursor:state.cursor,phase:'loading'}
  }
  if(state.phase!=='loading') return state
  if(action.type==='failure') return {...state,phase:'error',error:action.error}
  const {items,more,next_cursor}=action.data
  // A full page can overlap already displayed IDs. Only an empty server page
  // or more=false ends the list, even if no new items were appended.
  const append=action.append??items
  return {
    items:append.length?state.items.concat(append):state.items,page:state.page+1,
    cursor:next_cursor??undefined,phase:more && items.length ? 'ready' : 'done'
  }
}

// Observe once per batch. An observer callback may already be queued at cleanup.
export function watchHistoryEnd(marker:HTMLElement, load:()=>void, margin=320) {
  let active=true
  const once=()=>{
    if(!active) return
    active=false
    load()
  }
  if(typeof IntersectionObserver!=='undefined'){
    const observer=new IntersectionObserver(entries=>{
      if(entries.some(entry=>entry.isIntersecting)) once()
    },{rootMargin:'0px 0px '+margin+'px 0px'})
    observer.observe(marker)
    return ()=>{active=false;observer.disconnect()}
  }
  const check=()=>{
    if(active && marker.getBoundingClientRect().top<=window.innerHeight+margin) once()
  }
  window.addEventListener('scroll',check,{passive:true})
  window.addEventListener('resize',check)
  check()
  return ()=>{
    active=false
    window.removeEventListener('scroll',check)
    window.removeEventListener('resize',check)
  }
}
