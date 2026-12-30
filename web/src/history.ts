import type {Items, Row} from './api'

export function historyPath(page:number,query:string) {
  const params=new URLSearchParams({page:String(page)})
  const term=query.trim()
  if(term) params.set('q',term)
  return 'account/history?'+params
}

type HistoryState = {
  items: Row[]
  page: number
  phase: 'loading' | 'ready' | 'done' | 'error'
  error?: string
}
type HistoryAction =
  | {type:'load'}
  | {type:'success'; data:Items}
  | {type:'failure'; error:string}

export const initialHistory: HistoryState = {items:[],page:1,phase:'loading'}

export function historyReducer(state:HistoryState, action:HistoryAction):HistoryState {
  if(action.type==='load'){
    if(state.phase!=='ready' && state.phase!=='error') return state
    return {items:state.items,page:state.page,phase:'loading'}
  }
  if(state.phase!=='loading') return state
  if(action.type==='failure') return {...state,phase:'error',error:action.error}
  const {items,more}=action.data
  return {
    items:state.items.concat(items),page:state.page+1,
    phase:more && items.length ? 'ready' : 'done'
  }
}

// Observe once per batch. An observer callback may already be queued at cleanup.
export function watchHistoryEnd(marker:HTMLElement, load:()=>void) {
  const margin=320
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
