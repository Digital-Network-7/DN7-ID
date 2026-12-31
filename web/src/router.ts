import {createContext, startTransition, useContext, useLayoutEffect, useRef, useState} from 'react'
import {switchArea} from './launch'
import {areaDestination,bindWorkspace, createVisits, workspace, type View, type Route} from './navigation'
import type {Session} from './api'

export const RouteContext=createContext<View>({path:'/',search:'',revision:0})
export const useRoute=()=>useContext(RouteContext)

type Check=(from:Route,to:Route,retry:boolean)=>Promise<Session>|undefined

// Bind to the React root only, so non-app documents, protocol flows, other
// tabs and the browser's native link gestures keep their normal behavior.
export function useWorkspace(first:Route,signedIn:boolean,check:Check,accept:(session:Session)=>void){
  const [page,setPage]=useState<View>({...first,revision:0})
  const visible=useRef(page)
  const retry=useRef<()=>void>(()=>{})
  useLayoutEffect(()=>{
    visible.current=page
    if(!page.revision)return
    if(page.move==='push')window.scrollTo(0,0)
    const main=document.querySelector<HTMLElement>('main[data-workspace]')
    if(main&&!document.querySelector('dialog[open]')){
      main.focus({preventScroll:true})
      // A bottom tab bar is already visible. Only reveal tabs inside a scrolling strip.
      if(page.move==='push'){
        const tabs=main.querySelector('.tabs')
        if(tabs&&tabs.scrollWidth>tabs.clientWidth)
          tabs.querySelector('[aria-current="page"]')?.scrollIntoView({block:'nearest',inline:'nearest'})
      }
    }
  },[page])
  useLayoutEffect(()=>{
    if(!workspace(first.path)&&!(signedIn&&first.path==='/register'))return
    const root=document.getElementById('root')!
    const visits=createVisits<Session>(
      (next,force,revision)=>{
        if(!signedIn)return
        const from=visible.current
        switchArea(areaDestination(from.path,next.path),revision)
        return check(from,next,force||!!from.failed)
      },
      (next,session)=>{
        if(next.failed){setPage(next);return}
        if(session)accept(session)
        startTransition(()=>setPage(next))
      }
    )
    retry.current=visits.retry
    const stop=bindWorkspace(root,window,signedIn,visits.visit)
    return ()=>{
      stop()
      visits.stop()
      retry.current=()=>{}
    }
  },[first,signedIn,check,accept])
  return {page,retry:()=>retry.current()}
}
