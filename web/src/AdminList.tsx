import {useEffect,useMemo,useReducer,useRef,useState,type ReactNode} from 'react'
import {api,message,useData,type Items,type Row} from './api'
import {historyReducer,initialHistory,watchHistoryEnd} from './history'
import {Loading,Pager,Spinner} from './ui'
import {tr} from './locale.ts'

type Source={path:string;revision:number;query:string}
type Props={source:Source;table?:boolean;empty:string;children:(rows:Row[])=>ReactNode}

export function useAdminSource(endpoint:'users'|'audit'|'appeals'|'jobs',view=''){
  const [query,setQuery]=useState('')
  const [revision,reload]=useReducer(n=>n+1,0)
  const params=new URLSearchParams()
  if(view)params.set('view',view)
  if(query)params.set('q',query)
  const filters=params.toString()
  const path='admin/'+endpoint+'?'+(filters?filters+'&':'')
  return {source:{path,revision,query},reload,search:(value:string)=>{setQuery(value);reload()}}
}

export function AdminList({paged,...props}:Props&{paged?:boolean}){
  const {path,revision}=props.source
  // A new search or refresh unmounts the previous observer and cancels its read.
  const List=paged?PagedList:ScrollingList
  return <List key={path+revision} {...props}/>
}

function PagedList({source,empty,children}:Props){
  const [page,set]=useState(1)
  const {data,error,reload}=useData(source.path+'page='+page)
  return <div className="card table-wrap">
    {!data?<Loading error={error} retry={reload}/>:data.items.length?children(data.items):<div className="empty">{empty}</div>}
    <Pager page={page} set={set} more={data?.more}/>
  </div>
}

function ScrollingList({source,empty,table,children}:Props){
  const [{items,page,cursor,phase,error},dispatch]=useReducer(historyReducer,initialHistory)
  const end=useRef<HTMLDivElement>(null)
  const seen=useRef(new Set<number|string>())
  const rows=useMemo(()=>items.length?children(items):null,[items,children])
  useEffect(()=>{
    if(phase==='ready'&&end.current){
      return watchHistoryEnd(end.current,()=>dispatch({type:'load'}),0)
    }
    if(phase!=='loading')return
    const read=new AbortController()
    const params=new URLSearchParams({page_size:'20',page:String(page)})
    if(cursor)params.set('cursor',cursor)
    api<Items>(source.path+params,undefined,read.signal).then(data=>{
      if(read.signal.aborted)return
      // An appeal can change priority while the list is open.
      const unique=data.items.filter(row=>{
        if(seen.current.has(row.id))return false
        seen.current.add(row.id)
        return true
      })
      dispatch({type:'success',data,append:unique})
    }).catch(err=>{
      if(!read.signal.aborted)dispatch({type:'failure',error:message(err)})
    })
    return ()=>read.abort()
  },[source.path,page,cursor,phase])
  return <>
    <div className={table?'card table-wrap':'card'} aria-busy={phase==='loading'}>
      {rows}
      {!items.length&&phase==='done'&&<div className="empty">{empty}</div>}
      {!items.length&&phase==='loading'&&<Loading/>}
      {phase==='error'&&<Loading error={error} retry={()=>dispatch({type:'load'})}/>}
    </div>
    {items.length>0&&phase!=='error'&&<div className="history-end" ref={end} role="status">
      {phase==='loading'&&<Spinner/>}
      {phase==='done'&&<small>{source.query?tr('已显示全部搜索结果'):tr('已显示全部记录')}</small>}
    </div>}
  </>
}
