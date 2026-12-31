import {UserFeedback,language,timeZone,tr} from './locale.ts'
import { createContext, useContext, useEffect, useState } from 'react'
export {date} from './locale'
import {useInitialWait} from './launch'
import {useToasts,type ToastKind} from './Toasts'

export type User = {
  id: number; username: string; nickname: string; email: string | null
  avatar: string | null; system_admin: boolean; operator: boolean; operator_until?: string|null; totp_enabled: boolean; passkeys: number
  created_at: string; renamed_at?: string; remembered: boolean; device: string; current: string
}
export type Session = {
  user: User | null; hint: string | null; setup_required: boolean
  forced?: boolean; version: string; mail: boolean
  appeal?: {id:string;state:string;due:string|null}|null
}
export type Row = Record<string, any>
export type Items<T = Row> = { items: T[]; more?: boolean; next_cursor?: string | null }
export const Context = createContext<{
  session: Session; refresh: () => Promise<void>; toast: (s: string,kind?:ToastKind) => void
  signOut: () => void; broadcast: (event: string) => void
}>(null!)
export const useDN7 = () => useContext(Context)

export class RequestError extends Error {
  code: string
  reason?: string
  status?: number
  constructor(code: string, message: string,reason?:string,status?:number) { super(message); this.code = code; this.reason=reason; this.status=status }
}
export const message = (err: unknown) => err instanceof RequestError||err instanceof UserFeedback ? err.message : tr('本次操作未完成，请稍后重试')
export async function api<T = Row>(path: string, data?: unknown, cancel?:AbortSignal, avatarReason?:string): Promise<T> {
  const post = data !== undefined
  const raw = data instanceof Blob
  const timeout=AbortSignal.timeout(25000)
  const signal=cancel&&typeof AbortSignal.any==='function'?AbortSignal.any([timeout,cancel]):timeout
  const res = await fetch('/api/v1/' + path, {
    method: post ? 'POST' : 'GET', credentials: 'same-origin', cache: 'no-store',
    headers: { 'x-dn7-request': '1', 'X-DN7-Language':language, 'X-DN7-Timezone':timeZone,
      ...(raw && avatarReason ? {'X-DN7-Reason':encodeURIComponent(avatarReason)} : {}), ...(post ? { 'Content-Type': raw ? 'application/octet-stream' : 'application/json' } : {}) },
    body: post ? (raw ? data : JSON.stringify(data)) : undefined,
    signal
  }).catch(() => {
    if(cancel?.aborted)throw cancel.reason
    throw new RequestError('network', tr('无法连接到身份服务，请检查网络后重试'))
  })
  const body = await res.json().catch(() => null)
  if(cancel?.aborted)throw cancel.reason
  if (!res.ok || !body) {
    if(body?.error==='login_required'){
      const detail=path==='session/activity'?'idle':'action'
      window.dispatchEvent(new CustomEvent('session-expired',{detail}))
    }
    if(res.status===403&&body?.error==='access_denied'&&path.startsWith('admin/'))window.dispatchEvent(new Event('admin-recheck'))
    const label = res.status === 413 ? tr('文件过大') : tr('服务暂时不可用，请稍后重试')
    const detail=path==='auth/login'&&body?.reason==='invalid_credentials'?tr('登录信息不正确，请核对账号和密码。'):
      typeof body?.message==='string'&&typeof body.error==='string'?tr(body.message):label
    throw new RequestError(body?.error ?? 'request', detail,body?.reason,res.status)
  }
  return body as T
}

export function useData<T = Items>(path: string | null) {
  const [version, setVersion] = useState(0)
  const [result, setResult] = useState<{path: string; data?: T; error?: string}>()
  useInitialWait(!!path && result?.path !== path)
  useEffect(() => {
    if (!path) return
    const read=new AbortController()
    api<T>(path,undefined,read.signal).then(data => { if (!read.signal.aborted) setResult({path, data}) })
      .catch(e => { if (!read.signal.aborted) setResult({path, error: message(e)}) })
    return () => read.abort()
  }, [path, version])
  return { ...(result?.path === path ? result : {}), reload: () => setVersion(n => n+1) }
}

export function useAction({loading=false}={}) {
  const {toast}=useToasts()
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const run = async (work: () => Promise<unknown>) => {
    if (busy) return
    setBusy(true); setError('')
    try { await work() } catch (e) {
      if(!loading&&e instanceof RequestError){
        if(e.code==='login_required')return // Root already offers sign-in.
        if(e.code==='network'||(e.status??0)>=500||e.code==='request'&&e.status!==413){
          toast(message(e),'error')
          return
        }
      }
      setError(message(e))
    } finally { setBusy(false) }
  }
  return { error, busy, run, clear: () => setError('') }
}
export function formObject(el: HTMLFormElement) {
  return Object.fromEntries(new FormData(el).entries()) as Record<string,string>
}
export async function copy(text: string) {
  try{await navigator.clipboard.writeText(text)}catch{throw new UserFeedback(tr('无法复制，请手动复制。'))}
}

// Persist preferences only. Login credentials are owned by the identity service.
export function preference(name:string,value?:string): string | null {
  try{
    if(value!==undefined)window.localStorage.setItem(name,value)
    return window.localStorage.getItem(name)
  }catch{return null}
}
