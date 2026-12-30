import { createContext, useContext, useEffect, useState } from 'react'
import {useInitialWait} from './launch'

export type User = {
  id: number; username: string; nickname: string; email: string | null
  avatar: string | null; owner: boolean; totp_enabled: boolean; keys: number
  created_at: string; renamed_at?: string; remembered: boolean; device: string; current: string
}
export type Session = {
  user: User | null; hint: string | null; setup_required: boolean
  forced?: boolean; version: string; mail: boolean
  appeal?: {id:string;state:string;due:string|null}|null
}
export type Row = Record<string, any>
export type Items<T = Row> = { items: T[]; more?: boolean }
export const Context = createContext<{
  session: Session; refresh: () => Promise<void>; toast: (s: string) => void
  signOut: () => void; broadcast: (event: string) => void
}>(null!)
export const useDN7 = () => useContext(Context)

export class RequestError extends Error {
  code: string
  constructor(code: string, message: string) { super(message); this.code = code }
}
export const message = (err: unknown) => err instanceof Error ? err.message : '本次操作未完成，请稍后重试'
export async function api<T = Row>(path: string, data?: unknown, cancel?:AbortSignal): Promise<T> {
  const post = data !== undefined
  const raw = data instanceof Blob
  const timeout=AbortSignal.timeout(25000)
  const signal=cancel&&typeof AbortSignal.any==='function'?AbortSignal.any([timeout,cancel]):timeout
  const res = await fetch('/api/v1/' + path, {
    method: post ? 'POST' : 'GET', credentials: 'same-origin', cache: 'no-store',
    headers: { 'x-dn7-request': '1', ...(post ? { 'Content-Type': raw ? 'application/octet-stream' : 'application/json' } : {}) },
    body: post ? (raw ? data : JSON.stringify(data)) : undefined,
    signal
  }).catch(() => { throw new RequestError('network', '无法连接到身份服务，请检查网络后重试') })
  const body = await res.json().catch(() => null)
  if(cancel?.aborted)throw cancel.reason
  if (!res.ok || !body) {
    if(body?.error==='login_required'&&path!=='session/activity')window.dispatchEvent(new Event('session-expired'))
    if(res.status===403&&body?.error==='access_denied'&&path.startsWith('admin/'))window.dispatchEvent(new Event('admin-recheck'))
    const label = res.status === 413 ? '文件过大' : '服务暂时不可用，请稍后重试'
    throw new RequestError(body?.error ?? 'request', body?.message ?? label)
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

export function useAction() {
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const run = async (work: () => Promise<unknown>) => {
    if (busy) return
    setBusy(true); setError('')
    try { await work() } catch (e) { setError(message(e)) } finally { setBusy(false) }
  }
  return { error, busy, run, clear: () => setError('') }
}
export function formObject(el: HTMLFormElement) {
  return Object.fromEntries(new FormData(el).entries()) as Record<string,string>
}
export function date(d: unknown, short = false) {
  if (!d) return '—'
  const time = new Date(String(d))
  if (isNaN(time.valueOf())) return '—'
  return new Intl.DateTimeFormat('zh-CN', {year:'numeric', month:'2-digit', day:'2-digit', ...(short ? {} : {hour:'2-digit',minute:'2-digit'}),hour12:false}).format(time)
}
export function copy(text: string) {
  return navigator.clipboard.writeText(text)
}

function canWebAuthn() {
  if (!window.PublicKeyCredential || !PublicKeyCredential.parseRequestOptionsFromJSON) {
    throw new Error('请在支持安全密钥的新版浏览器中通过 HTTPS 访问')
  }
}
export async function verifyKey(ticket?: string): Promise<Row> {
  canWebAuthn()
  const challenge = await api('auth/key/start', {ticket})
  const publicKey = PublicKeyCredential.parseRequestOptionsFromJSON(challenge.options.publicKey)
  const credential = await navigator.credentials.get({publicKey}) as PublicKeyCredential | null
  if (!credential) throw new Error('未完成安全密钥验证')
  return api('auth/key/finish', {ticket:challenge.ticket, credential:credential.toJSON()})
}
export async function registerKey(data: Row) {
  canWebAuthn()
  const challenge = await api('account/keys/start', data)
  const publicKey = PublicKeyCredential.parseCreationOptionsFromJSON(challenge.options.publicKey)
  const credential = await navigator.credentials.create({publicKey}) as PublicKeyCredential | null
  if (!credential) throw new Error('未完成安全密钥验证')
  return api('account/keys/finish', {ticket:challenge.ticket,label:data.label,credential:credential.toJSON()})
}
export async function proof(user: User, data: Row): Promise<Row> {
  if (user.keys > 0 && (!user.totp_enabled || !data.otp)) {
    const result = await verifyKey()
    return {...data,proof:result.proof}
  }
  return data
}

// Persist preferences only. Login credentials are owned by the identity service.
export function preference(name:string,value?:string): string | null {
  try{
    if(value!==undefined)window.localStorage.setItem(name,value)
    return window.localStorage.getItem(name)
  }catch{return null}
}
