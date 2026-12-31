// DN7 ID · first-party applications. Only the application's backend can redeem a receipt.
import {upgradeError} from './messages.ts'
import {wire} from './protocol.ts'
import {session} from './state.ts'
import {signingOut} from './logout.ts'
import type {Data,Endpoint} from './transport.ts'
type Action='login'|'logout'
type Screen='login'|'signup'
type Ticket={frame:string;request:string;action:Action}
type Outcome={status:string;receipt?:string;dn7_watch?:unknown}
type Theme=Record<string,string>
export type FrameOptions={
  start:Endpoint;complete:Endpoint;container?:HTMLElement;theme?:Theme;
  fallback?:(v:{action:Action;screen_hint:Screen})=>unknown;isGuest?:()=>boolean;
  saveWatch?:Endpoint;checkWatch?:Endpoint;onWatchResult?:(v:Outcome)=>unknown;
  onResize?:(height:number)=>unknown;onOpen?:(v:{action:Action})=>unknown;onClose?:(v:{action:Action})=>unknown
}
export function frames(host:Window) {
  'use strict'
  const issuer = 'https://id.dn7.cn'
  const opaque = (value:unknown):value is string => typeof value === 'string' && /^[A-Za-z0-9_-]{43}$/.test(value)
  const result = (status:string):Outcome => ({status})
  const refusal = (value:unknown):value is string => typeof value==='string'&& ['access_denied', 'login_required', 'interaction_required'].includes(value)
  function descriptor(value:Data, action:Action) {
    const {origin, frame, request} = value
    if (origin !== host.location.origin || value.action !== action || !opaque(request) ||
        frame !== issuer + '/embed/' + action + '?request=' + request) throw Error('Invalid DN7 ID request')
    return {frame, request, action}
  }

  function themeValues(input?:Theme) {
    const theme:Theme = {}
    for (const key of ['--dn7-accent', '--dn7-text', '--dn7-surface']) {
      const value = input?.[key]
      if (typeof value === 'string' && /^#[0-9a-f]{6}$/i.test(value)) theme[key] = value
    }
    for (const [key, min, max] of [['--dn7-radius', 0, 24], ['--dn7-gap', 8, 24], ['--dn7-font-size', 14, 20]] as const) {
      const value = input?.[key]
      if (typeof value !== 'string' || !/^(0|[1-9]\d?)px$/.test(value)) continue
      const n = parseInt(value, 10)
      if (n >= min && n <= max) theme[key] = value
    }
    return theme
  }

  async function post(url:string, body:Data, signal:AbortSignal, silent = false) {
    if (typeof url !== 'string' || !url.trim()) throw Error('Missing DN7 ID endpoint')
    const to = new URL(url, host.location.href)
    if (to.protocol !== 'https:' || to.origin !== (silent ? issuer : host.location.origin) ||
        to.username || to.password || to.hash)
      throw Error('Invalid DN7 ID endpoint')
    const controller = new AbortController()
    const stop = () => controller.abort()
    const timer = setTimeout(stop, 15000)
    signal.addEventListener('abort', stop)
    try {
      signal.throwIfAborted()
      const response = await fetch(to.href, {method:'POST', credentials:silent ? 'include' : 'same-origin',
        cache:'no-store', redirect:'error', referrerPolicy:'strict-origin', headers:{'Content-Type':'application/json'},
        body:JSON.stringify(body), signal:controller.signal})
      const data = response.status === 204 ? {} : await response.json()
      if (!response.ok || data?.error) {
        const status = data?.error || data?.status
        throw Object.assign(Error('DN7 ID request failed'), {status:refusal(status)||status==='sdk_required' ? status : 'failed'})
      }
      return data
    } finally {
      clearTimeout(timer)
      signal.removeEventListener('abort', stop)
    }
  }

  function create(options:FrameOptions) {
    const {container, start, complete, fallback, isGuest, saveWatch, checkWatch} = options
    const {protocol, hostname} = host.location
    if (host.top !== host || protocol !== 'https:' || hostname === 'id.dn7.cn' ||
        !/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*dn7\.cn$/.test(hostname))
      throw Error('DN7 ID requires a registered first-party HTTPS origin')
    const bus=session(host)
    let current:AbortController|undefined, sendTheme:(()=>void)|undefined, theme=themeValues(options.theme)
    const unbind=bus.interrupt(()=>{signedIn=bus.getSnapshot().status==='signed_in';close()})
    let destroyed = false, signedIn = false
    const guest = () => !bus.getSnapshot().paused && !signedIn && (!isGuest || isGuest() === true)
    const canWatch = !!(saveWatch && checkWatch && typeof isGuest === 'function')
    async function call(method:Endpoint|undefined,body:Data,signal:AbortSignal){
      if(!method)throw Error('Missing DN7 ID endpoint')
      const reply=await (typeof method==='function'?method(body):post(method,body,signal))
      if(reply===false)throw Error('Rejected by application')
      return (reply??{}) as Data
    }

    function close() {
      const previous = current
      current = undefined
      previous?.abort()
    }

    function open({frame, request, action}:Ticket, signal:AbortSignal) {
      return new Promise<Outcome>(resolve => {
        const element = document.createElement('iframe')
        element.title = 'DN7 ID'
        element.src = frame
        element.referrerPolicy = 'no-referrer'
        if (action === 'login') element.allow = 'publickey-credentials-get ' + issuer
        element.width = '100%'
        element.height = '480'
        element.style.border = '0'
        element.style.display = 'block'
        let ready = false, closed = false, retry:ReturnType<typeof setInterval>|undefined
        const timeout = setTimeout(() => finish('fallback'), 15000)
        const send = (data:Data) => element.contentWindow?.postMessage({...data, request}, issuer)
        const init = () => send({type:'dn7:init',...wire})
        const publish = () => {
          if (ready && action === 'login') send({type:'dn7:theme', theme})
        }
        const cancel = () => finish('cancelled')
        function finish(status:string, receipt?:string) {
          if (closed) return
          closed = true
          clearTimeout(timeout)
          clearInterval(retry)
          signal.removeEventListener('abort', cancel)
          host.removeEventListener('message', receive)
          element.remove()
          sendTheme = undefined
          resolve({status, receipt})
          options.onClose?.({action})
        }
        function receive(event:MessageEvent) {
          const data = event.data
          if (closed || event.origin !== issuer || !event.source || event.source !== element.contentWindow ||
              data?.request !== request) return
          if (!ready) {
            if (data.type !== 'dn7:ready') return
            ready = true
            clearInterval(retry)
            clearTimeout(timeout)
            publish()
            return
          }
          switch (data.type) {
            case 'dn7:resize':
              if (Number.isInteger(data.height) && data.height > 0 && data.height <= 4096) {
                element.height = String(data.height)
                options.onResize?.(data.height)
              }
              break
            case 'dn7:cancel': finish('cancelled'); break
            case 'dn7:denied': finish('access_denied'); break
            case 'dn7:fallback': finish('fallback'); break
            case 'dn7:complete':
              if (opaque(data.receipt)) finish('complete', data.receipt)
          }
        }
        sendTheme = publish
        host.addEventListener('message', receive)
        signal.addEventListener('abort', cancel)
        element.addEventListener('error', () => finish('fallback'))
        element.addEventListener('load', () => {
          if (closed || ready) return
          clearInterval(retry)
          retry = setInterval(init, 500)
          init()
        })
        try {
          if(!container)throw Error('Missing DN7 ID container')
          container.appendChild(element)
          options.onOpen?.({action})
        } catch { finish('fallback') }
      })
    }

    // The app keeps the watch ticket server-side. A change is only a reason
    // to start a fresh silent request, never a sign-in result.
    function observe(signal:AbortSignal) {
      let timer:ReturnType<typeof setTimeout>|undefined, pending = false, changed = false
      const expiry = Date.now() + 12 * 3600 * 1000
      function stop() {
        clearTimeout(timer)
        document.removeEventListener('visibilitychange', schedule)
        signal.removeEventListener('abort', stop)
      }
      function schedule() {
        clearTimeout(timer)
        if (signal.aborted || !guest() || Date.now() >= expiry) return stop()
        if (!document.hidden && !pending) timer = setTimeout(check, changed ? 0 : 25000)
      }
      async function check() {
        if (signal.aborted || !guest() || Date.now() >= expiry) return stop()
        if (document.hidden) return
        pending = true
        try {
          if (!changed) {
            const response = await call(checkWatch, {}, signal)
            if (typeof response?.changed !== 'boolean') return stop()
            changed = response.changed
          }
          if (changed && !document.hidden && !signal.aborted && guest()) {
            stop()
            const outcome = await run('login', 'login', true, false)
            options.onWatchResult?.(outcome)
            return
          }
        } catch { return stop() }
        pending = false
        schedule()
      }
      signal.addEventListener('abort', stop)
      document.addEventListener('visibilitychange', schedule)
      schedule()
    }

    async function run(action:Action, screen_hint:Screen, silent:boolean, interactive:boolean):Promise<Outcome> {
      if (destroyed || signingOut(host) || silent && !guest()) return result('skipped')
      close()
      current = new AbortController()
      const {signal} = current
      const stale = () => signal.aborted || silent && !guest()
      const useFallback = async () => {
        if (stale()) return result('cancelled')
        if (!interactive || !fallback) return result('failed')
        try {
          await fallback({action, screen_hint})
          return result('fallback')
        } catch { return result('failed') }
      }
      let finishing = false
      try {
        const params = {action, screen_hint, silent, dn7_watch:silent && !interactive && canWatch}
        const raw = await call(start, params, signal)
        if (stale()) return result('cancelled')
        if (refusal(raw?.error)) return result(raw.error)
        if (refusal(raw?.status)) return result(raw.status)
        const ticket = descriptor(raw, action)
        const {request} = ticket
        let response:Outcome|undefined, usedSilent = silent
        if (silent) {
          try {
            response = await post(issuer + '/api/v1/auth/silent', {request,...wire}, signal, true)
          } catch (error) {
            const code=(error as Data)?.status
            if (code==='sdk_required')return {status:'failed',...upgradeError()}
            if (refusal(code)) response = result(code)
            else if (!interactive) throw error
          }
          if (stale()) return result('cancelled')
          if (response?.status === 'access_denied') return result('access_denied')
          if (!interactive && response?.status !== 'complete') {
            if (response?.status === 'login_required' && params.dn7_watch &&
                typeof response.dn7_watch === 'string' && response.dn7_watch) {
              try {
                await call(saveWatch, {dn7_watch:response.dn7_watch}, signal)
                if (!stale()) observe(signal)
              } catch { /* The public page remains usable without synchronization. */ }
            }
            return result(refusal(response?.status) ? response!.status : 'failed')
          }
        }
        if (response?.status !== 'complete') {
          usedSilent = false
          response = await open(ticket, signal)
          if (stale()) return result('cancelled')
          if (response.status === 'fallback') return useFallback()
          if (response.status !== 'complete') return result(response.status)
        }
        if (!opaque(response.receipt)) throw Error('Invalid DN7 ID receipt')
        finishing = true
        const body = {request, receipt:response.receipt}
        const done = await call(complete, typeof complete === 'function' ? {...body, action, silent:usedSilent} : body, signal)
        if (signal.aborted) return result('cancelled')
        if (refusal(done?.error)) return result(done.error)
        if (refusal(done?.status)) return result(done.status)
        if (done?.error || done?.status && done.status !== 'complete') return result('failed')
        signedIn = action === 'login'
        bus.publish(signedIn?'signed_in':'signed_out')
        return result('complete')
      } catch (error) {
        if (stale()) return result('cancelled')
        const failure=error as Data
        if (failure?.status==='sdk_required')return {status:'failed',...upgradeError()}
        if (refusal(failure?.error)) return result(failure.error)
        if (refusal(failure?.status)) return result(failure.status)
        // Never start a second flow after sending a receipt for redemption.
        return finishing ? result('failed') : useFallback()
      }
    }

    return Object.freeze({
      init: (config:{protected?:boolean;silent?:boolean} = {}) => config.protected || config.silent ?
        run('login', 'login', true, !!config.protected) : Promise.resolve(result('skipped')),
      login: () => run('login', 'login', false, true),
      register: () => run('login', 'signup', false, true),
      logout: () => run('logout', 'login', false, true),
      setTheme(value:Theme) { theme = themeValues(value); sendTheme?.() },
      close,
      destroy() { destroyed = true; unbind(); close() }
    })
  }
  return create
}
