export const languages={
  'zh-CN':'简体中文','zh-TW':'繁體中文',en:'English',ja:'日本語',ko:'한국어',fr:'Français',
  de:'Deutsch',es:'Español',pt:'Português',ru:'Русский'
} as const
export type Language=keyof typeof languages
export function matchLanguage(tags:readonly string[]):Language{
  for(const tag of tags){
    try{
      const {language,script,region}=new Intl.Locale(tag)
      if(language==='zh'){
        if(script==='Hans')return 'zh-CN'
        return script==='Hant'||['TW','MO','HK'].includes(region||'')?'zh-TW':'zh-CN'
      }
      if(Object.hasOwn(languages,language))return language as Language
    }catch{/* Ignore malformed preferences. */}
  }
  return 'en'
}
export const deviceLanguage=()=>matchLanguage(navigator.languages?.length?navigator.languages:[navigator.language])
export const deviceZone=()=>Intl.DateTimeFormat().resolvedOptions().timeZone||'UTC'
export let language:Language='zh-CN'
export let timeZone='UTC'
export class UserFeedback extends Error {}
const formats=new Map<string,Intl.DateTimeFormat>()
export function separator(){return language.startsWith('zh')||language==='ja'?'、':', '}
export function stopMark(){return language.startsWith('zh')||language==='ja'?'。':'.'}
export function formatNumber(n:number){return n.toLocaleString(language)}
let messages:Record<string,string>={}
let revision=0
const listeners=new Set<()=>void>()
export const subscribe=(listener:()=>void)=>{listeners.add(listener);return ()=>{listeners.delete(listener)}}
export const snapshot=()=>language+'@'+timeZone
export function tr(source:string){
  if(!source||language==='zh-CN')return source
  const key=source.trim()
  const target=Object.hasOwn(messages,key)?messages[key]:undefined
  return target?source.replace(key,()=>target):source
}
export function interpolate(template:string,params:Record<string,number>){
  return tr(template).replace(/\{(\w+)\}/g,(raw,key)=>Object.hasOwn(params,key)?formatNumber(params[key]):raw)
}
// Apply only to fixed UI dictionaries. Never walk response data or form values.
export function labels<T extends object>(source:T):T{
  const cache=new WeakMap<object,object>()
  function wrap(item:object):object{
    if(cache.has(item))return cache.get(item)!
    const value=new Proxy(item,{get(target,key,receiver){
      const v=Reflect.get(target,key,receiver)
      if(typeof v==='string')return tr(v)
      if(v&&typeof v==='object'&&(Array.isArray(v)||Object.getPrototypeOf(v)===Object.prototype)&&!('$$typeof' in v))return wrap(v)
      return v
    }})
    cache.set(item,value)
    return value
  }
  return wrap(source) as T
}
async function languagePack(lang:Language):Promise<Record<string,string>>{
  if(lang==='zh-CN')return {}
  let deadline:ReturnType<typeof setTimeout>|undefined
  try{
    const data=await Promise.race([
      import(`./i18n/${lang}.json`),
      new Promise<never>((_,reject)=>{deadline=setTimeout(()=>reject(new Error()),5000)})
    ])
    return data.default
  }finally{clearTimeout(deadline)}
}
export async function applyBrowserLocale(){
  const id=++revision
  const lang=deviceLanguage()
  let zone=deviceZone()
  if(zone!==timeZone){
    try{new Intl.DateTimeFormat('en',{timeZone:zone})}catch{zone='UTC'}
  }
  let selected=lang
  let pack=messages
  if(lang!==language){
    try{pack=await languagePack(lang)}catch{
      try{pack=await languagePack('en');selected='en'}catch{pack={};selected='zh-CN'}
    }
  }
  if(id!==revision)return
  const changed=language!==selected||timeZone!==zone
  language=selected;timeZone=zone;messages=pack
  document.documentElement.lang=language
  document.title='DN7 ID · '+tr('第七网络统一账号')
  const reload=document.querySelector('.dn7-reload')
  if(reload)reload.textContent=tr('重新加载')
  if(changed){formats.clear();for(const fn of listeners)fn()}
}

export function date(value:unknown,short=false){
  if(!value)return '—'
  const d=value instanceof Date?value:new Date(String(value))
  if(!Number.isFinite(d.valueOf()))return '—'
  const k=short?'date':'datetime'
  if(!formats.has(k))formats.set(k,new Intl.DateTimeFormat(language,{
    timeZone,year:'numeric',month:'2-digit',day:'2-digit',...(short?{}:{hour:'2-digit',minute:'2-digit'})
  }))
  return formats.get(k)!.format(d)
}
export function trendDay(day:string){
  if(!formats.has('trend'))formats.set('trend',new Intl.DateTimeFormat(language,{timeZone:'UTC',month:'numeric',day:'numeric'}))
  return formats.get('trend')!.format(new Date(day+'T00:00:00Z'))
}

function wallParts(time:number,zone:string){
  const fmt=new Intl.DateTimeFormat('en-GB',{timeZone:zone,hourCycle:'h23',
    year:'numeric',month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit'})
  return Object.fromEntries(fmt.formatToParts(time).map(p=>[p.type,p.value]))
}
export function chinaMonth(d:Date){
  const p=wallParts(d.valueOf(),'Asia/Shanghai')
  return p.year+'-'+p.month
}
// Collect offsets on both sides of a local time change. Accept only exact round
// trips, so missing civil times cannot silently slide forward by an hour.
export function localInstants(text:string,zone:string){
  if(!/^\d{4}-\d\d-\d\dT\d\d:\d\d$/.test(text))return []
  const nominal=Date.parse(text+':00Z')
  if(!Number.isFinite(nominal)||new Date(nominal).toISOString().slice(0,16)!==text)return []
  function wall(t:number){
    const p=wallParts(t,zone)
    return Date.parse(p.year+'-'+p.month+'-'+p.day+'T'+p.hour+':'+p.minute+':00Z')
  }
  const offsets=[-36,0,36].map(h=>{const t=nominal+h*3600000;return wall(t)-t})
  return [...new Set(offsets)].map(offset=>nominal-offset).filter(t=>wall(t)===nominal)
    .sort((a,b)=>a-b).map(t=>new Date(t).toISOString())
}
export function chosenInstant(form:Record<string,string>){
  if(!form.until)return null
  const candidates=localInstants(form.until,timeZone)
  if(!candidates.length)throw new UserFeedback(tr('当前时区没有这个时刻，请选择其他时间。'))
  if(candidates.length===1)return candidates[0]
  if(!candidates.includes(form.instant))throw new UserFeedback(tr('这个时间出现两次，请明确选择。'))
  return form.instant
}

export function challengeText(text=''){
  if(language==='zh-CN')return text
  if(text.startsWith('依次点选'))return tr('依次点选')+' '+text.slice(4).split('、').map(tr).join(' → ')
  const parts=/^数字依次为 (.+)。请按顺序填写第 (.+) 位数字。$/.exec(text)
  return parts?tr('数字依次为')+' '+parts[1].replaceAll('、',' · ')+' — '+tr('请按顺序填写以下位置的数字')+' '+parts[2].replaceAll('、',' → '):tr(text)
}
