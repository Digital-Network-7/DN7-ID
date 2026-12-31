import {RegistrationMark} from './ui'
import {useEffect, useState} from 'react'
import {ArrowRight, ArrowUp, ArrowUpRight, BookOpen, Braces, Cable, CodeXml, FileCheck, Fingerprint, KeyRound, ListChecks, Laptop, Play, ShieldCheck, Terminal, TriangleAlert} from 'lucide-react'
import {Brand, Loading} from './ui'
import {appTypes, type AppType} from './rules'
import {docType,readIssuer} from './docRequests'
import {AddressList,ClaimsGuide,CodeFlow,DebugGuide,ErrorGuide,Extensions,SessionGuide,SetupGuide,Standards} from './DocGuide'
import {Demo} from './DocsDemo'
import {SDKGuide,ModesGuide,VerifyGuide,BackendGuide,AdvancedGuide} from './DocSDK'
import './docs.css'

const internalSections=[
  ['start','快速接入',ListChecks,SetupGuide],
  ['sdk','浏览器 SDK',CodeXml,SDKGuide],
  ['modes','登录与注册',KeyRound,ModesGuide],
  ['verify','DN7 Verify 与二次验证',ShieldCheck,VerifyGuide],
  ['backend','业务后端',Cable,BackendGuide],
  ['debug','本地调试',Laptop,DebugGuide],
  ['extensions','权限与接口参考',Braces,AdvancedGuide],
  ['test','接口测试',Terminal,Demo]
] as const

const sections=[
  ['start','快速接入',ListChecks,SetupGuide],
  ['endpoints','签发方与接入地址',Cable,AddressList],
  ['flow','授权码流程',KeyRound,CodeFlow],
  ['claims','资料与权限',Fingerprint,ClaimsGuide],
  ['sessions','鉴权与退出',ShieldCheck,SessionGuide],
  ['extensions','内部应用扩展',Braces,Extensions],
  ['debug','本地调试',Laptop,DebugGuide],
  ['errors','错误处理',TriangleAlert,ErrorGuide],
  ['test','接口测试',Terminal,Demo],
  ['standards','协议规范',FileCheck,Standards]
] as const

function useSection(){
  const [current,set]=useState('start')
  useEffect(()=>{
    const items=Array.from(document.querySelectorAll<HTMLElement>('[data-guide-section]'))
    const jump=document.getElementById(location.hash.slice(1))
    if(jump?.closest('[data-guide-section]')){
      if(jump instanceof HTMLDetailsElement)jump.open=true
      jump.scrollIntoView()
    }
    const reverse=[...items].reverse()
    let frame=0
    function refresh(){
      frame=0
      const line=(document.querySelector('.doc-bar')?.getBoundingClientRect().bottom??0)+58
      const bottom=window.scrollY+window.innerHeight>=document.documentElement.scrollHeight-2
      const section=bottom?items.at(-1):reverse.find(item=>item.getBoundingClientRect().top<=line)
      set(section?.id??'start')
    }
    function request(){if(!frame)frame=requestAnimationFrame(refresh)}
    request()
    window.addEventListener('scroll',request,{passive:true})
    window.addEventListener('resize',request)
    return ()=>{cancelAnimationFrame(frame);window.removeEventListener('scroll',request);window.removeEventListener('resize',request)}
  },[])
  return current
}

export function Guide({origin,type,retry,embedded=false}:{origin:string;type:AppType;retry?:()=>void;embedded?:boolean}){
  const current=useSection()
  const visible=type==='internal'?internalSections:sections.filter(([id])=>id!=='extensions'&&id!=='debug')
  return <div className={embedded?'docs docs-embedded':'docs'} id="top">
    <a className="doc-skip" href="#start">跳到接入正文</a>
    {!embedded&&<header className="doc-bar"><div>
      <div className="inline"><Brand/><span className="doc-label">技术文档</span></div>
      <div className="actions"><a href="#test" className="text-btn"><Play/>接口测试</a>
        <a className="doc-home" href="/">前往 DN7 ID<ArrowUpRight size={15}/></a></div>
    </div></header>}
    <div className="doc-shell">
      <aside className="doc-index">
        <nav className="doc-switch" aria-label="接入类型">
          {(['internal','authorized'] as const).map(key=>
            <a href={'/docs?type='+key} key={key} aria-current={type===key?'page':undefined}>{appTypes[key]}</a>)}
        </nav>
        <nav className="doc-nav" aria-label="文档目录">
          {visible.map(([id,label,Icon])=>
            <a key={id} href={'#'+id} aria-current={current===id?'location':undefined}><Icon/>{label}</a>)}
        </nav>
      </aside>
      <main className="doc-content">
        <div className="doc-intro">
          <span className="doc-kicker"><CodeXml size={17}/>{type==='internal'?'DN7 ID · JavaScript SDK':'OpenID Connect 1.0'}</span>
          <h1>{appTypes[type]}接入指南</h1>
          <p>{type==='internal'?'只需一个内部应用即可接入统一登录。按页面需要选用静默检查、ID 小窗或自定义表单，业务权限由应用后端判断。':'适用于独立网站和通用 OIDC 插件。用户选择共享的资料，网站按站点标识关联账号，独立管理本地登录。'}</p>
          <div className="actions"><a className="primary" href={type==='internal'?'#sdk':'#endpoints'}>{type==='internal'?'使用 SDK':'查看接入地址'}<ArrowRight/></a>
            <a className="secondary" href="#test"><Terminal/>使用模拟数据测试</a></div>
        </div>
        {retry&&<div role="alert" className="doc-warning">无法读取发现文档。下方暂用当前地址，接入前请先核对签发方。<button className="text-btn" onClick={retry}>重试</button></div>}
        {visible.map(([id,label,Icon,Section])=>
          <section data-guide-section="" key={id} id={id} aria-labelledby={id+'-heading'} tabIndex={-1}>
            <h2 id={id+'-heading'}><Icon size={21}/>{label}</h2>
            <Section type={type} origin={origin}/>
          </section>)}
        <footer><span><BookOpen size={15}/>DN7 ID 技术文档</span>{!embedded&&<RegistrationMark/>}<a href="#top">返回顶部<ArrowUp size={15}/></a></footer>
      </main>
    </div>
  </div>
}

export default function Docs(){
  const type=docType(location.search)
  const [version,retry]=useState(0)
  const [origin,set]=useState<string>()
  useEffect(()=>{
    document.title=appTypes[type]+'接入指南 · DN7 ID 技术文档'
    let active=true
    readIssuer(type).then(value=>{if(active)set(value)},()=>{if(active)set('')})
    return ()=>{active=false}
  },[type,version])
  if(origin===undefined)return <Loading/>
  return <Guide embedded={window.self!==window.top} origin={origin||location.origin} type={type} retry={origin?undefined:()=>retry(v=>v+1)}/>
}
