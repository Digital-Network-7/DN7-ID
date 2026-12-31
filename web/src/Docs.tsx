import {ProtocolGuide} from './DocProtocol'
import {RegistrationMark} from './ui'
import {Simulator,SignoutGuide} from './DocLab'
import {version} from '../../sdk/browser/protocol.ts'
import {useEffect, useState} from 'react'
import {LogOut, Search, Workflow, ArrowRight, ArrowUp, ArrowUpRight, BookOpen, Braces, Cable, CodeXml, FileCheck, Fingerprint, KeyRound, ListChecks, Laptop, Play, ShieldCheck, Terminal, TriangleAlert} from 'lucide-react'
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
  ['logout','全域退出',LogOut,SignoutGuide],
  ['backend','后端 SDK 与协议',Cable,BackendGuide],
  ['debug','本地调试',Laptop,DebugGuide],
  ['extensions','权限与接口参考',Braces,AdvancedGuide],
  ['protocol','应用身份与用户委托',FileCheck,ProtocolGuide],
  ['simulator','SDK 交互模拟',Workflow,Simulator],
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
  const [query,setQuery]=useState('')
  const [expanded,expand]=useState(false)
  const internal=type==='internal'
  const visible=type==='internal'?internalSections:sections.filter(([id])=>id!=='extensions'&&id!=='debug')
  const filtered=visible.filter(([id,label])=>(label+' '+id).toLowerCase().includes(query.trim().toLowerCase()))
  const active=visible.find(([id])=>id===current)
  return <div className={embedded?'docs docs-embedded':'docs'} id="top">
    <a className="doc-skip" href="#start">跳到接入正文</a>
    {!embedded&&<header className="doc-bar"><div>
      <div className="inline"><Brand/><span className="doc-label">技术文档</span></div>
      <div className="actions"><a href="#test" className="text-btn"><Play/>接口测试</a>
        <a className="doc-home" href="/">前往 DN7 ID<ArrowUpRight size={15}/></a></div>
    </div></header>}
    <div className="doc-shell">
      <aside className="doc-index" data-expanded={expanded}>
        <nav className="doc-switch" aria-label="接入类型">
          {(['internal','authorized'] as const).map(key=>
            <a href={'/docs?type='+key} key={key} aria-current={type===key?'page':undefined}>{appTypes[key]}</a>)}
        </nav>
        <button type="button" aria-expanded={expanded} aria-controls="guide-links" className="doc-outline" onClick={()=>expand(!expanded)}><BookOpen size={16}/> 文档目录 <span>{active?.[1]}</span></button>
        <label className="doc-search"><Search size={15}/><input type="search" value={query} onChange={e=>setQuery(e.currentTarget.value)} placeholder="筛选目录" aria-label="筛选目录"/></label>
        <nav id="guide-links" className="doc-nav" aria-label="文档目录">
          {!filtered.length&&<span role="status">没有匹配的章节</span>}
          {filtered.map(([id,label,Icon])=>
            <a key={id} onClick={()=>expand(false)} href={'#'+id} aria-current={current===id?'location':undefined}><Icon/>{label}</a>)}
        </nav>
        {internal&&<div className="doc-release"><span>DN7 ID · v{version}</span><a href="https://github.com/Digital-Network-7/DN7-ID/blob/main/docs/内部应用迁移.md">接入迁移指南<ArrowUpRight size={13}/></a></div>}
      </aside>
      <main className="doc-content">
        <div className="doc-intro">
          <div className="doc-lead">
            <span className="doc-kicker"><CodeXml size={17}/>{internal?'DN7 ID SDK · v'+version:'OpenID Connect 1.0'}</span>
            <h1>{appTypes[type]}接入指南</h1>
            <p>{internal?'用一个应用接入统一登录和退出。浏览器使用在线 SDK，后端可选 Rust SDK，业务权限由应用决定。':'为独立网站和通用插件配置 OIDC。用户选择共享资料，网站独立管理本地会话。'}</p>
            <div className="actions"><a className="primary" href={internal?'#sdk':'#endpoints'}>{internal?'生成代码':'查看接入地址'}<ArrowRight/></a>
            <a className="secondary" href={internal?'#simulator':'#test'}><Terminal/>{internal?'运行模拟':'接口测试'}</a></div>
          </div>
          <div className="doc-journey" aria-label="接入步骤">
            {(internal?[['sdk','浏览器','在线 SDK'],['backend','应用后端','Rust / HTTP'],['logout','DN7 ID','统一会话']]:
              [['endpoints','发现文档','Issuer'],['flow','授权码交换','PKCE'],['sessions','本站会话','Session']]).map(([id,title,subtitle],index)=>
              <a key={id} href={'#'+id}><span>0{index+1}</span><strong>{title}</strong><small>{subtitle}</small></a>)}
          </div>
        </div>
        {retry&&<div role="alert" className="doc-warning">无法读取发现文档。下方暂用当前地址，接入前请先核对签发方。<button className="text-btn" onClick={retry}>重试</button></div>}
        {visible.map(([id,label,Icon,Section],index)=>
          <section data-guide-section="" key={id} id={id} aria-labelledby={id+'-heading'} tabIndex={-1}>
            <h2 id={id+'-heading'}><Icon size={21}/>{label}<a href={'#'+id} aria-label={'定位到'+label}>{String(index+1).padStart(2,'0')}</a></h2>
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
