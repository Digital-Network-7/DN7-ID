import type {TestContext} from 'node:test'

// Small, non-visual host for React DOM. React itself attaches refs, runs layout
// effects, delegates the events and mounts the portal. No browser is required.
export class Host extends EventTarget {
  nodeType=1
  nodeName:string
  tagName:string
  parentNode:Host|null=null
  children:Host[]=[]
  attrs=new Map<string,string>()
  textContent=''
  style={setProperty(){}}
  validity={valid:true}
  disabled=false
  value=''
  selectedIndex=0
  scrollHeight=86
  scrollTop=0
  clientHeight=86
  ownerDocument:Host
  constructor(name:string,doc?:Host){
    super()
    this.nodeName=this.tagName=name.toUpperCase()
    this.ownerDocument=doc??this
  }
  get text(){return this.textContent}
  get options(){return this.children}
  get selectedOptions(){return this.children.slice(this.selectedIndex,this.selectedIndex+1)}
  setAttribute(k:string,v:string){this.attrs.set(k,String(v));if(k==='disabled')this.disabled=true}
  removeAttribute(k:string){this.attrs.delete(k);if(k==='disabled')this.disabled=false}
  appendChild(el:Host){this.children.push(el);el.parentNode=this;return el}
  insertBefore(el:Host,before:Host){this.children.splice(this.children.indexOf(before),0,el);el.parentNode=this;return el}
  all(tag:string):Host[]{return [...(this.tagName===tag.toUpperCase()?[this]:[]),...this.children.flatMap(c=>c.all(tag))]}
  removeChild(el:Host){this.children.splice(this.children.indexOf(el),1);el.parentNode=null;return el}
  createElement(name:string){return new Host(name,this)}
  createElementNS(_ns:string,name:string){return this.createElement(name)}
  createTextNode(text:string){const el=this.createElement('#text');el.nodeType=3;el.textContent=text;return el}
  closest(name:string):Host|null{return this.tagName===name.toUpperCase()?this:this.parentNode?.closest(name)??null}
  contains(el:Host):boolean{return this===el||this.children.some(c=>c.contains(el))}
  focus(){Object.assign(this.ownerDocument,{activeElement:this})}
  getBoundingClientRect(){return {left:20,width:200,top:32,bottom:72}}
  dispatchEvent(e:Event){
    Object.defineProperty(e,'target',{value:this,configurable:true})
    for(let node:Host|null=this;node;node=node.parentNode){
      EventTarget.prototype.dispatchEvent.call(node,e)
      if(!e.bubbles||e.cancelBubble)break
    }
    return !e.defaultPrevented
  }
  fire(type:string,key?:string){
    this.dispatchEvent(Object.assign(new Event(type,{bubbles:true,cancelable:true}),{key}))
  }
}

export function setupHost(t:TestContext){
 const doc=new Host('#document')
 doc.nodeType=9
 const body=doc.appendChild(doc.createElement('body'))
 const win=Object.assign(new EventTarget(),{HTMLIFrameElement:class {},innerHeight:660,document:doc})
 Object.assign(doc,{body,documentElement:{clientWidth:360},defaultView:win,activeElement:body})
 Object.assign(globalThis,{document:doc,window:win,IS_REACT_ACT_ENVIRONMENT:true})
 t.after(()=>{for(const k of ['window','document','IS_REACT_ACT_ENVIRONMENT'])Reflect.deleteProperty(globalThis,k)})
 return {doc,body}
}
