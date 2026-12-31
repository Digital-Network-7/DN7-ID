// Render only ID-provided challenges. No HTML strings, theme hooks or third-party resources.
import type {Verification} from '../../web/src/protection.ts'
import {translate} from './text.ts'
type Answer=number|number[]|string
// Capture the classic script nonce while the SDK is being evaluated.
const styleNonce=typeof document==='undefined'?'':document.currentScript?.nonce
const styles=`
:host{all:initial;display:block;min-width:0;color-scheme:light dark}
*{box-sizing:border-box}
section{font:500 14px/1.55 system-ui,-apple-system,sans-serif;overflow-wrap:anywhere;--brand:#2559c5;--ink:#1e365d;--bg:#f6f8ff;--edge:#dbe4f3;--ok:#08795f;--alert:#b22235;
 color:var(--ink);background:var(--bg);border:1px solid var(--edge);border-radius:13px;padding:12px 14px;display:grid;gap:12px}
@media(prefers-color-scheme:dark){section{--brand:#a4c4ff;--ink:#e2edff;--bg:#14203a;--edge:#364566;--ok:#68dbc6;--alert:#ffacb8}}
header,footer{display:flex;align-items:center;gap:10px;justify-content:space-between}
header{min-height:26px}
header span:last-child{font-size:11px;white-space:nowrap;color:var(--ink);font-weight:650;letter-spacing:.03em}
.passed header,.passed header span{color:var(--ok)}
.passed{border-color:color-mix(in srgb,var(--ok) 32%,var(--edge))}
section[hidden]{display:none}
p{margin:0;color:var(--alert)}
button,input{font:inherit;min-height:36px;margin:0;padding:6px;border-radius:8px;color:var(--brand);background:transparent;border:0;cursor:pointer;accent-color:var(--brand)}
button:focus-visible,input:focus-visible{outline:3px solid var(--brand);outline-offset:2px}
button{font-weight:650}
button:disabled{opacity:.55;cursor:default}
footer button:last-child{background:#2559c5;color:#fff;padding-inline:16px}
input,audio{width:100%;min-width:0}
input[type=text]{background:var(--bg);border:1px solid var(--edge);font-size:16px}
figure{margin:0;position:relative;overflow:hidden;border-radius:10px;width:100%;aspect-ratio:2;background:#16264a}
figure.rotate{aspect-ratio:1;width:min(70%,200px);margin-inline:auto;border-radius:50%}
img{width:100%;height:100%;display:block;user-select:none;pointer-events:none}
i{position:absolute;top:50%;transform:translateY(-50%);width:14%;aspect-ratio:1;border-radius:4px;border:2px solid white;background:#83aaff9c}
.grid{position:absolute;inset:0;display:grid;grid-template-columns:repeat(3,1fr);grid-template-rows:repeat(2,1fr)}
.grid button{min-height:0;color:white;display:flex;justify-content:start;align-items:start;font:700 13px system-ui;text-shadow:0 1px 2px #0009}
.grid button[aria-pressed=true]{box-shadow:inset 0 0 0 3px white;background:#5294ff33}
.grid button:focus-visible{outline:3px solid #8ef;outline-offset:-4px}
`
export function mountVerify(parent:HTMLElement){
  const marker=document.createElement('div')
  const root=marker.attachShadow({mode:'closed'})
  const sheet=document.createElement('style')
  if(styleNonce)sheet.nonce=styleNonce
  sheet.textContent=styles
  const tr=translate()
  const create=<K extends keyof HTMLElementTagNameMap>(tag:K,text?:string)=>{
    const el=document.createElement(tag)
    if(text)el.textContent=text
    return el
  }
  function button(label:string,run:()=>void){
    const el=create('button',label)
    el.type='button'
    el.addEventListener('click',run)
    return el
  }
  const panel=create('section')
  panel.setAttribute('aria-label','DN7 Verify')
  root.append(sheet,panel)
  parent.appendChild(marker)
  const live=()=>marker.parentNode===parent&&parent.isConnected!==false
  function render(step?:Partial<Verification>,solve?:(answer?:Answer,alternative?:boolean)=>void,problem?:string,restart?:()=>void){
    panel.hidden=false
    const status=step?.stage
    const head=create('header')
    head.setAttribute('role','status')
    const label=status==='passed'?'安全验证已通过':status==='challenge'?'完成安全验证':'正在检查当前环境'
    head.append(restart?button(tr('重新验证'),restart):
      status==='click'?button(tr('点击进行安全验证'),()=>solve?.()):create('span',(status==='passed'?'✓  ':'')+tr(label)),
      create('span','DN7 Verify'))
    panel.className=status||''
    panel.replaceChildren(head)
    if(problem||step?.retry)panel.append(create('p',problem||tr('上次未通过，请完成新的验证。')))
    if(!step||!solve||status!=='challenge')return
    const audio=step.method==='audio',rotate=step.method==='rotate',pick=step.method==='pick'
    const title=tr(step.instruction||'完成安全验证')
    panel.append(create('strong',title))
    let answer:Answer=audio?'':pick?[]:0
    const submit=button(tr('确认验证'),()=>{if(!submit.disabled)solve(answer)})
    submit.disabled=true
    if(audio){
      if(!step.audio?.startsWith('data:audio/wav;base64,'))throw Error('Unsupported audio')
      const sound=create('audio')
      sound.src=step.audio;sound.controls=true;sound.preload='none';sound.setAttribute('aria-label',title)
      const field=create('input')
      field.type='text';field.autocomplete='off';field.inputMode='numeric';field.maxLength=4
      field.setAttribute('aria-label',tr('依次输入四个数字'))
      field.placeholder=tr('依次输入四个数字')
      field.addEventListener('input',()=>{
        answer=field.value=field.value.replace(/[^1-6]/g,'').slice(0,4)
        submit.disabled=field.value.length!==4
      })
      field.addEventListener('keydown',e=>{if(e.key==='Enter'){e.preventDefault();if(!submit.disabled)solve(answer)}})
      panel.append(sound,field)
    }else{
      if(!step.image?.startsWith('data:image/png;base64,')||(!pick&&!rotate&&step.method!=='slide'))throw Error('Unsupported image')
      const frame=create('figure')
      frame.className=step.method!
      const img=create('img')
      img.src=step.image;img.alt='';img.draggable=false
      frame.append(img);panel.append(frame)
      if(pick){
        const grid=create('div')
        grid.className='grid'
        const order:number[]=[]
        answer=order
        const cells=Array.from({length:6},(_,i)=>{
          const cell=button('',()=>{
            if(order.includes(i))order.splice(order.indexOf(i),1)
            else if(order.length<3)order.push(i)
            cells.forEach((c,n)=>{
              c.setAttribute('aria-pressed',String(order.includes(n)))
              c.textContent=order.includes(n)?String(order.indexOf(n)+1):''
            })
            submit.disabled=order.length!==3
          })
          cell.setAttribute('aria-label',tr('位置')+' '+(i+1))
          cell.setAttribute('aria-pressed','false')
          return cell
        })
        grid.append(...cells);frame.append(grid)
      }else{
        const block=create('i')
        const slider=create('input')
        slider.type='range';slider.min='0';slider.max=rotate?'350':'100';slider.step=rotate?'10':'1';slider.value='0'
        slider.setAttribute('aria-label',tr(rotate?'旋转图案':'移动滑块'))
        if(!rotate)frame.append(block)
        slider.addEventListener('input',()=>{
          answer=Number(slider.value);submit.disabled=answer===0
          if(rotate)img.style.transform='rotate('+answer+'deg)'
          else block.style.left=(answer*.86)+'%'
        })
        panel.append(slider)
      }
    }
    const actions=create('footer')
    actions.append(button(tr(audio?'改用图形题':'改用听音题'),()=>solve(undefined,true)),submit)
    panel.append(actions)
  }
  return {render,live,clear:()=>{panel.hidden=true;panel.replaceChildren()},destroy:()=>marker.parentNode?.removeChild(marker)}
}
