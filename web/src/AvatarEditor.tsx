import {UserFeedback,tr} from './locale.ts'
import {useEffect,useRef,useState,type PointerEvent} from 'react'
import {Camera,ImagePlus,RotateCw,RotateCcw,UserRound} from 'lucide-react'
import {api,message,useAction,useDN7,type Row} from './api'
import {ActionReason,Avatar,Confirm,Dialog,Notice,Spinner} from './ui'
import {avatarPayload,profileNotice} from './rules'
import {fitCrop,turnCrop,initialCrop,type Crop} from './protection'

function draw(canvas:HTMLCanvasElement,image:ImageBitmap,crop:Crop){
  const ctx=canvas.getContext('2d')
  if(!ctx)throw new UserFeedback(tr('浏览器暂不支持图片处理'))
  const fit=fitCrop(image.width,image.height,crop)
  ctx.clearRect(0,0,canvas.width,canvas.height)
  ctx.save()
  ctx.scale(canvas.width,canvas.width)
  ctx.translate(.5+fit.x,.5+fit.y)
  ctx.rotate(fit.turn*Math.PI/2)
  ctx.scale(fit.scale,fit.scale)
  ctx.imageSmoothingEnabled=true
  ctx.imageSmoothingQuality='high'
  ctx.drawImage(image,-image.width/2,-image.height/2)
  ctx.restore()
}
async function exportSquare(image:ImageBitmap,crop:Crop){
  const square=document.createElement('canvas')
  square.width=square.height=256
  draw(square,image,crop)
  const data=await new Promise<Blob|null>(resolve=>square.toBlob(resolve,'image/webp',.9))
  if(!data?.size)throw new UserFeedback(tr('图片处理失败，请重新选择'))
  return avatarPayload(data,false)
}

type Point={x:number;y:number}
function points(list:Map<number,Point>){
  const [a,b]=Array.from(list.values())
  if(!b)return {...a,span:0}
  return {x:(a.x+b.x)/2,y:(a.y+b.y)/2,span:Math.hypot(a.x-b.x,a.y-b.y)}
}
function CropArea({image,crop,change}:{image:ImageBitmap;crop:Crop;change:(c:Crop)=>void}){
  const canvas=useRef<HTMLCanvasElement>(null)
  const touches=useRef(new Map<number,Point>())
  const update=(value:Crop)=>change(fitCrop(image.width,image.height,value))
  useEffect(()=>{
    const id=requestAnimationFrame(()=>{if(canvas.current)draw(canvas.current,image,crop)})
    return ()=>cancelAnimationFrame(id)
  },[image,crop])
  function pointer(e:PointerEvent<HTMLCanvasElement>){
    const active=touches.current
    const point={x:e.clientX,y:e.clientY}
    if(e.type==='pointerdown'){
      if(active.size>=2||e.button!==0)return
      e.currentTarget.setPointerCapture(e.pointerId)
      active.set(e.pointerId,point)
    }else if(e.type==='pointermove'&&active.has(e.pointerId)){
      const before=points(active)
      active.set(e.pointerId,point)
      const next=points(active)
      const rect=e.currentTarget.getBoundingClientRect()
      const zoom=Math.min(5,Math.max(1,crop.zoom*(before.span>1?next.span/before.span:1)))
      const ratio=zoom/crop.zoom
      const x=(before.x-rect.left)/rect.width-.5
      const y=(before.y-rect.top)/rect.height-.5
      update({...crop,zoom,x:x+(crop.x-x)*ratio+(next.x-before.x)/rect.width,y:y+(crop.y-y)*ratio+(next.y-before.y)/rect.height})
    }else if(e.type!=='pointermove')active.delete(e.pointerId)
  }
  return <>
    <div className="crop-view"><canvas tabIndex={0} width="640" height="640" ref={canvas}
      aria-label={tr("裁剪预览，可拖动或用方向键移动图片")}
      onPointerDown={pointer} onPointerMove={pointer} onPointerUp={pointer}
      onPointerCancel={pointer} onLostPointerCapture={pointer}
      onKeyDown={e=>{
        const directions:Record<string,number[]>={ArrowLeft:[-1,0],ArrowRight:[1,0],ArrowUp:[0,-1],ArrowDown:[0,1]}
        const vector=directions[e.key]
        if(vector){e.preventDefault();update({...crop,x:crop.x+vector[0]*.02,y:crop.y+vector[1]*.02})}
      }}/></div>
    <div className="crop-tools">
      <button type="button" className="icon" title={tr("旋转 90°")} aria-label={tr("顺时针旋转")} onClick={()=>update(turnCrop(crop))}><RotateCw/></button>
      <input className="desk-range" type="range" min="1" max="5" step=".01" value={crop.zoom} aria-label={tr("缩放图片")}
        onChange={e=>update({...crop,zoom:e.target.valueAsNumber})}/>
      <button type="button" className="icon" title={tr("重置裁剪")} aria-label={tr("重置裁剪")} onClick={()=>update(initialCrop)}><RotateCcw/></button>
    </div>
    <small>{tr("拖动调整位置，双指或滑动缩放。圆圈内是头像的显示范围。")}</small>
  </>
}

export function AvatarMenu({choose,reset}:{choose:()=>void;reset:()=>void}){
  return <div className="avatar-options" role="group" aria-label={tr("头像操作")}>
    <button type="button" onClick={choose}><ImagePlus/>{tr("更换头像")}</button>
    <button type="button" onClick={reset}><UserRound/>{tr("恢复默认头像")}</button>
  </div>
}
export function AvatarPicker({user,updated,adminUserId}:{user:Row;updated:()=>Promise<void>;adminUserId?:number}){
  const {broadcast}=useDN7()
  const wrap=useRef<HTMLDivElement>(null)
  const button=useRef<HTMLButtonElement>(null)
  const input=useRef<HTMLInputElement>(null)
  const id=useRef(0)
  const [menu,setMenu]=useState(false)
  const [reset,setReset]=useState(false)
  const [reason,setReason]=useState('')
  const [file,setFile]=useState<File>()
  const [error,setError]=useState('')
  const [bitmap,setBitmap]=useState<ImageBitmap>()
  const [crop,setCrop]=useState<Crop>(initialCrop)
  const action=useAction()
  function pick(){setMenu(false);input.current?.click()}
  function close(){if(!action.busy){setReason('');setReset(false);setFile(undefined);setBitmap(undefined);action.clear()}}
  useEffect(()=>{
    if(!menu)return
    function outside(event:Event){if(!wrap.current?.contains(event.target as Node))setMenu(false)}
    document.addEventListener('pointerdown',outside)
    document.addEventListener('focusin',outside)
    return ()=>{document.removeEventListener('pointerdown',outside);document.removeEventListener('focusin',outside)}
  },[menu])
  useEffect(()=>{
    if(!file)return
    const current=++id.current
    let image:ImageBitmap|undefined
    const decode=async()=>{
      if(typeof createImageBitmap==='undefined')throw new UserFeedback(tr('当前浏览器不支持本地图片解码，请更新浏览器'))
      if(file.type==='image/svg+xml')throw new UserFeedback(tr('请使用照片或位图格式'))
      let source=await createImageBitmap(file)
      if(id.current!==current){source.close();return}
      const factor=4096/Math.max(source.width,source.height)
      if(factor<1&&Math.min(source.width,source.height)*factor>=512){
        try{
          const small=await createImageBitmap(source,{resizeWidth:Math.round(source.width*factor),resizeHeight:Math.round(source.height*factor),resizeQuality:'high'})
          source.close();source=small
        }catch{/* A browser without bitmap resizing can still draw the original. */}
      }
      if(id.current!==current){source.close();return}
      image=source
      setBitmap(source)
    }
    void decode().catch(e=>{
      if(current===id.current)setError(e instanceof DOMException?tr('无法读取这张图片，请更换格式或选择另一张图片'):message(e))
    })
    return ()=>{id.current++;image?.close()}
  },[file])
  function save(useDefault:boolean){
    void action.run(async()=>{
      if(adminUserId&&!reason.trim())throw new UserFeedback(tr('请填写原因'))
      const blob=useDefault?avatarPayload(undefined,true):bitmap?await exportSquare(bitmap,crop):undefined
      if(!blob)throw new UserFeedback(tr('请先选择可用的图片'))
      await api(adminUserId?'admin/users/'+adminUserId+'/avatar':'account/avatar',blob,undefined,adminUserId?reason.trim():undefined)
      broadcast('profile')
      setReason('');setReset(false);setFile(undefined);setBitmap(undefined)
      await updated()
    })
  }
  const title=user.avatar?tr('修改头像'):tr('上传头像')
  return <div className="avatar-picker" ref={wrap} onKeyDown={e=>{
    if(menu&&e.key==='Escape'){setMenu(false);button.current?.focus()}
  }}>
    <input ref={input} type="file" hidden accept="image/jpeg,image/webp,image/png,image/avif,image/gif,image/heic,image/heif"
      aria-label={tr("选择头像文件")} onChange={e=>{
        const file=e.target.files?.[0];e.target.value=''
        if(!file)return
        action.clear();setBitmap(undefined);setCrop(initialCrop);setError('');setFile(file)
      }}/>
    <button type="button" ref={button} className="profile-avatar" aria-label={title} title={title}
      aria-expanded={user.avatar?menu:undefined} onClick={()=>user.avatar?setMenu(!menu):pick()}>
      <Avatar user={user} large/><span className="camera"><Camera/></span>
    </button>
    {menu&&user.avatar&&<AvatarMenu choose={pick} reset={()=>{setMenu(false);action.clear();setReset(true)}}/>}
    {reset&&<Confirm title={tr("恢复默认头像")} label={tr("确认恢复")} close={close} busy={action.busy} error={action.error} accept={()=>save(true)}>
        {adminUserId&&<><p>{tr("正在操作")} {user.nickname} · DN7-ID: {adminUserId}</p><ActionReason onChange={setReason}/></>}
        {tr("当前头像将被移除，应用下次读取头像时会获得默认头像。")}
    </Confirm>}
    {file&&<Dialog title={tr("裁剪头像")} close={close}>
      <div className="stack">
        {adminUserId&&<><p>{tr("正在操作")} {user.nickname} · DN7-ID: {adminUserId}</p><ActionReason onChange={setReason}/></>}
        {bitmap?<CropArea image={bitmap} crop={crop} change={setCrop}/>:error?<Notice>{error}</Notice>:<div className="empty"><Spinner/>{tr("正在本地处理图片")}</div>}
        <p className="callout">{tr("原图仅在本机处理。")}{tr(profileNotice)}</p>
        <Notice>{action.error}</Notice>
        <div className="between">
          <button type="button" disabled={action.busy} className="text-btn" onClick={pick}>{tr("重新选图")}</button>
          <button type="button" className="primary" disabled={!bitmap||action.busy} onClick={()=>save(false)}>{action.busy&&<Spinner/>}{tr("保存并同步")}</button>
        </div>
      </div>
    </Dialog>}
  </div>
}
