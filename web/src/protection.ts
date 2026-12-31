import {UserFeedback,tr} from './locale.ts'
export type Crop={x:number;y:number;zoom:number;turn:number}
export const initialCrop:Crop={x:0,y:0,zoom:1,turn:0}
const clamp=(value:number,min:number,max:number)=>Math.max(min,Math.min(max,value))

// Units are relative to the width of the crop square, independent of screen pixels.
export function fitCrop(w:number,h:number,crop:Crop){
  if(!Number.isFinite(w+h)||w<=0||h<=0)throw new UserFeedback(tr('无法读取图片尺寸，请重新选择'))
  const zoom=clamp(crop.zoom,1,5)
  const scale=zoom/Math.min(w,h)
  const width=(crop.turn%2?h:w)*scale
  const height=(crop.turn%2?w:h)*scale
  return {turn:crop.turn,zoom,scale,width,height,
    x:clamp(crop.x,(1-width)/2,(width-1)/2),
    y:clamp(crop.y,(1-height)/2,(height-1)/2)}
}
export function turnCrop(c:Crop):Crop{
  return {x:-c.y||0,y:c.x||0,zoom:c.zoom,turn:(c.turn+1)%4}
}
export function scoreLabel(score:number,possible:number){
  return possible>0?Math.floor(100*score/possible)+'%':tr('资料不足')
}
export type Purpose='login'|'register'|'forgot'|'appeal'
export type Verification={stage:'passed'|'click'|'challenge';ticket:string;action:string;expires:number;
  passkey?:{publicKey:PublicKeyCredentialRequestOptionsJSON};email_required?:boolean;method?:'audio'|'rotate'|'pick'|'slide';instruction?:string;image?:string;audio?:string;retry?:boolean}
export function proofStatus(pass:Verification|undefined,action:string,now=Date.now()){
  return !!pass&&pass.action===action&&pass.stage==='passed'&&!!pass.ticket&&now<pass.expires
}
export function answerToggle(order:number[],cell:number){
  if(order.includes(cell))return order.filter(i=>i!==cell)
  return order.length<3?[...order,cell]:order
}
