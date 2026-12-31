import {useState,type FormEvent,type ReactNode} from 'react'
import {formObject} from './api'
import {tr} from './locale.ts'
import {Notice,OTP,Submit} from './ui'

function masked(address?:string|null){
  const at=address?.lastIndexOf('@')??-1
  if(!address||at<1)return ''
  return (at>1?address[0]:'')+'•••'+address.slice(at)
}

// Keep the first code in this dialog only. The server still checks both
// together, with the same one-time ticket and shared retry limit.
export function EmailCodeForm({both,current,destination,busy,error,clear,submit,children,label}:{
  both:boolean;current?:string|null;destination?:string;busy:boolean;error:string;clear:()=>void
  submit:(values:Record<string,string>)=>void;children:ReactNode;label:string
}){
  const [previous,setPrevious]=useState('')
  const first=both&&!previous
  const name=first?'old_code':'code'
  const address=masked(first?current:destination)
  function send(event:FormEvent<HTMLFormElement>){
    event.preventDefault()
    if(busy)return
    const value=formObject(event.currentTarget)[name]
    if(!/^[0-9]{6}$/.test(value))return
    if(first){clear();setPrevious(value);return}
    submit(both?{old_code:previous,code:value}:{code:value})
  }
  return <form className="stack" onSubmit={send} inert={busy}>
    <p>{tr("请输入邮件中的验证码，10 分钟内有效。")}</p>
    {both&&<small>{first?'1 / 2':'2 / 2'}{address&&<> · <bdi>{address}</bdi></>}</small>}
    <OTP key={name} name={name} id={first?'current-email-code':'new-email-code'}
      label={first?tr("原邮箱验证码"):both?tr("新邮箱验证码"):tr("邮箱验证码")}/>
    {both&&!first&&<button className="text-btn" type="button" onClick={()=>{clear();setPrevious('')}}>{tr("上一步")}</button>}
    {children}
    <Notice>{error}</Notice>
    <Submit busy={busy}>{first?tr('下一步'):label}</Submit>
  </form>
}
