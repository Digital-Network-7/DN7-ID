import {localInstants,timeZone,tr} from './locale.ts'
import {useMemo,useState} from 'react'
import {Notice} from './ui'
import {Select} from './Select'

export function Deadline({title,hint,required=false}:{title:string;hint:string;required?:boolean}){
  const [value,set]=useState('')
  const options=useMemo(()=>localInstants(value,timeZone),[value,timeZone])
  return <label className="field">{title} · {timeZone}
    <input type="datetime-local" name="until" required={required} value={value} onChange={e=>set(e.target.value)}/>
    {value&&!options.length?<Notice>{tr("当前时区没有这个时刻，请选择其他时间。")}</Notice>:<small>{hint}</small>}
    {options.length>1&&<Select key={value} name="instant" defaultValue="" required>
      <option value="" disabled>{tr("这个时间出现两次，请明确选择。")}</option>
      {options.map((v,i)=><option key={v} value={v}>{i?tr('第二次'):tr('第一次')} · {v.replace('T',' ').slice(0,16)} UTC</option>)}
    </Select>}
  </label>
}
