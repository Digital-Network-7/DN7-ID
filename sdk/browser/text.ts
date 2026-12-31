import {deviceLanguage,deviceZone} from '../../web/src/languages.ts'
import {keys} from './keys.ts'

declare const __DN7_SDK_TEXT__:Record<string,string[]>
const entries=new Map(keys.map((k,i)=>[k,i]))
export function environment(){return {language:deviceLanguage(),timezone:deviceZone()}}
export function translate(){
  const locale=__DN7_SDK_TEXT__[deviceLanguage()]
  function tr(value:string):string{
    if(value.startsWith('依次点选')&&value.length>4)return tr('依次点选')+' '+value.slice(4).split('、').map(tr).join(' → ')
    const slot=entries.get(value)
    if(slot===undefined&&locale?.includes(value))return value
    if(slot===undefined)return tr('本次操作未完成，请稍后重试')
    return locale?.[slot]??value
  }
  return tr
}
