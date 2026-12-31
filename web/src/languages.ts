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
