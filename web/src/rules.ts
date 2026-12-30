export function safeNext(path: string | null): string {
  if (!path || !/^\/(?:account|admin|authorize)(?:[/?]|$)/.test(path) || /[\\\x00-\x1f]/.test(path)) return '/account/'
  const url = new URL(path, 'https://id.dn7.cn')
  if (url.origin !== 'https://id.dn7.cn' || !/^\/(?:account|admin|authorize)(?:\/|$)/.test(url.pathname)) return '/account/'
  return url.pathname+url.search
}

export function adminView(path: string, owner: boolean): string {
  if (!owner) return 'denied'
  return path.split('/')[2] || 'overview'
}

export function validateRegistration(username: string, nickname: string, password: string, confirm: string, accepted: boolean): string {
  if(!/^[a-zA-Z0-9_]{3,20}$/.test(username)||/^\d+$/.test(username)) return '用户名需为 3 至 20 位英文字母、数字或下划线，不能全为数字'
  if(!nickname.trim()) return '请填写昵称'
  if([...password].length < 6||[...password].length>128) return '密码需为 6 至 128 个字符'
  if(confirm!==password) return '两次输入的密码不一致'
  if(!accepted) return '请先阅读并同意用户协议和隐私政策'
  return ''
}

// The avatar endpoint treats an empty request body as a reset.
export function avatarPayload(file:Blob|undefined,reset:boolean):Blob {
  if(!file&&reset) return new Blob([])
  if(!file) throw new Error('请选择头像')
  if(!file.size) throw new Error('头像不能是空文件')
  if(file.size>2*1024*1024) throw new Error('头像最大 2 MB')
  return file
}

// Only the opaque first-party authorization request travels to the next page.
// Email verification material remains in tab-local memory or session storage.
export function signupEmailPath(target:string, ready:boolean):string{
  const request=/^\/authorize\?request=([a-zA-Z0-9_-]{43})$/.exec(safeNext(target))?.[1]
  return '/account/security?'+(ready?'verify=1':'pending=1')+(request?'&request='+request:'')
}
export function signupReturn(search:string):string|null{
  const params=new URLSearchParams(search)
  if(params.get('pending')!=='1'&&params.get('verify')!=='1')return null
  const request=params.get('request')
  return request&&/^[a-zA-Z0-9_-]{43}$/.test(request)?'/authorize?request='+request:null
}

export const appTypes={internal:'内部应用',authorized:'授权应用'} as const
export type AppType=keyof typeof appTypes
export const personalScopes=['profile','email','registered'] as const
export function issuerFor(origin:string,type:AppType){
  return type==='internal'?origin:origin+'/oidc'
}

// Only reusable presentation fields and login redirects cross the boundary.
export function applicationDraft(source:Record<string,any>){
  const {product,name,environment,home,callbacks,icon,description,accent}=source
  return {product,name:[...name].slice(0,59).join('')+'（迁移）',environment,home,callbacks:[...callbacks],icon,description,accent,
    app_type:source.app_type==='internal'?'authorized':'internal',migration_from:source.id,
    enabled:false,policy:'closed',groups:[]}
}
export const logoutNotice='将退出此浏览器中的 DN7 ID 和全部内部应用。授权应用可能仍保持登录，其他设备不受影响。'
export const profileNotice='这会更新 DN7 ID 的统一资料。内部应用和已获相应授权的网站可在下次读取时取得新资料。'
export const allDevicesNotice='所有设备上的 DN7 ID 和内部应用将退出。授权网站可能仍保持登录。'
export const grantLabels:Record<string,string>={
  profile:'昵称和头像',
  email:'完整邮箱地址',
  registered:'账号注册时间',
  'profile.write':'修改昵称和头像',
  'contacts.read':'查询本应用关联用户的公开资料'
}
