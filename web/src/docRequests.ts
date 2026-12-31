import type {AppType} from './rules.ts'

export function docType(search:string):AppType{
  return new URLSearchParams(search).get('type')==='internal'?'internal':'authorized'
}

// Only the public guide type belongs in a shared link, never the admin URL.
export function publicGuidePath(frameURL?:string){
  const type=frameURL?new URL(frameURL).searchParams.get('type'):null
  return type==='internal'||type==='authorized'?'/docs?type='+type:'/docs'
}

export function discoveryPath(type:AppType){
  return (type==='internal'?'':'/oidc')+'/.well-known/openid-configuration'
}

// Public reads deliberately bypass api(), its cookies and its session-expired event.
function anonymous():RequestInit {
  return {credentials:'omit',redirect:'error',cache:'no-store',signal:AbortSignal.timeout(8000)}
}
export async function readIssuer(type:AppType,send:typeof fetch=fetch):Promise<string>{
  const reply=await send(discoveryPath(type),anonymous())
  if(!reply.ok)throw new Error('无法读取发现文档')
  const {issuer}=await reply.json()
  const url=new URL(issuer)
  if((url.protocol!=='https:'&&!(url.protocol==='http:'&&url.hostname==='localhost')) ||
    issuer!==url.origin+(type==='internal'?'':'/oidc'))throw new Error('签发方与接入类型不匹配')
  return url.origin
}

export const endpoints={
  userinfo:'用户资料',callback:'登录回调参数',token:'换取令牌',
  id_token:'ID 令牌载荷',introspect:'令牌检查',revoke:'令牌撤销',
  sdk:'SDK 交互状态',signout:'自定义退出回执',browser:'申请 SDK 请求',direct:'自定义登录步骤',receipt:'后端兑换回执',
  preflight:'应用配置预检',groups:'全量身份组目录',access:'离线准入检查',events:'事件轮询'
} as const
export type Endpoint=keyof typeof endpoints
export const outcomes={
  success:'成功',mismatch:'配置不匹配',operator:'DN7-ID 管理员',system_admin:'系统管理员',debug:'本地调试',empty:'空目录',denied:'无权限或已拒绝',expired:'已过期',invalid_client:'应用凭据无效',
  session_changed:'当前账号已切换',already_ended:'原会话已结束',pending:'等待退出重试',local_only:'仅退出本地应用',
  verify:'安全验证',second:'动态验证码',mail_check:'邮箱验证码',official_required:'转到 ID 官方页',
  login_required:'需要登录',consent_required:'需要授权',interaction_required:'需要用户操作'
} as const
export type Scenario=keyof typeof outcomes
export function scenarios(type:AppType,endpoint:Endpoint):Scenario[]{
  switch(endpoint){
    case 'callback':return type==='internal'?['success','denied','login_required']:
      ['success','denied','login_required','consent_required','interaction_required']
    case 'userinfo':case 'introspect':case 'token':{
      const cases:Scenario[]=['success']
      if(type==='internal'){
        if(endpoint!=='token')cases.push('operator','system_admin')
        cases.push('debug')
      }
      cases.push('denied','expired')
      if(endpoint!=='userinfo')cases.push('invalid_client')
      return cases
    }
    case 'id_token':return ['success']
    case 'revoke':return ['success','invalid_client']
    case 'sdk':return type==='internal'?['success','login_required','verify','second','mail_check','official_required','denied','pending','session_changed','already_ended','local_only']:[]
    case 'signout':return type==='internal'?['success','session_changed','already_ended','expired']:[]
    case 'browser':return type==='internal'?['success','debug','invalid_client']:[]
    case 'direct':return type==='internal'?['success','login_required','verify','second','mail_check','official_required','denied','expired']:[]
    case 'receipt':return type==='internal'?['success','invalid_client','expired']:[]
    case 'preflight':return type==='internal'?['success','mismatch','invalid_client']:[]
    case 'groups':return type==='internal'?['success','empty','invalid_client']:[]
    case 'access':return type==='internal'?['success','denied','invalid_client']:[]
    case 'events':return type==='internal'?['success','invalid_client']:[]
  }
}

const mock='/api/v1/mock?'
export function mockPath(type:AppType,endpoint:Endpoint,scenario:Scenario,extra:string[]){
  if(!scenarios(type,endpoint).includes(scenario))throw new Error('当前应用类型不支持该接口或场景')
  if(scenario==='debug'&&extra.some(k=>!['profile','groups'].includes(k)))throw new Error('调试凭据只允许基础范围')
  const params=new URLSearchParams({app_type:type,endpoint,scenario})
  if(!['preflight','groups','access','events','browser','direct','receipt','sdk','signout'].includes(endpoint))params.set('scope',['openid',...extra].join(' '))
  return mock+params
}

export type Reply={status:number;text:string}
export async function runMock(path:string,send:typeof fetch=fetch):Promise<Reply>{
  if(!path.startsWith(mock)) throw new Error('仅允许请求测试接口')
  const response=await send(path,anonymous())
  if(response.headers.get('x-dn7-mock')!=='true')throw new Error('未收到测试响应')
  const body=await response.text()
  return {status:response.status,text:body?JSON.stringify(JSON.parse(body),null,2):''}
}
