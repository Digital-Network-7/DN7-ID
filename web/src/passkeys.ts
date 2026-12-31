import {UserFeedback,tr} from './locale.ts'
type Intent = 'get'|'create'
type Options = { publicKey: PublicKeyCredentialRequestOptionsJSON | PublicKeyCredentialCreationOptionsJSON }

export function passkeyFailure(error:unknown, adding:boolean){
  const name=error instanceof DOMException?error.name:''
  if(adding&&name==='InvalidStateError')return tr('这把通行密钥已添加，请选择另一把。')
  if(name==='NotSupportedError'||name==='SecurityError')return adding?
    tr('此环境无法添加通行密钥，请使用支持通行密钥的设备和浏览器。'):
    tr('此环境不支持通行密钥，请使用密码登录。')
  return adding?tr('未完成通行密钥添加，请重试。'):tr('通行密钥验证未完成。请重试或使用密码登录。')
}

export function requirePasskey(intent:Intent){
  if(!window.isSecureContext||typeof PublicKeyCredential==='undefined'||!navigator.credentials||
    typeof PublicKeyCredential.prototype.toJSON!=='function'||
    typeof (intent==='get'?PublicKeyCredential.parseRequestOptionsFromJSON:PublicKeyCredential.parseCreationOptionsFromJSON)!=='function'){
    throw new UserFeedback(passkeyFailure(new DOMException('','NotSupportedError'),intent==='create'))
  }
}

// Detection must not delay the security check or cause a modal dialog.
export function canSuggestPasskey(){
  try{
    requirePasskey('get')
    return typeof PublicKeyCredential.isConditionalMediationAvailable==='function'
  }catch{return false}
}

export async function conditionalCredential(options:{publicKey:PublicKeyCredentialRequestOptionsJSON},signal:AbortSignal){
  try{
    if(!canSuggestPasskey()||!await PublicKeyCredential.isConditionalMediationAvailable()||signal.aborted)return
    const result=await navigator.credentials.get({mediation:'conditional',signal,
      publicKey:PublicKeyCredential.parseRequestOptionsFromJSON(options.publicKey)})
    if(!signal.aborted&&result instanceof PublicKeyCredential)return result.toJSON()
  }catch{/* Dismissed or unsupported suggestions leave both explicit methods available. */}
}

// Never include platform exception messages in the UI or telemetry.
export async function deviceCredential(intent:Intent, options:Options, signal:AbortSignal){
  requirePasskey(intent)
  try{
    const result=intent==='get'
      ?await navigator.credentials.get({signal,publicKey:PublicKeyCredential.parseRequestOptionsFromJSON(options.publicKey as PublicKeyCredentialRequestOptionsJSON)})
      :await navigator.credentials.create({signal,publicKey:PublicKeyCredential.parseCreationOptionsFromJSON(options.publicKey as PublicKeyCredentialCreationOptionsJSON)})
    if(!(result instanceof PublicKeyCredential))throw new UserFeedback()
    return result.toJSON()
  }catch(error){throw new UserFeedback(passkeyFailure(error,intent==='create'))}
}
