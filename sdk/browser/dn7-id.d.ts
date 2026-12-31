/** DN7 ID — ambient types for the current hosted classic script. */
declare namespace DN7Browser {
  type Data = Record<string, unknown>
  type Endpoint = string | ((body:Data)=>unknown)
  type SessionStatus = 'unknown' | 'pending' | 'signed_in' | 'signed_out' | 'session_changed'
  type Snapshot = Readonly<{status:SessionStatus;paused:boolean}>
  type Status = 'idle' | 'checking' | 'ready' | 'verify' | 'second' | 'mail_check' | 'email_sent'
    | 'access_denied' | 'interaction_required' | 'login_required' | 'official_required' | 'local_confirmation'
    | 'confirmation_required' | 'configuration_required' | 'session_changed' | 'pending' | 'local_only'
    | 'skipped' | 'cancelled' | 'failed' | 'expired' | 'fallback' | 'busy' | 'complete'
  interface Result {
    readonly status: Status
    readonly message?: string
    readonly reason?: string
    readonly hint?: string | null
    readonly mail?: boolean
    readonly emailRequired?: boolean
    readonly contract?: unknown
  }
  type Operation=Promise<Result>
  type Confirm={logoutTag?:string;confirmed?:true; confirm?:()=>boolean|Promise<boolean>}
  interface LogoutOptions extends Confirm {
    start:Endpoint
    complete:Endpoint
    /** Read-only application status after an ID-hosted return. No ID credentials. */
    sessionStatus?:Endpoint
    onLocalLogout?:()=>unknown
    onLogoutChange?:(result:Result)=>void
  }
  type Action='login'|'logout'
  type Screen='login'|'signup'
  type Theme=Partial<Record<'--dn7-accent'|'--dn7-text'|'--dn7-surface'|'--dn7-radius'|'--dn7-gap'|'--dn7-font-size',string>>
  interface Options extends LogoutOptions {
    container?:HTMLElement
    theme?:Theme
    fallback?:(value:{action:Action;screen_hint:Screen})=>unknown
    isGuest?:()=>boolean
    saveWatch?:Endpoint
    checkWatch?:Endpoint
    onWatchResult?:(result:Result)=>unknown
    onResize?:(height:number)=>unknown
    onOpen?:(event:{action:Action})=>unknown
    onClose?:(event:{action:Action})=>unknown
  }
  interface FormOptions extends LogoutOptions {
    verify:HTMLElement
    remember?:()=>boolean
    onChange?:(value:Result)=>void
    fallback?:(value:{action:'login';screen_hint:Screen})=>unknown
  }
  interface Observable {
    subscribe(notify:()=>void):()=>void
    getSnapshot():Snapshot
    /** Pull from sessionStatus. A successful read updates the advisory snapshot. */
    syncSession():Operation
    logout(confirmation?:Confirm):Operation
    retryLogout():Operation
    destroy():void
  }
  interface Client extends Observable {
    silent():Operation
    login():Operation
    register():Operation
    officialLogout():Operation
    close():void
  }
  interface Frame {
    init(options?:{silent?:boolean;protected?:boolean}):Operation
    login():Operation
    register():Operation
    /** Always opens DN7 ID's own confirmation. */
    logout():Operation
    setTheme(value:Theme):void
    close():void
    destroy():void
  }
  interface Form extends Observable {
    init(mode?:'login'|'register',interactive?:boolean):Operation
    confirmLocal():Operation
    login(input:{login:string;password:string;remember?:boolean}):Operation
    register(input:{username:string;nickname:string;password:string;confirm:string;accepted:boolean;
      email?:string;email_code?:string;remember?:boolean}):Operation
    sendEmail(email:string):Operation
    passkey(remember?:boolean):Operation
    code(input:string):Operation
    official():Operation
    readonly links:Readonly<Record<'terms'|'privacy'|'forgot'|'appeal'|'security',string>>
  }
  interface ReactHooks {
    useState<T>(initial:T):[T,(next:T)=>void]
    useEffect(setup:()=>void|(()=>void),deps:readonly unknown[]):void
    useSyncExternalStore<T>(subscribe:(notify:()=>void)=>()=>void,get:()=>T,initial:()=>T):T
  }
  interface SDK {
    readonly version:string
    readonly protocol:number
    init(options:Options):Client
    create(options:Options):Frame
    custom(options:FormOptions):Form
    logout(options:LogoutOptions):Operation
    retryLogout(options:LogoutOptions):Operation
    error(error:unknown):{reason:string;message:string}
    react(react:ReactHooks):{
      useDN7ID(options:Options):Client|null
      useSession():Snapshot
      useCustomLogin(options:FormOptions|null):Form|null
    }
  }
}
declare const DN7ID:DN7Browser.SDK
interface Window {readonly DN7ID:DN7Browser.SDK}
