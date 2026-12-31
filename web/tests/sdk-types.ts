// Compile against the exact ambient file that is served to applications.
import * as React from 'react'
export function useIntegration(options: DN7Browser.Options){
  const {useDN7ID,useSession,useCustomLogin}=DN7ID.react(React)
  const client=useDN7ID(options)
  const form=useCustomLogin(null)
  const state=useSession()
  return {state,form,client,sync:()=>client?.syncSession(),syncForm:()=>form?.syncSession(),logout:()=>client?.logout({confirmed:true})}
}
