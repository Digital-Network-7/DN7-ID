// Input is the canonical hostname from URL or location. Registration and
// exact redirect matching remain server-side checks.
export function debugHost(name:string){
  if(name==='localhost'||name==='[::1]'||/^127(?:\.\d{1,3}){3}$/.test(name))return 'loopback'
  if(/^\[f[cd][a-f0-9]{2}:/.test(name)||
     /^(?:10\.\d{1,3}|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}$/.test(name))return 'private'
  return undefined
}
