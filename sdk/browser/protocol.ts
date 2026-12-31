// Public protocol metadata detects unsupported integrations. It is not a secret.
export const version='0.1.12'
export const wire=Object.freeze({sdk:'dn7-id-browser',sdk_version:version,protocol:1})
export function compatible(value:Record<string,unknown>){
  return value?.sdk===wire.sdk&&value.sdk_version===version&&value.protocol===wire.protocol
}
