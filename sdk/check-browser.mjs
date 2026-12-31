#!/usr/bin/env node
// First-party web source policy. Run on the app's entry HTML and browser source
// directory. This integration check is not used as an authentication factor.
import {lstatSync,readdirSync,readFileSync} from 'node:fs'
import {join,basename} from 'node:path'
import {pathToFileURL} from 'node:url'

const runtime='https://id.dn7.cn/dn7-id.js'
const unsupported=/(?:\/api\/v1\/(?:auth\/(?:direct|silent)|app\/(?:browser|logout|preflight)|embed\/)|\/oauth\/(?:token|introspect|revoke|userinfo|events|watch)\b|\/embed\/(?:login|logout)\b|client_secret\s*[:=])/i

export function check(sources){
  const issues=[]
  let hosted=false,used=false
  for(const [name,content] of sources){
    if(unsupported.test(content))issues.push(name+' calls a private SDK or server endpoint')
    if(/(?:^|[^\w])DN7ID\s*\.\s*(?:init|custom|create|logout|react)\s*\(/.test(content))used=true
    for(const script of content.matchAll(/<script\b[^>]*?\bsrc\s*=\s*(["'])(.*?)\1[^>]*>/gis)){
      const url=script[2]
      if(url===runtime&&!/\b(?:async|type\s*=\s*['"]module['"])/i.test(script[0]))hosted=true
      else if(/dn7-id(?:[-.@/][^"']*)?\.js/i.test(url))issues.push(name+' must load the current hosted classic script with defer')
    }
    if(/^dn7-id(?:[.-].*)?\.js$/i.test(basename(name)))issues.push(name+' vendors a browser SDK copy')
  }
  if(!hosted)issues.push('Missing <script defer src="'+runtime+'"></script>')
  if(!used)issues.push('Missing DN7ID browser SDK initialization')
  return issues
}
function* sources(path){
  const info=lstatSync(path)
  if(info.isSymbolicLink())return
  if(info.isDirectory()){
    for(const file of readdirSync(path)){
      if(!file.startsWith('.')&&!['node_modules','dist','build','coverage','target'].includes(file))yield* sources(join(path,file))
    }
  }else if(info.isFile()&&/\.(?:html?|jsx?|tsx?|mjs|vue|svelte)$/i.test(path)&&!path.endsWith('.d.ts')){
    if(info.size>4*1024*1024)throw Error('Check source files instead of bundles')
    yield [path,readFileSync(path,'utf8')]
  }
}
if(process.argv[1]&&import.meta.url===pathToFileURL(process.argv[1]).href){
  const issues=check(process.argv.slice(2).flatMap(p=>[...sources(p)]))
  if(issues.length){console.error(issues.join('\n'));process.exitCode=1}
  else console.log('DN7 ID browser integration check passed')
}
