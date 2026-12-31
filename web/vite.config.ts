import { build,defineConfig,type Plugin } from 'vite'
import {readFileSync} from 'node:fs'
import {fileURLToPath} from 'node:url'
import {keys} from '../sdk/browser/keys.ts'
import {languages} from './src/languages.ts'

const backend = 'http://127.0.0.1:7000'
const define={__DN7_SDK_TEXT__:JSON.stringify(Object.fromEntries(Object.keys(languages).filter(k=>k!=='zh-CN').map(lang=>{
  const dictionary=JSON.parse(readFileSync(new URL('./src/i18n/'+lang+'.json',import.meta.url),'utf8'))
  return [lang,keys.map(key=>{
    if(!dictionary[key])throw Error('Missing SDK translation '+lang+' '+key)
    return dictionary[key]
  })]
})))}

// One classic script, no import map, React runtime, locale requests or CDN.
async function bundle(){
  const output=await build({configFile:false,publicDir:false,logLevel:'error',define,
    build:{target:'es2022',write:false,lib:{entry:fileURLToPath(new URL('../sdk/browser/entry.ts',import.meta.url)),
      formats:['iife'],name:'DN7SDK'}}})
  const chunk=(Array.isArray(output)?output[0]:output)
  if(!('output' in chunk)||chunk.output.length!==1||chunk.output[0].type!=='chunk')throw Error('Unexpected SDK output')
  return chunk.output[0].code
}
function sdk():Plugin{
  return {
    name:'dn7-id-browser-sdk',
    async generateBundle(){
      this.emitFile({type:'asset',fileName:'dn7-id.js',source:await bundle()})
      this.emitFile({type:'asset',fileName:'dn7-id.d.ts',source:readFileSync(new URL('../sdk/browser/dn7-id.d.ts',import.meta.url))})
    },
    configureServer(server){
      server.middlewares.use('/dn7-id.d.ts',(_req,res)=>{res.setHeader('Content-Type','text/plain; charset=utf-8');res.end(readFileSync(new URL('../sdk/browser/dn7-id.d.ts',import.meta.url)))})
      server.middlewares.use('/dn7-id.js',async(_req,res,next)=>{
        try{res.setHeader('Content-Type','text/javascript; charset=utf-8');res.end(await bundle())}
        catch(error){next(error)}
      })
    }
  }
}

export default defineConfig({
  define,plugins:[sdk()],
  server:{
    host:'127.0.0.1',port:5173,strictPort:true,
    proxy:{
      '/api':backend,'/oauth':backend,'/oidc':backend,'/.well-known':backend,
      // The confirmation screen and hosted authorization UI are React routes.
      '^/logout(?:[?]|$)':backend,
    }
  },
  build:{target:'es2022',sourcemap:false,cssCodeSplit:true}
})
