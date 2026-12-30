import { defineConfig } from 'vite'

const backend = 'http://127.0.0.1:7000'

export default defineConfig({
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
