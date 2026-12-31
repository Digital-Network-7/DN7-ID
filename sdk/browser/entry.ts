import {install} from './index.ts'

// The online entry is deliberately unversioned and revalidated by the browser.
if(typeof window!=='undefined'&&typeof HTMLScriptElement!=='undefined'&&document.currentScript instanceof HTMLScriptElement&&
  document.currentScript.src==='https://id.dn7.cn/dn7-id.js'&&!Object.hasOwn(window,'DN7ID'))install(window)
