import { createHash } from 'node:crypto'
import { readFileSync, mkdirSync, writeFileSync } from 'node:fs'
import { pathToFileURL } from 'node:url'

function fingerprint(value) {
  return createHash('sha256').update(JSON.stringify(value)).digest('hex')
}

// Only the local package changes identity. Dependency versions, checksums,
// feature flags and build profiles all remain part of the cache key.
export function primer(source) {
  const local = /^name = "dn7-id"\nversion = "[^"\n]+"$/gm
  if (source.match(local)?.length !== 1) throw new Error('Expected one dn7-id package')
  return source.replace(local, 'name = "dn7-id-cache"\nversion = "0.0.0"')
}

export function dependencyKeys(manifest, lock, npmLock) {
  const web = JSON.parse(npmLock)
  const root = web.packages['']
  if (web.name !== 'dn7-id-web' || root.name !== web.name || root.version !== web.version) {
    throw new Error('Expected a consistent web lockfile')
  }
  delete web.version
  delete root.version
  return { cargo: fingerprint([primer(manifest), primer(lock)]), npm: fingerprint(web) }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const manifest = readFileSync('Cargo.toml', 'utf8')
  const lock = readFileSync('Cargo.lock', 'utf8')
  if (process.argv[2] === 'keys') {
    const keys = dependencyKeys(manifest, lock, readFileSync('web/package-lock.json', 'utf8'))
    console.log('cargo=' + keys.cargo)
    console.log('npm=' + keys.npm)
  } else if (process.argv[2] === 'prime') {
    // Never copy application code, build.rs, embedded UI or runtime config.
    const path = '.local/ci-primer'
    mkdirSync(path + '/src', { recursive: true })
    writeFileSync(path + '/Cargo.toml', primer(manifest), { flag: 'wx' })
    writeFileSync(path + '/Cargo.lock', primer(lock), { flag: 'wx' })
    writeFileSync(path + '/src/lib.rs', '', { flag: 'wx' })
  } else {
    throw new Error('Expected keys or prime')
  }
}
