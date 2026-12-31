import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { dependencyKeys, primer } from './dependency-cache.mjs'

const read = name => readFileSync(new URL('../../' + name, import.meta.url), 'utf8')
const manifest = read('Cargo.toml')
const lock = read('Cargo.lock')
const npm = read('web/package-lock.json')
const keys = dependencyKeys(manifest, lock, npm)

test('a release version bump keeps the dependency caches reusable', () => {
  const update = text => text.replace(/(name = "dn7-id"\nversion = )"[^"]+"/, '$1"9.8.7"')
  const changed = JSON.parse(npm)
  changed.version = changed.packages[''].version = '9.8.7'
  assert.deepEqual(dependencyKeys(update(manifest), update(lock), JSON.stringify(changed)), keys)
  for (const file of [manifest, lock]) {
    assert.ok(primer(file).includes('name = "dn7-id-cache"\nversion = "0.0.0"'))
    assert.ok(!primer(file).includes('name = "dn7-id"'))
  }
})

test('dependency changes and compiler settings invalidate the appropriate caches', () => {
  const cargo = dependencyKeys(manifest, lock.replace(/checksum = "[^"]+"/, 'checksum = "changed"'), npm)
  assert.notEqual(cargo.cargo, keys.cargo)
  assert.equal(cargo.npm, keys.npm)
  assert.notEqual(dependencyKeys(manifest + '\n[profile.dev]\nopt-level = 1', lock, npm).cargo, keys.cargo)
  const changed = JSON.parse(npm)
  changed.packages['node_modules/react'].version = '99.0.0'
  const web = dependencyKeys(manifest, lock, JSON.stringify(changed))
  assert.notEqual(web.npm, keys.npm)
  assert.equal(web.cargo, keys.cargo)
})

test('the cache primer rejects an ambiguous or missing project package', () => {
  assert.throws(() => primer(''), /Expected one/)
  assert.throws(() => primer(lock + '\n' + lock), /Expected one/)
})
