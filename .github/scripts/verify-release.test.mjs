import test from 'node:test'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { mkdtemp, rm, writeFile } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { checkTag, verifyAssets } from './verify-release.mjs'

const tag = 'v1.2.3'
const names = ['x86_64', 'aarch64'].map(arch => `dn7-id-${tag}-linux-${arch}.tar.gz`)
const asset = name => ({
  name, state: 'uploaded', size: Buffer.byteLength(name),
  digest: 'sha256:' + createHash('sha256').update(name).digest('hex')
})
const release = () => ({
  tag_name: tag, draft: false, published_at: '2026-01-01T00:00:00Z',
  prerelease: false, assets: names.map(asset)
})

test('only a release tag can select a GitHub release', () => {
  for (const value of [tag, 'v1.2.3-rc.1', 'v0.1.0']) checkTag(value)
  for (const value of ['main', 'v1.2', 'v1.2.3-', '../v1.2.3', 'v1.2.3\n', 'v1.2.3/foo']) {
    assert.throws(() => checkTag(value))
  }
})

test('both verified assets are published together with explicit platforms', async t => {
  const dir = await mkdtemp(join(tmpdir(), 'dn7-check-'))
  t.after(() => rm(dir, { recursive: true }))
  for (const name of names) await writeFile(join(dir, name), name)
  const doc = release()
  doc.assets.reverse()
  const plan = await verifyAssets(tag, doc, dir)
  assert.equal(plan.channel, 'stable')
  assert.deepEqual(plan.platforms, {
    [names[0]]: { os: 'linux', arch: 'x86_64' },
    [names[1]]: { os: 'linux', arch: 'aarch64' }
  })
  doc.prerelease = true
  assert.equal((await verifyAssets(tag, doc, dir)).channel, 'preview')
  await writeFile(join(dir, names[0]), 'x'.repeat(names[0].length))
  await assert.rejects(verifyAssets(tag, doc, dir), /digest/i)
})

test('drafts, incomplete batches, and mismatched metadata stop publication', async t => {
  const dir = await mkdtemp(join(tmpdir(), 'dn7-check-'))
  t.after(() => rm(dir, { recursive: true }))
  for (const name of names) await writeFile(join(dir, name), name)
  const [x64, arm64] = names.map(asset)
  for (const change of [
    { draft: true }, { published_at: null }, { tag_name: 'v2.0.0' },
    { assets: [x64] }, { assets: [x64, x64] },
    { assets: [x64, { ...arm64, state: 'new' }] },
    { assets: [x64, { ...arm64, digest: null }] },
    { assets: [x64, { ...arm64, size: 1 }] }
  ]) await assert.rejects(verifyAssets(tag, { ...release(), ...change }, dir))
  await writeFile(join(dir, 'extra.txt'), 'unlisted')
  await assert.rejects(verifyAssets(tag, release(), dir))
})
