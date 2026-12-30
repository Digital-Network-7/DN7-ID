import test from 'node:test'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { mkdir, mkdtemp, rm, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { checkTag, verifyAssets } from './verify-release.mjs'

const tag = 'v0.1.1'
const names = ['x86_64', 'aarch64'].map(arch => `dn7-id-${tag}-linux-${arch}`)
function elf(machine) {
  const bytes = Buffer.alloc(64)
  bytes.set([0x7f, 69, 76, 70, 2, 1, 1])
  bytes.writeUInt16LE(3, 16)
  bytes.writeUInt16LE(machine, 18)
  return bytes
}

async function setup(t, version = tag, contents = [elf(62), elf(183)]) {
  const root = fileURLToPath(new URL('../../.local/tmp/', import.meta.url))
  await mkdir(root, { recursive: true })
  const dir = await mkdtemp(join(root, 'dn7-check-'))
  t.after(() => rm(dir, { recursive: true }))
  const assets = []
  for (const [i, data] of contents.entries()) {
    const name = names[i].replace(tag, version) + (version === 'v0.1.0' ? '.tar.gz' : '')
    await writeFile(join(dir, name), data)
    assets.push({ name, state: 'uploaded', size: data.length,
      digest: 'sha256:' + createHash('sha256').update(data).digest('hex') })
  }
  return { dir, doc: { tag_name: version, draft: false, published_at: '2026-01-01T00:00:00Z', prerelease: false, assets } }
}

test('only a release tag can select a GitHub release', () => {
  for (const value of [tag, 'v1.2.3-rc.1', 'v0.1.0']) checkTag(value)
  for (const value of ['main', 'v1.2', 'v1.2.3-', '../v1.2.3', 'v1.2.3\n', 'v1.2.3/foo']) {
    assert.throws(() => checkTag(value))
  }
})

test('both executables are published together with explicit platforms', async t => {
  const { dir, doc } = await setup(t)
  doc.assets.reverse()
  const plan = await verifyAssets(tag, doc, dir)
  assert.equal(plan.channel, 'stable')
  assert.deepEqual(plan.platforms, {
    [names[0]]: { os: 'linux', arch: 'x86_64' },
    [names[1]]: { os: 'linux', arch: 'aarch64' }
  })
  doc.prerelease = true
  assert.equal((await verifyAssets(tag, doc, dir)).channel, 'preview')
  const changed = elf(62)
  changed[63] = 1
  await writeFile(join(dir, names[0]), changed)
  await assert.rejects(verifyAssets(tag, doc, dir), /digest/i)
})

test('wrong architectures and renamed archives fail even if the checksum matches', async t => {
  for (const fixture of [elf(183), Buffer.alloc(64, 0x1f)]) {
    const { dir, doc } = await setup(t, tag, [fixture, elf(183)])
    await assert.rejects(verifyAssets(tag, doc, dir), /ELF/)
  }
})

test('the original v0.1.0 archives remain eligible for a retry', async t => {
  const { dir, doc } = await setup(t, 'v0.1.0', [Buffer.from('one'), Buffer.from('two')])
  const { platforms } = await verifyAssets('v0.1.0', doc, dir)
  assert.equal(platforms['dn7-id-v0.1.0-linux-x86_64.tar.gz'].arch, 'x86_64')
})

test('drafts, incomplete batches, and mismatched metadata stop publication', async t => {
  const { dir, doc } = await setup(t)
  const [x64, arm64] = doc.assets
  for (const change of [
    { draft: true }, { published_at: null }, { tag_name: 'v2.0.0' },
    { assets: [x64] }, { assets: [x64, x64] },
    { assets: [x64, { ...arm64, state: 'new' }] },
    { assets: [x64, { ...arm64, digest: null }] },
    { assets: [x64, { ...arm64, size: 1 }] }
  ]) await assert.rejects(verifyAssets(tag, { ...doc, ...change }, dir))
  await writeFile(join(dir, 'extra.txt'), 'unlisted')
  await assert.rejects(verifyAssets(tag, doc, dir))
})
