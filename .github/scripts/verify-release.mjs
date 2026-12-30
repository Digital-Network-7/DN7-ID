import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { createReadStream } from 'node:fs'
import { appendFile, lstat, mkdir, readdir } from 'node:fs/promises'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'

export function checkTag(tag) {
  if (typeof tag !== 'string' || !/^v\d+\.\d+\.\d+(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$/.test(tag)) {
    throw new Error('Expected a vMAJOR.MINOR.PATCH tag, optionally with a prerelease suffix')
  }
}

// v0.1.0 was published as immutable archives. New releases must be raw ELF executables.
const architectures = { x86_64: 62, aarch64: 183 }
function assetName(tag, arch) {
  return `dn7-id-${tag}-linux-${arch}` + (tag === 'v0.1.0' ? '.tar.gz' : '')
}

export async function verifyAssets(tag, release, dir) {
  checkTag(tag)
  if (release.tag_name !== tag || release.draft !== false || !release.published_at ||
      typeof release.prerelease !== 'boolean') throw new Error('Expected a published GitHub Release')
  const platforms = {}
  const files = await readdir(dir)
  if (files.length !== 2) throw new Error('Expected only the two DN7 ID packages')
  for (const [arch, machine] of Object.entries(architectures)) {
    const name = assetName(tag, arch)
    const assets = release.assets.filter(asset => asset.name === name)
    if (assets.length !== 1 || assets[0].state !== 'uploaded' || !files.includes(name)) {
      throw new Error('Missing or duplicate package: ' + name)
    }
    const path = join(dir, name)
    const stat = await lstat(path)
    if (!stat.isFile() || !stat.size || stat.size !== assets[0].size) throw new Error('Invalid package size: ' + name)
    const hash = createHash('sha256')
    const header = Buffer.alloc(64)
    let length = 0
    for await (const chunk of createReadStream(path)) {
      if (length < header.length) length += chunk.copy(header, length)
      hash.update(chunk)
    }
    if (tag !== 'v0.1.0' && (length < header.length || header.subarray(0, 7).toString('hex') !== '7f454c46020101' ||
        ![2, 3].includes(header.readUInt16LE(16)) || header.readUInt16LE(18) !== machine)) {
      throw new Error('Expected an ELF64 executable for ' + arch)
    }
    if (assets[0].digest !== 'sha256:' + hash.digest('hex')) throw new Error('Invalid package digest: ' + name)
    platforms[name] = { os: 'linux', arch }
  }
  return { platforms, channel: release.prerelease ? 'preview' : 'stable' }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const { TAG, GITHUB_REPOSITORY, GITHUB_OUTPUT } = process.env
  checkTag(TAG)
  const release = JSON.parse(execFileSync('gh', ['api', `repos/${GITHUB_REPOSITORY}/releases/tags/${TAG}`], { encoding: 'utf8' }))
  const dir = 'dist'
  await mkdir(dir)
  execFileSync('gh', ['release', 'download', TAG, '--repo', GITHUB_REPOSITORY, '--dir', dir,
    ...Object.keys(architectures).flatMap(arch => ['--pattern', assetName(TAG, arch)])],
    { stdio: 'inherit' })
  const { platforms, channel } = await verifyAssets(TAG, release, dir)
  await appendFile(GITHUB_OUTPUT, `channel=${channel}\nplatforms=${JSON.stringify(platforms)}\n`)
}
