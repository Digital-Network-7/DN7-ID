import test from 'node:test'
import assert from 'node:assert/strict'
import {readFile} from 'node:fs/promises'

const shell = () => readFile(new URL('../index.html', import.meta.url), 'utf8')
const manifest = async () => JSON.parse(await readFile(new URL('../public/manifest.webmanifest', import.meta.url), 'utf8'))

test('installation starts at the account page without inheriting an authorization or reset URL', async () => {
  const app = await manifest()
  assert.equal(app.id, '/')
  assert.equal(app.start_url, '/account/')
  assert.equal(app.scope, '/')
  assert.equal(app.display, 'standalone')
  assert.equal(app.orientation ?? 'any', 'any')
  assert.equal(app.short_name, 'DN7 ID')
  const html = await shell()
  assert.match(html, /<link rel="manifest" href="\/manifest\.webmanifest"/)
  for (const mode of ['light', 'dark']) {
    assert.ok(html.includes(`name="theme-color" media="(prefers-color-scheme: ${mode})"`))
  }
})

test('iOS and manifest icons are opaque PNGs at their declared sizes', async () => {
  const html = await shell()
  assert.match(html, /<link rel="apple-touch-icon" sizes="180x180" href="\/apple-touch-icon\.png"/)
  const app = await manifest()
  for (const size of [180, 192, 512]) {
    const src = size === 180 ? '/apple-touch-icon.png' : `/icon-${size}.png`
    if (size !== 180) {
      const icon = app.icons.find((item: {src: string}) => item.src === src)
      assert.equal(icon.type, 'image/png')
      assert.equal(icon.sizes, `${size}x${size}`)
      assert.ok((icon.purpose ?? 'any').split(' ').includes('any'))
      if (size === 512) assert.ok(icon.purpose.split(' ').includes('maskable'))
    }
    const png = await readFile(new URL('../public' + src, import.meta.url))
    assert.equal(png.subarray(0, 8).toString('hex'), '89504e470d0a1a0a')
    assert.equal(png.readUInt32BE(16), size)
    assert.equal(png.readUInt32BE(20), size)
    assert.equal(png[25], 2, 'opaque RGB image')
  }
})
