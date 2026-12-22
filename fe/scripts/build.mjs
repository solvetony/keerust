import { mkdir, writeFile, cp, rm, readFile } from 'node:fs/promises'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import esbuild from 'esbuild'

const root = dirname(fileURLToPath(import.meta.url))
const fe = join(root, '..')
const tmp = join(fe, '.tmp')
const dist = join(fe, 'dist')

await rm(tmp, { recursive: true, force: true })
await mkdir(tmp, { recursive: true })

await esbuild.build({
  entryPoints: [join(fe, 'src/site.jsx')],
  bundle: true,
  format: 'esm',
  platform: 'node',
  outfile: join(tmp, 'site.mjs'),
  jsx: 'automatic',
  jsxImportSource: 'preact',
  logLevel: 'silent',
  packages: 'bundle'
})

const { PAGES, renderPage } = await import(join(tmp, 'site.mjs'))

await rm(dist, { recursive: true, force: true })
await mkdir(dist, { recursive: true })

for (const page of PAGES) {
  const html = renderPage(page)
  const out = join(dist, page.file)
  await mkdir(dirname(out), { recursive: true })
  await writeFile(out, html, 'utf8')
  console.log('wrote', page.file)
}

await cp(join(fe, 'src/styles.css'), join(dist, 'styles.css'))
await cp(join(fe, 'public'), dist, { recursive: true })

// sanity: every page is a full HTML document with a stylesheet link
for (const page of PAGES) {
  const html = await readFile(join(dist, page.file), 'utf8')
  if (!html.includes('<!doctype html>') || !html.includes('styles.css')) {
    throw new Error(`bad html for ${page.file}`)
  }
}

console.log('dist ready (pure HTML)')
