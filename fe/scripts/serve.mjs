import { createServer } from 'node:http'
import { readFile, stat } from 'node:fs/promises'
import { dirname, extname, join, normalize, sep } from 'node:path'
import { fileURLToPath } from 'node:url'

const fe = join(dirname(fileURLToPath(import.meta.url)), '..')
const dist = join(fe, 'dist')
const port = Number(process.env.PORT || 4173)

const types = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.png': 'image/png',
  '.txt': 'text/plain; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.svg': 'image/svg+xml'
}

const server = createServer(async (req, res) => {
  try {
    const url = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`)
    let path = decodeURIComponent(url.pathname)
    if (path.endsWith('/')) path += 'index.html'
    const abs = normalize(join(dist, path))
    if (!abs.startsWith(dist + sep) && abs !== dist) {
      res.writeHead(403).end('Forbidden')
      return
    }
    let file = abs
    try {
      const st = await stat(file)
      if (st.isDirectory()) file = join(file, 'index.html')
    } catch {
      if (!extname(file)) file = join(file, 'index.html')
    }
    const data = await readFile(file)
    res.writeHead(200, {
      'content-type': types[extname(file)] || 'application/octet-stream',
      'cache-control': 'no-cache'
    })
    res.end(data)
  } catch {
    res.writeHead(404, { 'content-type': 'text/plain; charset=utf-8' })
    res.end('Not found')
  }
})

server.listen(port, '127.0.0.1', () => {
  console.log(`Serving fe/dist at http://127.0.0.1:${port}/`)
})
