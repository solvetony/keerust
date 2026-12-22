/** Root-relative-looking path helper for static multi-page output. */
let currentBase = ''

export function setBase (base) {
  currentBase = base || ''
}

export function to (path) {
  if (!path) return currentBase || './'
  if (/^[a-z]+:/i.test(path)) return path
  if (path === '/') return currentBase || './'
  const clean = path.replace(/^\//, '')
  return currentBase + clean
}
