import { NAV } from '../data/release.js'
import { to } from '../links.js'

export function Sidebar ({ path }) {
  return (
    <aside class='site-sidebar'>
      <div class='nav-label'>KeeRust</div>
      <nav aria-label='Site sections'>
        {NAV.map((item) => (
          <a
            key={item.path}
            href={to(item.path)}
            class={isActive(path, item.path) ? 'active' : undefined}
          >
            {item.label}
          </a>
        ))}
      </nav>
    </aside>
  )
}

function isActive (path, target) {
  const p = path.endsWith('/') ? path : `${path}/`
  if (target === '/') return p === '/'
  return p === target || p.startsWith(target)
}
