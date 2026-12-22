import { renderToStaticMarkup } from 'preact-render-to-string'
import { SiteShell, DefaultRail } from './components/SiteShell.jsx'
import { setBase, to } from './links.js'
import { APP } from './data/release.js'
import { Home } from './pages/Home.jsx'
import { Features } from './pages/Features.jsx'
import { Install } from './pages/Install.jsx'
import { Compare } from './pages/Compare.jsx'
import { Formats } from './pages/Formats.jsx'
import { OpenPgpSsh } from './pages/OpenPgpSsh.jsx'
import { Faq } from './pages/Faq.jsx'
import { Source } from './pages/Source.jsx'

export const PAGES = [
  {
    route: '/',
    file: 'index.html',
    base: '',
    title: 'KeeRust Password Manager',
    description:
      'KeeRust is a local password manager for Linux with GNOME on Wayland. Indexed RQDBX vaults, OpenPGP and SSH tools. Install with Flatpak and verify SHA-256 checksums.',
    Component: Home,
    rail: true
  },
  {
    route: '/features/',
    file: 'features/index.html',
    base: '../',
    title: 'Features - KeeRust Password Manager',
    description: 'Vault, RQDBX, GNOME Wayland, security defaults, and tools in KeeRust.',
    Component: Features,
    rail: true
  },
  {
    route: '/install/',
    file: 'install/index.html',
    base: '../',
    title: 'Install and verify - KeeRust Password Manager',
    description:
      'Download KeeRust Flatpak, verify SHA-256 checksums with sha256sum -c SHA256SUMS, and install on GNOME Wayland.',
    Component: Install,
    rail: false
  },
  {
    route: '/compare/',
    file: 'compare/index.html',
    base: '../',
    title: 'Compare apps - KeeRust Password Manager',
    description: 'KeePassX vs KeePassXC vs KeeRust and database compatibility.',
    Component: Compare,
    rail: true
  },
  {
    route: '/formats/',
    file: 'formats/index.html',
    base: '../',
    title: 'Formats: RQDBX and KDBX - KeeRust Password Manager',
    description: 'RQDBX 1.0 and KDBX compatibility, crypto notes, backups and migration.',
    Component: Formats,
    rail: false
  },
  {
    route: '/openpgp-ssh/',
    file: 'openpgp-ssh/index.html',
    base: '../',
    title: 'OpenPGP and SSH - KeeRust Password Manager',
    description: 'GPG Master and IntentAIOps (SSH Connection) in KeeRust.',
    Component: OpenPgpSsh,
    rail: false
  },
  {
    route: '/faq/',
    file: 'faq/index.html',
    base: '../',
    title: 'FAQ - KeeRust Password Manager',
    description: 'Frequently asked questions about KeeRust install, formats, and security.',
    Component: Faq,
    rail: true
  },
  {
    route: '/source/',
    file: 'source/index.html',
    base: '../',
    title: 'Source, license and security - KeeRust Password Manager',
    description: 'Repository, license, checksums, security notes and this website.',
    Component: Source,
    rail: true
  }
]

export function renderPage (page) {
  setBase(page.base)
  const content = renderToStaticMarkup(
    <SiteShell path={page.route} rail={page.rail ? <DefaultRail /> : null}>
      <page.Component />
    </SiteShell>
  )
  return renderDocument({
    title: page.title,
    description: page.description,
    base: page.base,
    content
  })
}

function renderDocument ({ title, description, base, content }) {
  return [
    '<!doctype html>',
    '<html lang="en">',
    '  <head>',
    '    <meta charset="utf-8" />',
    '    <meta name="viewport" content="width=device-width, initial-scale=1" />',
    `    <title>${escapeHtml(title)}</title>`,
    `    <meta name="description" content="${escapeHtml(description)}" />`,
    `    <link rel="icon" type="image/png" href="${base}favicon.png" />`,
    `    <link rel="stylesheet" href="${base}styles.css" />`,
    '  </head>',
    '  <body>',
    content,
    '  </body>',
    '</html>',
    ''
  ].join('\n')
}

function escapeHtml (s) {
  return String(s)
    .replace(/&/g, '\u0026')
    .replace(/</g, '\u003c')
    .replace(/>/g, '\u003e')
    .replace(/"/g, '\u0022')
}

export { APP, to }
