import { renderToStaticMarkup } from 'preact-render-to-string'
import { SiteShell, DefaultRail } from './components/SiteShell.jsx'
import { setBase, to } from './links.js'
import { APP } from './data/release.js'
import { Home } from './pages/Home.jsx'
import { Features } from './pages/Features.jsx'
import { Install } from './pages/Install.jsx'
import { Compare } from './pages/Compare.jsx'
import { Formats } from './pages/Formats.jsx'
import { Tools } from './pages/Tools.jsx'
import { Faq } from './pages/Faq.jsx'
import { Source } from './pages/Source.jsx'

/** Public site origin used for canonical URLs and Open Graph. */
const SITE_ORIGIN = 'https://keerust.org'
const OG_IMAGE = SITE_ORIGIN + '/keerust/keerust.png'

export const PAGES = [
  {
    route: '/',
    file: 'index.html',
    base: '',
    title: 'KeeRust Password Manager',
    description:
      'Local password manager for Linux with GNOME on Wayland. RQDBX vaults, OpenPGP and SSH tools.',
    Component: Home,
    rail: true,
    schema: 'WebSite'
  },
  {
    route: '/features/',
    file: 'features/index.html',
    base: '../',
    title: 'Features - KeeRust Password Manager',
    description: 'Vault, RQDBX, GNOME Wayland, security defaults, and tools in KeeRust.',
    Component: Features,
    rail: true,
    schema: 'Article'
  },
  {
    route: '/install/',
    file: 'install/index.html',
    base: '../',
    title: 'Install and verify - KeeRust Password Manager',
    description:
      'Download KeeRust, verify SHA-256 checksums, and install the Flatpak on GNOME Wayland.',
    Component: Install,
    rail: false,
    schema: 'HowTo'
  },
  {
    route: '/compare/',
    file: 'compare/index.html',
    base: '../',
    title: 'Compare apps - KeeRust Password Manager',
    description: 'KeePassX vs KeePassXC vs KeeRust and database compatibility.',
    Component: Compare,
    rail: true,
    schema: 'Article'
  },
  {
    route: '/formats/',
    file: 'formats/index.html',
    base: '../',
    title: 'Formats: RQDBX and KDBX - KeeRust Password Manager',
    description: 'RQDBX 1.0 and KDBX compatibility, crypto notes, backups and migration.',
    Component: Formats,
    rail: false,
    schema: 'Article'
  },
  {
    route: '/tools/',
    file: 'tools/index.html',
    base: '../',
    title: 'Tools - KeeRust Password Manager',
    description: 'GPG Master, IntentAIOps SSH Connection, and RQKey Hide tools in KeeRust.',
    Component: Tools,
    rail: false,
    schema: 'Article'
  },
  {
    route: '/faq/',
    file: 'faq/index.html',
    base: '../',
    title: 'FAQ - KeeRust Password Manager',
    description: 'Frequently asked questions about KeeRust install, formats, and security.',
    Component: Faq,
    rail: true,
    schema: 'FAQPage'
  },
  {
    route: '/source/',
    file: 'source/index.html',
    base: '../',
    title: 'Source, license and security - KeeRust Password Manager',
    description: 'Repository, license, checksums, security notes and this website.',
    Component: Source,
    rail: true,
    schema: 'Article'
  }
]

export function renderPage (page) {
  setBase(page.base)
  const content = renderToStaticMarkup(
    <SiteShell path={page.route} rail={page.rail ? <DefaultRail /> : null}>
      <page.Component />
    </SiteShell>
  )
  return renderDocument({ ...page, content })
}

function pageUrl (route) {
  if (!route || route === '/') return `${SITE_ORIGIN}/`
  return `${SITE_ORIGIN}${route.endsWith('/') ? route : `${route}/`}`
}

function renderDocument ({ title, description, base, route, content, schema }) {
  const canonical = pageUrl(route)
  const jsonLd = JSON.stringify(schemaMarkup(schema, title, description, canonical), null, 2)
  return [
    '<!doctype html>',
    '<html lang="en">',
    '  <head>',
    '    <meta charset="utf-8" />',
    '    <meta name="viewport" content="width=device-width, initial-scale=1" />',
    `    <title>${escapeHtml(title)}</title>`,
    `    <meta name="description" content="${escapeHtml(description)}" />`,
    `    <link rel="canonical" href="${escapeHtml(canonical)}" />`,
    '    <meta property="og:type" content="website" />',
    '    <meta property="og:site_name" content="KeeRust Password Manager" />',
    `    <meta property="og:title" content="${escapeHtml(title)}" />`,
    `    <meta property="og:description" content="${escapeHtml(description)}" />`,
    `    <meta property="og:url" content="${escapeHtml(canonical)}" />`,
    `    <meta property="og:image" content="${escapeHtml(OG_IMAGE)}" />`,
    '    <meta name="twitter:card" content="summary_large_image" />',
    `    <meta name="twitter:title" content="${escapeHtml(title)}" />`,
    `    <meta name="twitter:description" content="${escapeHtml(description)}" />`,
    `    <meta name="twitter:image" content="${escapeHtml(OG_IMAGE)}" />`,
    `    <link rel="icon" type="image/png" href="${base}favicon.png" />`,
    `    <link rel="stylesheet" href="${base}styles.css" />`,
    '    <script type="application/ld+json">',
    jsonLd,
    '    </script>',
    '  </head>',
    '  <body>',
    content,
    '  </body>',
    '</html>',
    ''
  ].join('\n')
}

function schemaMarkup (kind, title, description, url) {
  const org = {
    '@type': 'Organization',
    name: 'KeeRust',
    url: `${SITE_ORIGIN}/`,
    logo: OG_IMAGE,
    email: 'admin@hda.me'
  }
  const software = {
    '@type': 'SoftwareApplication',
    name: 'KeeRust Password Manager',
    applicationCategory: 'SecurityApplication',
    operatingSystem: 'Linux',
    softwareVersion: APP.version,
    url: `${SITE_ORIGIN}/`,
    downloadUrl: APP.releases,
    offers: {
      '@type': 'Offer',
      price: '0',
      priceCurrency: 'USD'
    }
  }
  if (kind === 'WebSite') {
    return {
      '@context': 'https://schema.org',
      '@graph': [
        {
          '@type': 'WebSite',
          name: 'KeeRust Password Manager',
          url: `${SITE_ORIGIN}/`,
          description,
          publisher: org
        },
        org,
        software
      ]
    }
  }
  if (kind === 'FAQPage') {
    return {
      '@context': 'https://schema.org',
      '@type': 'FAQPage',
      name: title,
      url,
      mainEntity: faqItems()
    }
  }
  if (kind === 'HowTo') {
    return {
      '@context': 'https://schema.org',
      '@type': 'HowTo',
      name: title,
      description,
      url,
      step: [
        {
          '@type': 'HowToStep',
          name: 'Download',
          text: 'Download KeeRust-x86_64.flatpak and SHA256SUMS from the v0.1.0 release.'
        },
        {
          '@type': 'HowToStep',
          name: 'Verify checksums',
          text: 'Run sha256sum -c SHA256SUMS in the download folder.'
        },
        {
          '@type': 'HowToStep',
          name: 'Install Flatpak',
          text: 'Run flatpak install --user ./KeeRust-x86_64.flatpak and then flatpak run me.hda.KeeRust.'
        }
      ]
    }
  }
  return {
    '@context': 'https://schema.org',
    '@type': 'Article',
    headline: title,
    description,
    url,
    author: {
      '@type': 'Person',
      name: 'Eugene Gusev',
      email: 'admin@hda.me'
    },
    publisher: org
  }
}

function faqItems () {
  return [
    {
      '@type': 'Question',
      name: 'What is KeeRust?',
      acceptedAnswer: {
        '@type': 'Answer',
        text: 'KeeRust is a local password manager for Linux with GNOME on Wayland, with RQDBX vaults and OpenPGP and SSH tools.'
      }
    },
    {
      '@type': 'Question',
      name: 'How do I verify the download?',
      acceptedAnswer: {
        '@type': 'Answer',
        text: 'Run sha256sum -c SHA256SUMS after download. Optionally verify the detached .asc signature with rsop or KeeRust GPG Master.'
      }
    },
    {
      '@type': 'Question',
      name: 'Where is the source?',
      acceptedAnswer: {
        '@type': 'Answer',
        text: 'Source is on GitHub at https://github.com/solvetony/keerust under GPL-2.0 or GPL-3.0.'
      }
    }
  ]
}

function escapeHtml (s) {
  return String(s)
    .replace(/&/g, '\u0026')
    .replace(/</g, '\u003c')
    .replace(/>/g, '\u003e')
    .replace(/"/g, '\u0022')
}

export { APP, to, SITE_ORIGIN }
