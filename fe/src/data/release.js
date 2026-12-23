export const APP = {
  name: 'KeeRust',
  version: '0.1.0',
  appId: 'me.hda.KeeRust',
  platform: 'x86-64 Linux · GNOME 50 on Wayland · Flatpak 1.16+',
  license: 'GPL-2.0-only OR GPL-3.0-only (combined Linux desktop distribution: GPLv3)',
  author: 'Eugene Gusev <admin@hda.me>',
  repo: 'https://github.com/solvetony/keerust',
  releases: 'https://github.com/solvetony/keerust/releases/tag/v0.1.0',
  releasesLatest: 'https://github.com/solvetony/keerust/releases/tag/v0.1.0',
  tag: 'v0.1.0',
  inspiredBy: 'KeePassX and gpg4usb'
}

export const ARTIFACTS = [
  {
    file: 'KeeRust-x86_64.flatpak',
    label: 'Flatpak bundle',
    size: '≈ 38 MB',
    sha256: '8a0dc89513f8f13e46131a666cb9e72b4ae3c57d7e628f016e8e84c850f3f690',
    required: true
  },
  {
    file: 'SHA256SUMS',
    label: 'Checksum list',
    size: 'small',
    sha256: '-',
    required: true
  },
  {
    file: 'keerust-ssh-receiver',
    label: 'SSH receiver (optional)',
    size: '≈ 616 KB',
    sha256: '4d94e93b3ac3388942e6db9c36de5142a7040ab2a3123be194f98018ebf5e83e',
    required: false
  }
]

export function releaseUrl (file) {
  return `https://github.com/solvetony/keerust/releases/download/v0.1.0/${file}`
}

export const NAV = [
  { path: '/', label: 'Main' },
  { path: '/features/', label: 'Features' },
  { path: '/install/', label: 'Install' },
  { path: '/compare/', label: 'Compare' },
  { path: '/formats/', label: 'Formats' },
  { path: '/tools/', label: 'Tools' },
  { path: '/faq/', label: 'FAQ' },
  { path: '/source/', label: 'Source' }
]
