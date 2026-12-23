export const APP = {
  name: 'KeeRust',
  version: '0.1.1',
  appId: 'me.hda.KeeRust',
  platform: 'x86-64 Linux · GNOME 50 on Wayland · Flatpak 1.16+',
  license: 'GPL-2.0-only OR GPL-3.0-only (combined Linux desktop distribution: GPLv3)',
  author: 'Eugene Gusev <admin@hda.me>',
  repo: 'https://github.com/solvetony/keerust',
  releases: 'https://github.com/solvetony/keerust/releases/tag/v0.1.1',
  releasesLatest: 'https://github.com/solvetony/keerust/releases/tag/v0.1.1',
  tag: 'v0.1.1',
  inspiredBy: 'KeePassX and gpg4usb'
}

export const ARTIFACTS = [
  {
    file: 'KeeRust-x86_64.flatpak',
    label: 'Flatpak bundle',
    size: '≈ 38 MB',
    sha256: '3986bf1eec212df8552efb65bb9b2873a5ab3f2b122c1de44328986319f7f5e5',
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
  return `https://github.com/solvetony/keerust/releases/download/v0.1.1/${file}`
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
