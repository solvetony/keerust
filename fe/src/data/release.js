export const APP = {
  name: 'KeeRust',
  version: '0.1.0',
  appId: 'me.hda.KeeRust',
  platform: 'x86-64 Linux · GNOME 50 on Wayland · Flatpak 1.16+',
  license: 'GPL-2.0-only OR GPL-3.0-only (combined Linux desktop distribution: GPLv3)',
  author: 'Eugene Gusev <admin@hda.me>',
  repo: 'https://github.com/solvetony/keerust',
  releases: 'https://github.com/solvetony/keerust/releases',
  releasesLatest: 'https://github.com/solvetony/keerust/releases/latest',
  inspiredBy: 'KeePassX and gpg4usb'
}

export const ARTIFACTS = [
  {
    file: 'KeeRust-x86_64.flatpak',
    label: 'Flatpak bundle',
    size: '≈ 35.8 MB',
    sha256: '714c0d980643e127130bdda0575405c6b671f4a2d3e6ce1ca7d3c8bca5e9619c',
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
    sha256: '58846822fd4ccc0e2fdfcffe80dc80630ecb933a2844ce301489ceb6af5b3a91',
    required: false
  }
]

export function releaseUrl (file) {
  return `${APP.releasesLatest}/download/${file}`
}

export const NAV = [
  { path: '/', label: 'Main' },
  { path: '/features/', label: 'Features' },
  { path: '/install/', label: 'Install' },
  { path: '/compare/', label: 'Compare' },
  { path: '/formats/', label: 'Formats' },
  { path: '/openpgp-ssh/', label: 'OpenPGP and SSH' },
  { path: '/faq/', label: 'FAQ' },
  { path: '/source/', label: 'Source' }
]
