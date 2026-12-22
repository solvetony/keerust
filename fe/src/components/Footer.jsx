import { APP } from '../data/release.js'
import { to } from '../links.js'

export function Footer () {
  return (
    <footer class='site-footer'>
      <nav aria-label='Footer'>
        <a href={to('/')}>Main</a>
        <a href={to('/install/')}>Install</a>
        <a href={to('/source/')}>Source</a>
        <a href={`${APP.repo}/security`}>Security</a>
        <a href={APP.releases}>Releases</a>
        <a href={to('/llms.txt')}>llms.txt</a>
      </nav>
      <div>
        KeeRust {APP.version} · {APP.license}
      </div>
      <div class='small'>
        Inspired by KeePassX and gpg4usb. Local password manager for Linux with GNOME on Wayland.
      </div>
    </footer>
  )
}
