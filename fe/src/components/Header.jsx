import { APP } from '../data/release.js'
import { to } from '../links.js'

export function Header () {
  return (
    <header class='site-header'>
      <a class='site-brand' href={to('/')}>
        <img src={to('/logo.png')} alt='KeeRust' width='36' height='36' />
        <strong>KeeRust</strong>
      </a>
      <span class='version-chip'>Latest version: {APP.version}</span>
      <nav class='top-nav' aria-label='Quick links'>
        <a href={to('/install/')}>Install</a>
        <a href={APP.releases}>Downloads</a>
        <a href={to('/faq/')}>FAQ</a>
        <a href={APP.repo}>GitHub</a>
      </nav>
    </header>
  )
}
