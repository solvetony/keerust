import { Header } from './Header.jsx'
import { Sidebar } from './Sidebar.jsx'
import { Footer } from './Footer.jsx'
import { RailBox } from './RailBox.jsx'
import { APP, releaseUrl } from '../data/release.js'
import { to } from '../links.js'

export function SiteShell ({ path, children, rail }) {
  return (
    <div class='site-frame'>
      <Header />
      <div class={rail ? 'site-body has-rail' : 'site-body'}>
        <Sidebar path={path} />
        <main class='site-main'>{children}</main>
        {rail ? <div class='site-rail'>{rail}</div> : null}
      </div>
      <Footer />
    </div>
  )
}

export function DefaultRail () {
  return (
    <>
      <RailBox title='Download'>
        <p>Flatpak bundle for x86-64 Linux / GNOME Wayland.</p>
        <p>
          <a class='btn' href={releaseUrl('KeeRust-x86_64.flatpak')}>Get .flatpak</a>
        </p>
        <p class='small'>
          <a href={APP.releases}>All release files</a>
        </p>
      </RailBox>
      <RailBox title='Verify'>
        <p class='small'>
          Always run this first: <code>sha256sum -c SHA256SUMS</code>
        </p>
        <p class='small'>
          <a href={to('/install/')}>Full install steps</a>
        </p>
      </RailBox>
      <RailBox title='Sources'>
        <p class='small'>
          <a href={APP.repo}>github.com/solvetony/keerust</a>
        </p>
        <p class='small'>
          License: GPL-2.0 or GPL-3.0
        </p>
        <p class='small'>
          <a href={to('/llms.txt')}>llms.txt</a>
        </p>
      </RailBox>
    </>
  )
}
