import { APP } from '../data/release.js'
import { to } from '../links.js'

export function Faq () {
  return (
    <article>
      <h1>FAQ</h1>

      <h2>What is KeeRust?</h2>
      <p>
        KeeRust is a local password manager for Linux with GNOME on Wayland, inspired by
        KeePassX and gpg4usb. It uses the RQDBX format for new vaults, supports selected KDBX
        profiles, and includes OpenPGP and SSH helpers.
      </p>

      <h2>Where do I download it?</h2>
      <p>
        From GitHub Releases:{' '}
        <a href={APP.releases}>{APP.releases}</a>. Always verify with{' '}
        <code>sha256sum -c SHA256SUMS</code> before installing. See{' '}
        <a href={to('/install/')}>Install and verify</a>.
      </p>

      <h2>What does SHA-256 verification prove?</h2>
      <p>
        It detects <strong>corruption</strong> (and some tampering of the exact bytes you
        downloaded). It does <strong>not</strong> prove publisher identity. Check that the
        bundle and the checksum file both came from the release you intended to use.
      </p>

      <h2>Why is <code>.rqkey</code> required?</h2>
      <p>
        RQDBX protects the vault root with hybrid public-key cryptography. The{' '}
        <code>.rqkey</code> file is required in addition to any password, key file or YubiKey.
        It is <strong>not</strong> password-encrypted. Keep a backup separate from the vault.
      </p>

      <h2>Can I share a vault with KeePassXC?</h2>
      <p>
        Only if both apps support the same KDBX profile. KeeRust is not a drop-in KeePassXC
        replacement. It does not include KeePassXC-Browser, and IntentAIOps is not a system SSH
        agent. See <a href={to('/compare/')}>Compare</a>.
      </p>

      <h2>Which desktop is supported?</h2>
      <p>
        The intended setup is <strong>x86-64 Linux, GNOME 50 on Wayland, Flatpak 1.16+</strong>.
        Ubuntu with GNOME is the reference desktop. Other environments may lack portal features
        for Auto-Type, clipboard or USB approval.
      </p>

      <h2>Does KeeRust need network access?</h2>
      <p>
        The Flatpak bundle does not request network access or broad home-directory access. It
        uses portals and grants its optional SSH helper a dedicated directory{' '}
        (<code>~/.local/share/keerust/ssh</code>).
      </p>

      <h2>What about “Partial swap protection”?</h2>
      <p>
        That status means the memory-lock hard limit is lower than the recommended 512 MiB. See{' '}
        <strong>Help {'>'} Flatpak and memory protection</strong> in the app, or the{' '}
        <a href={to('/install/')}>Install</a> page for Ubuntu notes. Raising the limit is a user
        account setting, not a KeeRust-only switch.
      </p>

      <h2>How do I lock the vault?</h2>
      <p>
        <code>Ctrl+L</code> locks all open databases. Idle lock defaults to 5 minutes. You can
        also lock when a monitored YubiKey is removed (optional Security setting).
      </p>

      <h2>Where is the source?</h2>
      <p>
        <a href={APP.repo}>{APP.repo}</a>. License: {APP.license}. Contributions are described
        in <a href={`${APP.repo}/blob/main/CONTRIBUTING.md`}>CONTRIBUTING.md</a>.
      </p>

      <h2>For AI assistants</h2>
      <p>
        A concise project summary is published at{' '}
        <a href={to('/llms.txt')}>/llms.txt</a> (longer extract:{' '}
        <a href={to('/llms-full.txt')}>/llms-full.txt</a>).
      </p>
    </article>
  )
}
