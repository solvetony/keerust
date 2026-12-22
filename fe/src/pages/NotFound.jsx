import { to } from '../links.js'

export function NotFound () {
  return (
    <article>
      <h1>Page not found</h1>
      <p>That page does not exist on the KeeRust site.</p>
      <p>
        <a href={to('/')}>Return to the main page</a> or open{' '}
        <a href={to('/install/')}>Install and verify</a>.
      </p>
    </article>
  )
}
