import { to } from '../links.js'

export function Screenshot ({ id, thumb, full, alt, caption }) {
  return (
    <figure class='shot'>
      <a class='shot-open' href={`#${id}`} title='Click to enlarge'>
        <img class='shot-thumb' src={to(thumb)} alt={alt} />
      </a>
      {caption ? <figcaption class='muted small'>{caption}</figcaption> : null}
      <div id={id} class='shot-lightbox'>
        <a class='shot-close' href='#' aria-label='Close'>×</a>
        <img class='shot-full' src={to(full)} alt={alt} />
      </div>
    </figure>
  )
}
