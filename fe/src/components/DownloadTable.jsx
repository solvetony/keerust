import { ARTIFACTS, releaseUrl, APP } from '../data/release.js'

export function DownloadTable () {
  return (
    <table>
      <thead>
        <tr>
          <th>File</th>
          <th>What it is</th>
          <th>Size</th>
          <th>SHA-256</th>
          <th>Get</th>
        </tr>
      </thead>
      <tbody>
        {ARTIFACTS.map((a) => (
          <tr key={a.file}>
            <td><code>{a.file}</code></td>
            <td>
              {a.label}
              {a.required ? null : <> <span class='pill'>optional</span></>}
            </td>
            <td>{a.size}</td>
            <td class='hash'>{a.sha256}</td>
            <td>
              {a.sha256 === '-'
                ? <a href={`${APP.releasesLatest}/download/SHA256SUMS`}>SHA256SUMS</a>
                : <a href={releaseUrl(a.file)}>Download</a>}
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  )
}
