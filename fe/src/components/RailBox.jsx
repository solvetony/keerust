export function RailBox ({ title, children }) {
  return (
    <section class='rail-box'>
      <div class='rail-title'>{title}</div>
      <div class='rail-body'>{children}</div>
    </section>
  )
}
