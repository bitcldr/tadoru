import { sectionId } from "@/features/settings/find"

// A section takes the focus where the search box opens a setting that the
// draft hides, such as an address of blocking.toml while the mode is not
// address.
export function Section({ id, title, children }: { id: string; title: string; children: React.ReactNode }) {
  return (
    <section id={sectionId(id)} aria-labelledby={`${sectionId(id)}-title`} className="flex scroll-mt-4 flex-col gap-6">
      <h2 id={`${sectionId(id)}-title`} className="text-lg font-semibold">
        {title}
      </h2>
      {children}
    </section>
  )
}
