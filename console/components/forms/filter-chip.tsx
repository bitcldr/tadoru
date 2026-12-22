import { RiCloseLine } from "@remixicon/react"

import { Button } from "@/components/ui/button"

// A filter that is on, as a button over its list: the name and the value of the filter, such as
// "Result: Blocked", and a cross. A click takes the filter off. `remove` says that to a screen reader.
export function FilterChip({ text, remove, onRemove }: { text: string; remove: string; onRemove: () => void }) {
  return (
    <Button variant="secondary" size="sm" className="max-w-full" onClick={onRemove}>
      <span className="truncate">{text}</span>
      <RiCloseLine aria-hidden="true" data-icon="inline-end" />
      <span className="sr-only">{remove}</span>
    </Button>
  )
}
