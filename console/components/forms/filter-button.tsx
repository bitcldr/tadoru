import { useTranslation } from "react-i18next"

import { Button } from "@/components/ui/button"
import { formatCount } from "@/lib/format"

type FilterButtonProps = {
  label: string
  // How many items the filter keeps, where the page knows it.
  count?: number
  on: boolean
  // The label is a name, such as AAAA.
  mono?: boolean
  onClick: () => void
}

// A filter over a list, such as "Failed 24" or "AAAA 12". It stays pressed while it is on, and a second
// click takes it off.
export function FilterButton({ label, count, on, mono = false, onClick }: FilterButtonProps) {
  const { i18n } = useTranslation()
  return (
    <Button type="button" size="sm" variant={on ? "default" : "outline"} aria-pressed={on} onClick={onClick}>
      <span className={mono ? "font-mono" : undefined}>{label}</span>
      {count === undefined ? null : <span className="tabular-nums">{formatCount(count, i18n.language)}</span>}
    </Button>
  )
}
