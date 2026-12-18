import { useTranslation } from "react-i18next"

import { STATE_CLASS } from "@/features/zones/state-class"
import type { StateWord } from "@/features/zones/view"
import { textOf } from "@/lib/phrase"

// The parts of a read-only panel on the page of a zone, such as the panel of a stub zone and the
// panel of a local root: one row of a list of labels and values, a list of names or addresses, and
// a word in the color of its state.

// One row: the label, then the value, with an optional help line under it.
export function PanelItem({ label, note, children }: { label: string; note?: string; children: React.ReactNode }) {
  return (
    <>
      <dt className="text-muted-foreground">{label}</dt>
      <dd className="min-w-0">
        {children}
        {note === undefined ? null : <p className="text-muted-foreground mt-1">{note}</p>}
      </dd>
    </>
  )
}

// Names or addresses, one on each line, in the mono face with tabular figures.
export function PanelList({ items }: { items: readonly string[] }) {
  return (
    <ul className="flex flex-col gap-1">
      {items.map((item, index) => (
        <li key={index} className="font-mono wrap-anywhere tabular-nums">
          {item}
        </li>
      ))}
    </ul>
  )
}

// A word in the color of its state. A `null` color is the plain color of the text.
export function PanelWord({ word }: { word: StateWord }) {
  const { t } = useTranslation()
  return <span className={word.color === null ? undefined : STATE_CLASS[word.color]}>{textOf(word.word, t)}</span>
}
