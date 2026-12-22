import { useTranslation } from "react-i18next"

import type { Mark } from "@/features/cache/list"

const COLOR: Readonly<Record<NonNullable<Mark["color"]>, string>> = {
  crimson: "text-crimson",
  ochre: "text-ochre",
}

// The states of a name in a row, such as "AAAA failed" and "MX stale". Each one says its state in
// words, and the color repeats it.
export function Marks({ marks }: { marks: readonly Mark[] }) {
  const { t } = useTranslation()
  return marks.map((mark) => (
    <span key={mark.key} className={mark.color ? COLOR[mark.color] : "text-muted-foreground"}>
      {t(mark.key, mark.values)}
    </span>
  ))
}
