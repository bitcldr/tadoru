import { useTranslation } from "react-i18next"

import { markValues, type PathLine, type PathStop, splitMarks } from "@/lib/path-line"

type StopProps = { label: string; stop: PathStop; marker?: string; last?: boolean }

// One stop of a path, in its <ol>: a dot on the line, its label, its text,
// and the lines under it. The query log and the search of the lists draw
// their paths with it. The line runs down the left side of the path.
// `marker` is the class of a dot with a state color, and the last stop has
// no line under its dot.
export function Stop({ label, stop, marker, last = false }: StopProps) {
  return (
    <li className="flex min-w-0 gap-3">
      <div aria-hidden="true" className="flex flex-col items-center pt-1">
        <span className={`size-3.5 shrink-0 rounded-full border-2 ${marker ?? "border-foreground bg-background"}`} />
        {last ? null : <span className="bg-border w-0.5 flex-1" />}
      </div>
      <div className="flex min-w-0 flex-col gap-1 pb-6">
        <p className="text-muted-foreground text-sm">{label}</p>
        <p className="wrap-anywhere">
          <Line line={stop} />
        </p>
        {stop.details.length === 0 ? null : (
          <ul className="text-muted-foreground flex flex-col gap-1 text-sm">
            {stop.details.map((line, index) => (
              // Two lines can share a key, such as two extended errors, so the place is the key.
              <li key={index} className="wrap-anywhere">
                <Line line={line} />
              </li>
            ))}
          </ul>
        )}
      </div>
    </li>
  )
}

// The text of a line, with names and addresses in the mono face.
export function Line({ line }: { line: PathLine }) {
  const { t } = useTranslation()
  const parts = splitMarks(t(line.key, markValues(line)), line.values)
  return parts.map((part, index) =>
    part.mono ? (
      <span key={index} className="font-mono">
        {part.text}
      </span>
    ) : (
      part.text
    ),
  )
}
