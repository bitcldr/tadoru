// The light edge around the code, in modules. A phone needs four to find it.
const EDGE = 4

// A QR code as SVG elements: each row holds its modules, and true is a dark one. It is black on white in both
// themes, because some phones read no light code on a dark ground. The policy of the console allows no inline
// style, and this needs none. `label` is its text for a screen reader.
export function QrCode({ rows, label }: { rows: readonly (readonly boolean[])[]; label: string }) {
  const size = rows.length + 2 * EDGE
  return (
    <svg
      role="img"
      aria-label={label}
      viewBox={`0 0 ${size} ${size}`}
      shapeRendering="crispEdges"
      className="size-56 shrink-0 self-center rounded-md"
    >
      <rect width={size} height={size} fill="#fff" />
      <path fill="#000" d={darkRuns(rows)} />
    </svg>
  )
}

// One bar for each run of dark modules in a row, so no gap shows between two of them.
function darkRuns(rows: readonly (readonly boolean[])[]): string {
  return rows
    .flatMap((row, y) =>
      row.flatMap((dark, x) => {
        if (!dark || row[x - 1]) return []
        const end = row.indexOf(false, x)
        const length = (end === -1 ? row.length : end) - x
        return [`M${x + EDGE} ${y + EDGE}h${length}v1h-${length}z`]
      }),
    )
    .join("")
}
