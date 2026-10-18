// Tells which call in a series is the newest. Each start gives a check. The
// check answers true until the next start or a stop. A caller uses it to drop
// an answer that came after a newer request, or after the page closed.
export type Latest = {
  start: () => () => boolean
  stop: () => void
}

export function latest(): Latest {
  let current = 0
  return {
    start() {
      current += 1
      const mine = current
      return () => mine === current
    },
    stop() {
      current += 1
    },
  }
}
