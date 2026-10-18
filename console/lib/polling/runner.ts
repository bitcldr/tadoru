// Runs one read of a poll at a time. The hook of hooks/use-polling.ts gives
// it what to do when a read starts and ends, so a test reaches each rule with
// no React and no timer.
// - A run while a read is in flight does nothing, so two reads never overlap.
// - A read that throws still ends. A read gives its failure to the page in its
//   own result, so the error is dropped and the poll goes on.
// - stop aborts the read in flight. That read does not end, so it sets no
//   time of a last read.
export type RunnerRead = (signal: AbortSignal) => Promise<unknown>

export type Runner = { run: (read: RunnerRead) => void; stop: () => void }

export function createRunner(
  on: { start: () => void; end: (at: number) => void },
  now: () => number = Date.now,
): Runner {
  let flight: AbortController | null = null
  return {
    run(read) {
      if (flight) return
      const controller = new AbortController()
      flight = controller
      on.start()
      read(controller.signal)
        .catch(() => undefined)
        .finally(() => {
          if (controller.signal.aborted) return
          flight = null
          on.end(now())
        })
    },
    stop() {
      flight?.abort()
      flight = null
    },
  }
}
