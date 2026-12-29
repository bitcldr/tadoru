// The BroadcastChannel of one browser for a test with more than one tab. Each channel gets what the others
// send, in a later turn and as a copy, and never what it sent itself. `sent` holds every message.
import type { TabChannel } from "../lib/session/tabs.ts"

export function tabBus(): { open: () => TabChannel; sent: unknown[]; count: () => number } {
  const channels = new Set<TabChannel>()
  const sent: unknown[] = []
  const open = (): TabChannel => {
    const mine: TabChannel = {
      onmessage: null,
      postMessage: (message: unknown) => {
        const data: unknown = structuredClone(message)
        sent.push(data)
        for (const other of channels) {
          if (other !== mine) queueMicrotask(() => other.onmessage?.(new MessageEvent("message", { data })))
        }
      },
      close: () => void channels.delete(mine),
    }
    channels.add(mine)
    return mine
  }
  return { open, sent, count: () => channels.size }
}
