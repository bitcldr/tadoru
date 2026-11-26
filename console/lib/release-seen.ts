// The releases that this tab already named in a toast, so a newer release gives one toast for each
// tab, also across a reload and a logout. One key of sessionStorage holds each release, such as
// "releaseToast:1.2.0". The console takes sessionStorage for its lifetime: it lasts for the tab,
// across a reload, and ends with the tab. A version is no secret. A set in memory comes first, so
// a store that refuses a call still gives one toast for each load of the page.

// The part of the browser that this file uses, so a test can stand in for it. The console passes
// window.
export type ReleaseWindow = {
  sessionStorage: Pick<Storage, "getItem" | "setItem">
}

const shown = new Set<string>()

// The window of the tab, or null where there is none, as in Node.
function tab(): ReleaseWindow | null {
  return typeof window === "undefined" ? null : window
}

// True where this tab named the release in a toast before. A store that throws counts as empty.
export function wasShown(latest: string, win: ReleaseWindow | null = tab()): boolean {
  if (shown.has(latest)) return true
  if (win === null) return false
  try {
    return win.sessionStorage.getItem(`releaseToast:${latest}`) === "1"
  } catch {
    return false
  }
}

// Marks the release as named in a toast, in memory and then in the store.
export function markShown(latest: string, win: ReleaseWindow | null = tab()): void {
  shown.add(latest)
  if (win === null) return
  try {
    win.sessionStorage.setItem(`releaseToast:${latest}`, "1")
  } catch {
    // A store that refuses the write leaves the set in memory, which holds for this load.
  }
}
