// The releases that this tab already named in a toast, so a newer release gives one toast for each
// tab, also across a reload and a logout. One key of sessionStorage holds each release, such as
// "releaseToast:1.2.0". The console takes sessionStorage for its lifetime: it lasts for the tab,
// across a reload, and ends with the tab. A version is no secret. A set in memory comes first, so
// a store that refuses a call still gives one toast for each load of the page.

// The part of web storage that this file uses, so a test can pass its own store.
export type ReleaseStore = Pick<Storage, "getItem" | "setItem">

const shown = new Set<string>()

// The store of the tab, or null where the browser refuses web storage.
function tabStore(): ReleaseStore | null {
  try {
    return window.sessionStorage
  } catch {
    return null
  }
}

// True where this tab named the release in a toast before.
export function wasShown(latest: string, store: ReleaseStore | null = tabStore()): boolean {
  if (shown.has(latest)) return true
  try {
    return store?.getItem(`releaseToast:${latest}`) === "1"
  } catch {
    return false
  }
}

// Marks the release as named in a toast, in memory and then in the store.
export function markShown(latest: string, store: ReleaseStore | null = tabStore()): void {
  shown.add(latest)
  try {
    store?.setItem(`releaseToast:${latest}`, "1")
  } catch {
    // A store that refuses the write leaves the set in memory, which holds for this load.
  }
}
