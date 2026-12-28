// The notice of the wrong codes over a reload. Only the answer of a login gives the count, and the
// server then starts to count anew. So a tab that the phone drops and loads again, or a reload, would
// lose the warning. One key of sessionStorage, "wrongCodes", holds the ID of the account and the count,
// such as { id: "1", count: 4 }. It lasts for the tab, across a reload, and ends with the tab. Neither
// one is a secret. The key goes when the user closes the notice, at the next login and at the end of
// the session.

// The part of the browser that this file uses, so a test can stand in for it. The console passes
// window.
export type WrongCodesWindow = {
  sessionStorage: Pick<Storage, "getItem" | "setItem" | "removeItem">
}

// The window of the tab, or null where there is none, as in Node.
function tab(): WrongCodesWindow | null {
  return typeof window === "undefined" ? null : window
}

// Keeps the count of the login of an account. A store that refuses the write leaves the count in
// memory alone, which holds until a reload.
export function keepWrongCodes(id: string, count: number, win: WrongCodesWindow | null = tab()): void {
  try {
    win?.sessionStorage.setItem("wrongCodes", JSON.stringify({ id, count }))
  } catch {
    // The notice still shows for this load of the page.
  }
}

export function forgetWrongCodes(win: WrongCodesWindow | null = tab()): void {
  try {
    win?.sessionStorage.removeItem("wrongCodes")
  } catch {
    // A store that refuses each call holds no count.
  }
}

// The count that waits for the account, or undefined. The count of another account goes, because its
// session is over. A store that throws, or a value of another shape, gives none.
export function keptWrongCodes(id: string, win: WrongCodesWindow | null = tab()): number | undefined {
  let kept: unknown
  try {
    kept = JSON.parse(win?.sessionStorage.getItem("wrongCodes") ?? "null")
  } catch {
    kept = null
  }
  const { id: owner, count } = (kept ?? {}) as { id?: unknown; count?: unknown }
  if (owner === id && typeof count === "number" && Number.isSafeInteger(count) && count > 0) return count
  forgetWrongCodes(win)
  return undefined
}
