// The rules of the theme. A user chooses light, dark or system, and the
// console keeps the choice in the key "theme" of localStorage. The theme is a
// preference, not a secret, so ADR-003 allows it there. public/theme.js
// follows the same rules before the first paint, and themeStore after it.

export type Theme = "light" | "dark" | "system"

// The theme that shows: the class on <html> and its color-scheme.
export type ShownTheme = "light" | "dark"

// A value that is not a theme, such as a missing key, means system.
export function parseTheme(value: string | null): Theme {
  return value === "light" || value === "dark" ? value : "system"
}

// System follows the theme of the operating system.
export function shownTheme(theme: Theme, systemDark: boolean): ShownTheme {
  if (theme !== "system") return theme
  return systemDark ? "dark" : "light"
}

const DARK_QUERY = "(prefers-color-scheme: dark)"

// The parts of the browser that the theme uses, so a test can stand in for
// them. contexts/theme.tsx passes window.
export type ThemeWindow = {
  localStorage: Pick<Storage, "getItem" | "setItem">
  matchMedia: (query: string) => Pick<MediaQueryList, "matches" | "addEventListener" | "removeEventListener">
  addEventListener: (type: "storage", listener: () => void) => void
  removeEventListener: (type: "storage", listener: () => void) => void
  document: { documentElement: { classList: Pick<DOMTokenList, "add" | "remove">; style: { colorScheme: string } } }
}

export type ThemeStore = {
  // The choice of the user.
  read: () => Theme
  // Keeps the choice and tells each listener.
  choose: (theme: Theme) => void
  // Calls the listener after a choice, after a choice in another tab, and
  // after a change of the theme of the operating system. Gives the function
  // that stops it.
  subscribe: (listener: () => void) => () => void
  // Sets the class and the color-scheme of <html>, as public/theme.js does.
  show: () => void
}

// The only code of the console that touches web storage, and only the key
// "theme" (ADR-045.6). A browser can refuse web storage. Then the choice
// stays in memory until a reload, and a page that loads follows the system.
export function themeStore(win: ThemeWindow): ThemeStore {
  const listeners = new Set<() => void>()
  let unkept: Theme | null = null

  function read(): Theme {
    if (unkept) return unkept
    try {
      return parseTheme(win.localStorage.getItem("theme"))
    } catch {
      return "system"
    }
  }

  function choose(theme: Theme) {
    try {
      win.localStorage.setItem("theme", theme)
      unkept = null
    } catch {
      unkept = theme
    }
    for (const listener of listeners) listener()
  }

  function subscribe(listener: () => void): () => void {
    const call = () => listener()
    const media = win.matchMedia(DARK_QUERY)
    listeners.add(call)
    win.addEventListener("storage", call)
    media.addEventListener("change", call)
    return () => {
      listeners.delete(call)
      win.removeEventListener("storage", call)
      media.removeEventListener("change", call)
    }
  }

  function show() {
    const shown = shownTheme(read(), win.matchMedia(DARK_QUERY).matches)
    const root = win.document.documentElement
    root.classList.remove("light", "dark")
    root.classList.add(shown)
    root.style.colorScheme = shown
  }

  return { read, choose, subscribe, show }
}
