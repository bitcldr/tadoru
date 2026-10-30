"use client"

import { useEffect, useSyncExternalStore } from "react"

import { type Theme, themeStore, type ThemeStore } from "@/lib/theme"

// Made on first use, because the prerender of the export has no window.
let store: ThemeStore | null = null

function themes(): ThemeStore {
  store ??= themeStore(window)
  return store
}

const subscribe = (listener: () => void) => themes().subscribe(listener)
const read = () => themes().read()
const setTheme = (theme: Theme) => themes().choose(theme)

// The choice of the user and the function that changes it. The export is
// prerendered with system, and the browser reads the key.
export function useTheme(): { theme: Theme; setTheme: (theme: Theme) => void } {
  const theme = useSyncExternalStore(subscribe, read, () => "system" as const)
  return { theme, setTheme }
}

// public/theme.js sets the class on <html> before the first paint. The
// provider sets it again only after a change: a choice, a choice in another
// tab, or a change of the theme of the operating system. It adds no <style>
// element and does not stop transitions (ADR-017).
export function ThemeProvider({ children }: Readonly<{ children: React.ReactNode }>) {
  useEffect(() => {
    const current = themes()
    return current.subscribe(current.show)
  }, [])
  return children
}
