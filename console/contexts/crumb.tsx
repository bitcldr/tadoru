import { useLocation } from "@tanstack/react-router"
import { createContext, use, useEffect, useState } from "react"

import type { PageName } from "@/lib/navigation"

// The name of the object that a page shows, such as the name of a zone, for
// the last crumb of the top bar, with the path of the page that gave it. The
// top bar knows only the path, and the name comes from the read of the page.
// A page fills it with useCrumb, and `topCrumbs` of lib/navigation.ts places
// it. The setter and the name are two contexts, so a page that sets the name
// does not render again for it.
const SetNameContext = createContext<((name: PageName | null) => void) | null>(null)
const NameContext = createContext<PageName | null>(null)

// It sits in the dashboard layout, around the top bar and the page.
export function CrumbProvider({ children }: Readonly<{ children: React.ReactNode }>) {
  const [name, setName] = useState<PageName | null>(null)
  return (
    <SetNameContext value={setName}>
      <NameContext value={name}>{children}</NameContext>
    </SetNameContext>
  )
}

// A page of one object calls this with the name that its title shows, or
// null while it has none. The name goes when the page closes.
export function useCrumb(name: string | null): void {
  const setName = use(SetNameContext)
  if (!setName) throw new Error("useCrumb needs CrumbProvider")
  const path = useLocation({ select: (location) => location.pathname })
  useEffect(() => {
    setName(name === null ? null : { path, name })
    return () => setName(null)
  }, [setName, name, path])
}

// The name for the top bar, with its path, or null.
export function useCrumbName(): PageName | null {
  return use(NameContext)
}
