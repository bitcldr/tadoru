import { useSyncExternalStore } from "react"
import { Toaster } from "sonner"

import { ApiProvider } from "@/contexts/api"
import { RecordsHandoffProvider } from "@/contexts/records-handoff"
import { SessionProvider } from "@/contexts/session"
import { ThemeProvider } from "@/contexts/theme"
import { toastDrops } from "@/lib/feedback/toast"

import "@/i18n"

export function Providers({ children }: Readonly<{ children: React.ReactNode }>) {
  const drops = useSyncExternalStore(toastDrops.subscribe, toastDrops.count, toastDrops.count)
  return (
    <ThemeProvider>
      <SessionProvider>
        <ApiProvider>
          {/* The lines that the DNS client hands to the page of a zone. */}
          <RecordsHandoffProvider>{children}</RecordsHandoffProvider>
        </ApiProvider>
      </SessionProvider>
      {/* The toasts sit above the save bar of a settings form, so a toast
          never covers "Review and save". */}
      <Toaster key={drops} position="bottom-right" offset={{ bottom: "5.5rem" }} mobileOffset={{ bottom: "8rem" }} />
    </ThemeProvider>
  )
}
