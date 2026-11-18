import { Toaster } from "sonner"

import { ApiProvider } from "@/contexts/api"
import { RecordsHandoffProvider } from "@/contexts/records-handoff"
import { SessionProvider } from "@/contexts/session"
import { ThemeProvider } from "@/contexts/theme"

import "@/i18n"

export function Providers({ children }: Readonly<{ children: React.ReactNode }>) {
  return (
    <ThemeProvider>
      <SessionProvider>
        <ApiProvider>
          {/* The lines that the DNS client hands to the page of a zone (ADR-080). */}
          <RecordsHandoffProvider>{children}</RecordsHandoffProvider>
        </ApiProvider>
      </SessionProvider>
      {/* The toasts sit above the save bar of a settings form, so a toast
          never covers "Review and save". */}
      <Toaster position="bottom-right" offset={{ bottom: "5.5rem" }} mobileOffset={{ bottom: "8rem" }} />
    </ThemeProvider>
  )
}
