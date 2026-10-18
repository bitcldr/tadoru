"use client"

import { ThemeProvider } from "next-themes"
import { Toaster } from "sonner"

import { ApiProvider } from "@/contexts/api"
import { SessionProvider } from "@/contexts/session"

import "@/i18n"

export function Providers({ children }: Readonly<{ children: React.ReactNode }>) {
  return (
    <ThemeProvider attribute="class" defaultTheme="system" enableSystem>
      <SessionProvider>
        <ApiProvider>{children}</ApiProvider>
      </SessionProvider>
      {/* The toasts sit above the save bar of a settings form, so a toast
          never covers "Review and save". */}
      <Toaster position="bottom-right" offset={{ bottom: "5.5rem" }} mobileOffset={{ bottom: "8rem" }} />
    </ThemeProvider>
  )
}
