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
      <Toaster position="bottom-right" />
    </ThemeProvider>
  )
}
