"use client"

import { ThemeProvider } from "next-themes"
import { Toaster } from "sonner"

import "@/i18n"

export function Providers({ children }: Readonly<{ children: React.ReactNode }>) {
  return (
    <ThemeProvider attribute="class" defaultTheme="system" enableSystem disableTransitionOnChange>
      {children}
      <Toaster position="bottom-right" />
    </ThemeProvider>
  )
}
