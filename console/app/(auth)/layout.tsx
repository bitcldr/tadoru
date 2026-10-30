import { AuthFrame } from "@/components/shell/auth-frame"

export default function AuthLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return <AuthFrame>{children}</AuthFrame>
}
