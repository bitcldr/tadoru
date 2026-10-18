import { ContractLine } from "@/components/shell/contract-line"

// The frame of the login and setup pages: the contract line above the form.
// A server with another contract can refuse a login with a bare 400, so the
// user sees the cause here too.
export default function AuthLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return (
    <div className="flex min-h-svh flex-col">
      <ContractLine />
      {children}
    </div>
  )
}
