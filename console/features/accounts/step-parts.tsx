import { type ComponentProps, createContext, type ReactNode, use } from "react"

import { FormDrawerBody, FormDrawerCancel, FormDrawerFooter } from "@/components/forms/form-drawer"

// The parts of a step of the second factor. In a drawer, they are the ones of each form. On the page of a
// session that can only turn the factor on, the step stands in the page itself. Nothing closes it there, so it
// has no "Cancel", and "Log out" of the page is the other way on.
const OnPage = createContext(false)

export function StepsOnPage({ children }: { children: ReactNode }) {
  return <OnPage value={true}>{children}</OnPage>
}

export function StepBody({ children }: { children: ReactNode }) {
  return use(OnPage) ? (
    <div className="flex flex-col gap-4">{children}</div>
  ) : (
    <FormDrawerBody>{children}</FormDrawerBody>
  )
}

// The button that opens the console after the last step stands on the page alone, because a drawer has "Close".
export function StepFooter({ children, ...footer }: ComponentProps<typeof FormDrawerFooter>) {
  if (!use(OnPage)) return <FormDrawerFooter {...footer}>{children}</FormDrawerFooter>
  return <div className="flex flex-col gap-2 pt-6 empty:hidden md:flex-row">{children}</div>
}

export function StepCancel(props: ComponentProps<typeof FormDrawerCancel>) {
  return use(OnPage) ? null : <FormDrawerCancel {...props} />
}

export function PageOnly({ children }: { children: ReactNode }) {
  return use(OnPage) ? children : null
}
