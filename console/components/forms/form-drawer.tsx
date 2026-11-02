import { Drawer as DrawerPrimitive } from "@base-ui/react/drawer"
import { RiCloseLine } from "@remixicon/react"
import {
  createContext,
  type FocusEvent,
  type ReactNode,
  type RefObject,
  use,
  useLayoutEffect,
  useRef,
  useState,
} from "react"
import { useTranslation } from "react-i18next"

import { Button } from "@/components/ui/button"
import { Drawer, DrawerClose, DrawerContent, DrawerDescription, DrawerTitle } from "@/components/ui/drawer"
import { useIsMobile } from "@/hooks/use-mobile"
import {
  afterBlur,
  afterHold,
  type CancelState,
  cancelStep,
  closeByUser,
  closeStep,
  stateAfter,
} from "@/lib/form-close"
import { cn } from "@/lib/utils"

// The first control of the form that takes the focus as the drawer opens.
const FIRST_FIELD = "input:not([type=hidden]):not([disabled]), select:not([disabled]), textarea:not([disabled])"

// What the drawer needs of its form as a close comes: whether the form holds
// a change, and what drops the action that it waits to run. FormDrawerFooter
// writes it, and the drawer reads it only on a close, so a change draws
// nothing again.
type FormLink = { edited: boolean; onCloseAsked?: () => void }
const FormContext = createContext<RefObject<FormLink> | null>(null)

// What the parts of the footer share with the drawer: the state of Cancel,
// its button, its click and the end of the armed state.
type FooterLink = {
  state: CancelState
  button: RefObject<HTMLButtonElement | null>
  onCancel: () => void
  onBlur: (event: FocusEvent<HTMLButtonElement>) => void
}
const FooterContext = createContext<FooterLink | null>(null)

type FormDrawerProps = {
  open: boolean
  title: ReactNode
  description?: ReactNode
  // Every close: the action of the form, a close with no change, and a
  // second click on "Discard changes".
  onClose: () => void
  // The form: FormDrawerBody, then FormDrawerFooter, in one <form>.
  children: ReactNode
}

// A form that adds or edits one item (ADR-049). On a screen of 768 px and
// wider, it slides in from the right, beside the table. On a phone, it rises
// from the bottom, with a handle, and it stays above the keyboard of the
// phone. The title and the footer stay, and only the body scrolls, so the
// actions are always on screen.
//
// A form with no change closes at once. When the form holds a change, the
// first Cancel arms it: it says "Discard changes", and a line says what a
// second click does. Escape, a click outside, the close button and a swipe
// arm it too, and move the focus to it. A second click or a second Escape
// discards and closes. The armed state ends when the focus moves to another
// control, such as a field (afterBlur). On a wide screen, the
// first field takes the focus as the drawer opens. On a phone, the drawer
// takes it, so the keyboard does not cover the form before the user picks a
// field. The focus goes back to the button that opened the drawer as it
// closes.
export function FormDrawer({ open, title, description, onClose, children }: FormDrawerProps) {
  const { t } = useTranslation()
  const mobile = useIsMobile()
  const link = useRef<FormLink>({ edited: false })
  const button = useRef<HTMLButtonElement>(null)
  const form = useRef<HTMLDivElement>(null)
  const [state, setState] = useState<CancelState>("idle")
  // Each open starts with "Cancel".
  const [wasOpen, setWasOpen] = useState(open)
  if (open !== wasOpen) {
    setWasOpen(open)
    setState("idle")
  }

  function arm() {
    setState(stateAfter("arm"))
    button.current?.focus()
  }

  const footer: FooterLink = {
    state,
    button,
    onCancel: () => {
      link.current.onCloseAsked?.()
      const step = cancelStep(link.current.edited, state)
      if (step === "arm") arm()
      else onClose()
    },
    onBlur: (event) => setState((current) => afterBlur(current, event.relatedTarget !== null)),
  }

  return (
    <Drawer
      open={open}
      swipeDirection={mobile ? "down" : "right"}
      showSwipeHandle={mobile}
      onOpenChange={(next, details) => {
        if (next) return
        if (closeByUser(details.reason)) link.current.onCloseAsked?.()
        if (closeStep(details.reason, link.current.edited, state) === "arm") {
          details.cancel()
          // The back gesture of Android closes the drawer anyway.
          if (afterHold(details.isCanceled) === "arm") {
            arm()
            return
          }
        }
        onClose()
      }}
    >
      {/* Around the viewport of the drawer, which takes the keyboard inset. */}
      <DrawerPrimitive.VirtualKeyboardProvider>
        <DrawerContent
          initialFocus={(type) =>
            mobile || type === "touch"
              ? (form.current?.closest<HTMLElement>('[data-slot="drawer-popup"]') ?? true)
              : (form.current?.querySelector<HTMLElement>(FIRST_FIELD) ?? true)
          }
          className={cn(
            "data-[swipe-axis=x]:md:[--drawer-content-width:32rem]",
            // The keyboard of a phone lifts the sheet, and the sheet gets
            // shorter by as much, so the footer stays above the keyboard.
            "data-[swipe-direction=down]:bottom-[var(--drawer-keyboard-inset,0px)]",
            "data-[swipe-axis=y]:[--drawer-content-max-height:calc(100dvh-6rem-var(--drawer-keyboard-inset,0px))]",
          )}
        >
          <div className="flex shrink-0 flex-col gap-1 border-b p-4 pr-12">
            <DrawerTitle className="text-base font-semibold">{title}</DrawerTitle>
            {description ? <DrawerDescription>{description}</DrawerDescription> : null}
          </div>
          <div ref={form} className="flex min-h-0 flex-1 flex-col">
            <FormContext value={link}>
              <FooterContext value={footer}>{children}</FooterContext>
            </FormContext>
          </div>
          <DrawerClose render={<Button variant="ghost" className="absolute top-3 right-3" size="icon-sm" />}>
            <RiCloseLine />
            <span className="sr-only">{t("feedback.close")}</span>
          </DrawerClose>
        </DrawerContent>
      </DrawerPrimitive.VirtualKeyboardProvider>
    </Drawer>
  )
}

// The fields of the form, the one part of the drawer that scrolls.
export function FormDrawerBody({ className, children }: { className?: string; children: ReactNode }) {
  return (
    <div className={cn("flex min-h-0 flex-1 flex-col gap-4 overflow-y-auto overscroll-contain p-4", className)}>
      {children}
    </div>
  )
}

// The actions of the form, under the body: FormDrawerCancel, then the
// action. On a phone, the action comes first, over the whole width, and the
// line of an armed Cancel is above them. `edited` says whether the form holds
// a change, so a close arms Cancel first. `onCloseAsked` drops an action
// that the form waits to run, as the user asks to close.
export function FormDrawerFooter({
  edited,
  onCloseAsked,
  children,
}: {
  edited: boolean
  onCloseAsked?: () => void
  children: ReactNode
}) {
  const { t } = useTranslation()
  const footer = use(FooterContext)
  const formRef = use(FormContext)
  useLayoutEffect(() => {
    if (formRef) formRef.current = { edited, onCloseAsked }
  }, [formRef, edited, onCloseAsked])
  return (
    <div className="bg-muted/50 flex shrink-0 flex-col-reverse gap-2 border-t p-4 pb-[max(1rem,env(safe-area-inset-bottom))] md:flex-row md:items-center md:justify-end">
      {children}
      {/* Stays mounted, so a screen reader reads the line as it comes. */}
      <p aria-live="polite" className="text-muted-foreground text-sm empty:sr-only md:order-first md:mr-auto">
        {footer?.state === "armed" ? t("feedback.discardAgain") : null}
      </p>
    </div>
  )
}

// "Cancel" of the form. With a change in the form, the first click makes it
// "Discard changes", and the second discards. The focus that moves to another
// control makes it "Cancel" again.
export function FormDrawerCancel() {
  const { t } = useTranslation()
  const footer = use(FooterContext)
  const armed = footer?.state === "armed"
  return (
    <Button
      ref={footer?.button}
      type="button"
      variant={armed ? "destructive" : "outline"}
      onClick={footer?.onCancel}
      onBlur={footer?.onBlur}
    >
      {armed ? t("feedback.discardChanges") : t("feedback.cancel")}
    </Button>
  )
}
