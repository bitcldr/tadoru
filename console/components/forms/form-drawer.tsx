import { Drawer as DrawerPrimitive } from "@base-ui/react/drawer"
import { RiCloseLine } from "@remixicon/react"
import {
  createContext,
  type FocusEvent,
  Fragment,
  type ReactNode,
  type RefObject,
  use,
  useCallback,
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
  afterGone,
  armedLine,
  type ArmedWords,
  type Back,
  backOf,
  cancelLook,
  type CancelState,
  cancelStep,
  cancelWord,
  closeAction,
  closeByUser,
  closeStep,
  holds,
  type IdleWord,
  stateAfter,
} from "@/lib/form-close"
import { cn } from "@/lib/utils"

// The first control of the form that takes the focus as the drawer opens: an
// input, a text area or the button of a choice box (ADR-076). An input out of
// the tab order, such as the hidden input of a zone file, is left out. A form
// with no such field gives the focus to its first control.
const FIRST_FIELD =
  'input:not([type=hidden]):not([disabled]):not([tabindex="-1"]), button[role=combobox]:not([disabled]), textarea:not([disabled])'

// What the drawer needs of its form as a close comes: whether the form holds
// a change, whether it sends, what drops the action that it waits to run,
// and the back of a view that shows second, with what runs it (ADR-070.3).
// FormDrawerFooter writes it, and the drawer reads it only on a close, so a
// change draws nothing again.
type FormLink = {
  edited: boolean
  sending: boolean
  onCloseAsked?: () => void
  back: Back
  onBack?: () => void
}
const FormContext = createContext<RefObject<FormLink> | null>(null)

// What the parts of the footer share with the drawer: the state of Cancel,
// its button, its click and the ends of the armed state: a blur, and the
// Cancel that goes. `onGone` stays the same function, so the effect of Cancel
// runs only as Cancel comes and goes.
type FooterLink = {
  state: CancelState
  button: RefObject<HTMLButtonElement | null>
  onCancel: () => void
  onBlur: (event: FocusEvent<HTMLButtonElement>) => void
  onGone: () => void
}
const FooterContext = createContext<FooterLink | null>(null)

// What Cancel needs of the footer: whether the form sends, when Cancel is
// off, whether the action of the form is destructive, and the words of the
// armed Cancel, if the form gives its own.
type CancelLink = { sending: boolean; destructive: boolean; armed?: ArmedWords }
const CancelContext = createContext<CancelLink>({ sending: false, destructive: false })

type FormDrawerProps = {
  open: boolean
  title: ReactNode
  description?: ReactNode
  // The drawer has slid out and is gone. A panel that the form replaced, such
  // as the path of an answer, comes back then.
  onClosed?: () => void
  // Every close: the action of the form, a close with no change, and a
  // second click on "Discard changes".
  onClose: () => void
  // Where the focus goes as the drawer closes, such as the row that a
  // refusal names. Without it, the focus goes back to the button that opened
  // the drawer.
  finalFocus?: () => HTMLElement | boolean | null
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
// control, such as a field (afterBlur), and when the Cancel goes, such as when
// a review takes the place of the form (afterGone, ADR-052). A form with two
// views must mount a new Cancel at each change of view: give each view its
// own key, so that the old Cancel goes. A view that shows second, such as a
// picker over the form that it fills, gives `onBack` to its footer: there,
// Cancel and each close by the user go back to the first view and hold the
// drawer (ADR-070.3). On a wide screen, the
// first field takes the focus as the drawer opens. On a phone, the drawer
// takes it, so the keyboard does not cover the form before the user picks a
// field. The focus goes back to the button that opened the drawer as it
// closes. While the form sends, nothing closes it, and Cancel is off. Each
// open starts a new form, also an open while the drawer slides out. A form
// that opens from a panel shows alone: the panel hides until `onClosed`
// (features/query-log/path-view.ts).
export function FormDrawer({ open, title, description, onClosed, onClose, finalFocus, children }: FormDrawerProps) {
  const { t } = useTranslation()
  const mobile = useIsMobile()
  const link = useRef<FormLink>({ edited: false, sending: false, back: "none" })
  const button = useRef<HTMLButtonElement>(null)
  const form = useRef<HTMLDivElement>(null)
  const [state, setState] = useState<CancelState>("idle")
  // Each open starts with "Cancel", and with a new form: the count of the
  // opens is the key of the form.
  const [wasOpen, setWasOpen] = useState(open)
  const [opens, setOpens] = useState(0)
  if (open !== wasOpen) {
    setWasOpen(open)
    setState("idle")
    if (open) setOpens(opens + 1)
  }

  const onGone = useCallback(() => setState(afterGone()), [])

  function arm() {
    setState(stateAfter("arm"))
    button.current?.focus()
  }

  // The view shows the first view again, which brings its own Cancel.
  function back() {
    setState(stateAfter("back"))
    link.current.onBack?.()
  }

  const footer: FooterLink = {
    state,
    button,
    onCancel: () => {
      const step = cancelStep(link.current.edited, state, link.current.sending, link.current.back)
      if (step === "hold") return
      link.current.onCloseAsked?.()
      if (step === "arm") arm()
      else if (step === "back") back()
      else onClose()
    },
    onBlur: (event) => setState((current) => afterBlur(current, event.relatedTarget !== null)),
    onGone,
  }

  return (
    <Drawer
      open={open}
      swipeDirection={mobile ? "down" : "right"}
      showSwipeHandle={mobile}
      onOpenChangeComplete={(next) => {
        if (!next) onClosed?.()
      }}
      onOpenChange={(next, details) => {
        if (next) return
        const step = closeStep(details.reason, link.current.edited, state, link.current.sending, link.current.back)
        if (step !== "hold" && closeByUser(details.reason)) link.current.onCloseAsked?.()
        if (holds(step)) details.cancel()
        const action = closeAction(step, details.isCanceled)
        if (action === "arm") arm()
        else if (action === "back") back()
        else if (action === "close") onClose()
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
          finalFocus={finalFocus}
          className={cn(
            "data-[swipe-axis=x]:md:[--drawer-content-width:32rem]",
            // The keyboard of a phone lifts the sheet, and the sheet gets
            // shorter by as much, so the footer stays above the keyboard.
            "data-[swipe-direction=down]:bottom-[var(--drawer-keyboard-inset,0px)]",
            "data-[swipe-axis=y]:[--drawer-content-max-height:calc(100dvh-6rem-var(--drawer-keyboard-inset,0px))]",
          )}
        >
          <div className="flex shrink-0 flex-col gap-1 border-b p-4 pr-12">
            {/* A title can hold a long name, such as an account of 64 letters, so it wraps anywhere. */}
            <DrawerTitle className="text-base font-semibold [overflow-wrap:anywhere]">{title}</DrawerTitle>
            {description ? <DrawerDescription>{description}</DrawerDescription> : null}
          </div>
          <div ref={form} className="flex min-h-0 flex-1 flex-col">
            <FormContext value={link}>
              <FooterContext value={footer}>
                <Fragment key={opens}>{children}</Fragment>
              </FooterContext>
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

// The back of a view. `onBack` can be absent or undefined, such as in a review
// that shows after a form or alone. `backLoses` needs `onBack`, and the words
// of the armed button that goes back.
type BackProps = { onBack?: () => void; backLoses?: false } | { onBack: () => void; backLoses: true; armed: ArmedWords }

type FooterProps = {
  edited: boolean
  sending?: boolean
  destructive?: boolean
  armed?: ArmedWords
  onCloseAsked?: () => void
  children: ReactNode
} & BackProps

// The actions of the form, under the body: FormDrawerCancel, then the
// action. On a phone, the action comes first, over the whole width, and the
// line of an armed Cancel is above them. `edited` says whether the form holds
// a change, so a close arms Cancel first. `sending` is true while the form
// waits for the server, or reads a file before it sends: nothing closes the
// drawer then, and Cancel is off. `destructive` says that the action of the
// form is destructive, such as "Replace records": the armed Cancel then keeps
// the outline and only its text turns red, so it does not look like a second
// destructive action. `onCloseAsked` drops an action that the form waits to
// run, as the user asks to close. `armed` gives the words of the armed
// Cancel and of its line, where a close loses something of its own, such as
// a new token. Without it, they are "Discard changes" and its line.
// `onBack` makes the view a second view of the drawer (ADR-070.3): Cancel,
// which then says "Back" (`word="back"`), and each close by the user run it
// and hold the drawer, with or without a change. `backLoses` says that the
// back loses what the user typed in the view: where the view holds a change,
// the first close arms the button, and the second goes back. Such a view
// gives its own `armed` words, such as "Discard and go back", because the
// armed button goes back and does not close.
export function FormDrawerFooter({
  edited,
  sending = false,
  destructive = false,
  armed,
  onCloseAsked,
  onBack,
  backLoses,
  children,
}: FooterProps) {
  const { t } = useTranslation()
  const footer = use(FooterContext)
  const formRef = use(FormContext)
  const line = armedLine(footer?.state ?? "idle", armed)
  const back = backOf(onBack !== undefined, backLoses === true)
  useLayoutEffect(() => {
    if (formRef) formRef.current = { edited, sending, onCloseAsked, back, onBack }
  }, [formRef, edited, sending, onCloseAsked, back, onBack])
  return (
    <div className="bg-muted/50 flex shrink-0 flex-col-reverse gap-2 border-t p-4 pb-[max(1rem,env(safe-area-inset-bottom))] md:flex-row md:items-center md:justify-end">
      <CancelContext value={{ sending, destructive, armed }}>{children}</CancelContext>
      {/* Stays mounted, so a screen reader reads the line as it comes. */}
      <p aria-live="polite" className="text-muted-foreground text-sm empty:sr-only md:order-first md:mr-auto">
        {line === null ? null : t(line)}
      </p>
    </div>
  )
}

// "Cancel" of the form. With a change in the form, the first click makes it
// "Discard changes", and the second discards. The focus that moves to another
// control makes it "Cancel" again, and so does a change of view, such as from
// the review back to the form, which shows a new Cancel. A view change must
// mount a new Cancel, so each view has its own key: a Cancel that stays
// mounted keeps the arm. It is off while the
// form sends. In a form whose action is destructive, the armed Cancel keeps
// the outline, with red text. A review before a save says "Back" in its place
// (`word="back"`). The review holds no change, so its "Back" never arms. It
// closes the drawer at once, or goes back to the form at once where the
// footer gives `onBack`. A second view with `backLoses` says "Back" too, and
// arms it where the view holds a change, with the words of the view. A view
// that shows what the server made, such as a new token, says "Close"
// (`word="close"`).
export function FormDrawerCancel({ word = "cancel" }: { word?: IdleWord }) {
  const { t } = useTranslation()
  const footer = use(FooterContext)
  const { sending, destructive, armed } = use(CancelContext)
  const state = footer?.state ?? "idle"
  const look = cancelLook(state, destructive)
  const onGone = footer?.onGone
  // Before the browser paints the Cancel that comes in its place.
  useLayoutEffect(() => onGone, [onGone])
  return (
    <Button
      ref={footer?.button}
      type="button"
      disabled={sending}
      variant={look === "destructive" ? "destructive" : "outline"}
      className={look === "outlineRed" ? "text-destructive hover:text-destructive" : undefined}
      onClick={footer?.onCancel}
      onBlur={footer?.onBlur}
    >
      {t(cancelWord(state, word, armed))}
    </Button>
  )
}
