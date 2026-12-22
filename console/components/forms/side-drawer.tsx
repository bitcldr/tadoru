import { Drawer as DrawerPrimitive } from "@base-ui/react/drawer"
import { RiArrowUpSLine, RiCloseLine } from "@remixicon/react"
import type { ReactNode, Ref } from "react"
import { useTranslation } from "react-i18next"

import { Button } from "@/components/ui/button"
import { Drawer, DrawerClose, DrawerContent, DrawerDescription, DrawerTitle } from "@/components/ui/drawer"
import { DropdownMenu, DropdownMenuContent, DropdownMenuTrigger } from "@/components/ui/dropdown-menu"
import { useIsMobile } from "@/hooks/use-mobile"
import { cn } from "@/lib/utils"

// The one look of every drawer of the console. A form (form-drawer.tsx) and the panel that shows one item
// (DetailDrawer) are both made of these parts, so they have the same width, corners, header, close button
// and bar at the bottom. On a screen of 768 px and wider, a drawer slides in from the right, beside the
// table. On a phone, it rises from the bottom, with a handle.

type FrameProps = Pick<DrawerPrimitive.Popup.Props, "initialFocus" | "finalFocus"> & {
  title: ReactNode
  description?: ReactNode
  // The description is for a screen reader alone.
  quiet?: boolean
  className?: string
  // The body, which scrolls, and then the bar at the bottom.
  children: ReactNode
}

// The frame of a drawer: its size, its title, which stays while the body scrolls, and its close button.
export function DrawerFrame({ title, description, quiet = false, className, children, ...focus }: FrameProps) {
  const { t } = useTranslation()
  return (
    // Around the viewport of the drawer, which takes the keyboard inset.
    <DrawerPrimitive.VirtualKeyboardProvider>
      <DrawerContent
        {...focus}
        className={cn(
          "data-[swipe-axis=x]:md:[--drawer-content-width:32rem]",
          // The keyboard of a phone lifts the sheet, and the sheet gets
          // shorter by as much, so the footer stays above the keyboard.
          "data-[swipe-direction=down]:bottom-[var(--drawer-keyboard-inset,0px)]",
          "data-[swipe-axis=y]:[--drawer-content-max-height:calc(100dvh-6rem-var(--drawer-keyboard-inset,0px))]",
          className,
        )}
      >
        <div className="flex shrink-0 flex-col gap-1 border-b p-4 pr-12">
          {/* A title can hold a long name, such as an account of 64 letters, so it wraps anywhere. */}
          <DrawerTitle className="text-base font-semibold [overflow-wrap:anywhere]">{title}</DrawerTitle>
          {description ? (
            <DrawerDescription className={quiet ? "sr-only" : undefined}>{description}</DrawerDescription>
          ) : null}
        </div>
        {children}
        <DrawerClose render={<Button variant="ghost" className="absolute top-3 right-3" size="icon-sm" />}>
          <RiCloseLine />
          <span className="sr-only">{t("feedback.close")}</span>
        </DrawerClose>
      </DrawerContent>
    </DrawerPrimitive.VirtualKeyboardProvider>
  )
}

// The body of a drawer, the one part that scrolls.
export function DrawerBody({ className, children }: { className?: string; children: ReactNode }) {
  return (
    <div className={cn("flex min-h-0 flex-1 flex-col gap-4 overflow-y-auto overscroll-contain p-4", className)}>
      {children}
    </div>
  )
}

// The bar at the bottom of a drawer.
export function DrawerBar({ children }: { children: ReactNode }) {
  return (
    <div className="bg-muted/50 flex shrink-0 flex-col-reverse gap-2 border-t p-4 pb-[max(1rem,env(safe-area-inset-bottom))] md:flex-row md:items-center md:justify-end">
      {children}
    </div>
  )
}

type DetailDrawerProps = Pick<FrameProps, "title" | "description" | "finalFocus" | "children"> & {
  open: boolean
  onClose: () => void
  // The drawer is out of sight and out of the tab order, while a form that it opened shows alone.
  hidden?: boolean
  // The bar at the bottom: DrawerActions, or nothing.
  actions?: ReactNode
}

// The panel that shows one item, such as the path of an answer or one blocklist. It holds nothing that the
// user typed, so every close closes it at once.
export function DetailDrawer({ open, onClose, hidden = false, actions, children, ...frame }: DetailDrawerProps) {
  const mobile = useIsMobile()
  return (
    <Drawer
      open={open}
      swipeDirection={mobile ? "down" : "right"}
      showSwipeHandle={mobile}
      onOpenChange={(next) => (next ? undefined : onClose())}
    >
      <DrawerFrame {...frame} quiet className={hidden ? "invisible" : undefined}>
        <DrawerBody className="gap-6">{children}</DrawerBody>
        {actions}
      </DrawerFrame>
    </Drawer>
  )
}

// The bar of a DetailDrawer: one menu with what the user can do with the item. `children` are its items.
export function DrawerActions({
  ref,
  label,
  children,
}: {
  ref?: Ref<HTMLButtonElement>
  label: string
  children: ReactNode
}) {
  return (
    <DrawerBar>
      <DropdownMenu>
        <DropdownMenuTrigger ref={ref} render={<Button variant="outline" />}>
          {label}
          <RiArrowUpSLine aria-hidden="true" data-icon="inline-end" />
        </DropdownMenuTrigger>
        <DropdownMenuContent side="top" align="end" className="w-auto">
          {children}
        </DropdownMenuContent>
      </DropdownMenu>
    </DrawerBar>
  )
}
