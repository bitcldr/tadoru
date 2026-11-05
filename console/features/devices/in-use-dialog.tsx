import { useState } from "react"
import { useTranslation } from "react-i18next"

import {
  AlertDialog,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog"

type InUseProps = {
  // The group and the devices that are in it, or null for a closed dialog.
  group: { name: string; devices: readonly string[] } | null
  onClose: () => void
  // Where the focus goes when the dialog closes.
  finalFocus: () => HTMLElement | boolean | null
}

// The dialog of "Remove" on a group that devices of the draft are in. It
// offers no removal, because the server refuses a device whose group is
// gone (decision 155). It names the devices to move first.
export function InUseDialog({ group, onClose, finalFocus }: InUseProps) {
  const { t, i18n } = useTranslation()
  // The dialog keeps its last words while it closes.
  const [shown, setShown] = useState(group)
  if (group !== null && group !== shown) setShown(group)
  const devices = new Intl.ListFormat(i18n.language, { type: "conjunction" }).format(shown?.devices ?? [])
  return (
    <AlertDialog open={group !== null} onOpenChange={(open) => (open ? undefined : onClose())}>
      <AlertDialogContent finalFocus={finalFocus}>
        <AlertDialogHeader>
          <AlertDialogTitle className="font-semibold">
            {t("devices.groupInUse", { name: shown?.name ?? "", count: shown?.devices.length ?? 0 })}
          </AlertDialogTitle>
          <AlertDialogDescription>{t("devices.groupInUseLine", { devices })}</AlertDialogDescription>
        </AlertDialogHeader>
        <AlertDialogFooter>
          <AlertDialogCancel>{t("feedback.close")}</AlertDialogCancel>
        </AlertDialogFooter>
      </AlertDialogContent>
    </AlertDialog>
  )
}
