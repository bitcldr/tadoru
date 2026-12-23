import { useState } from "react"
import { useTranslation } from "react-i18next"

import type { LeaveStep } from "@/features/zones/catalog/catalog"
import { ZoneQuestion } from "@/features/zones/zone-question"

type RemoveMemberProps = {
  // The member that the question asks about, with no final dot, or null
  // while the question is closed.
  member: { zone: string; name: string } | null
  catalogName: string
  sending: boolean
  onClose: () => void
  // The send of the removal of `member`, which the panel made the target of
  // its save as the question opened.
  onSend: () => Promise<LeaveStep | null>
  // Where the focus goes as the question closes.
  finalFocus: () => HTMLElement | boolean | null
}

// "Take example.com out of catalog.invalid?": the question of "Remove from catalog".
export function RemoveMember({ member, catalogName, sending, onClose, onSend, finalFocus }: RemoveMemberProps) {
  const { t } = useTranslation()
  // The last member keeps its name in the question while it slides out.
  const [asked, setAsked] = useState(member)
  if (member !== null && member !== asked) setAsked(member)
  const name = (member ?? asked)?.name ?? ""
  return (
    <ZoneQuestion
      open={member !== null}
      title={t("zones.catalog.leaveTitle", { name, catalog: catalogName })}
      description={t("zones.catalog.leaveDescription", { name })}
      action={t("zones.catalog.leave")}
      moved={t("zones.catalog.leaveMoved")}
      unknown={t("zones.catalog.leaveUnknown")}
      sending={sending}
      onClose={onClose}
      onSend={onSend}
      finalFocus={finalFocus}
    />
  )
}
