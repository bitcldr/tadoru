import { type ReactNode, useEffect, useRef, useState } from "react"
import { useTranslation } from "react-i18next"

import { ContractLine } from "@/components/shell/contract-line"
import { Page, PageHeader } from "@/components/shell/page-header"
import { Button } from "@/components/ui/button"
import { UnsavedProvider, useUnsaved } from "@/contexts/unsaved"
import { FactorSteps, type Progress } from "@/features/accounts/factor-drawer"
import { StepsOnPage } from "@/features/accounts/step-parts"
import { useLogOut } from "@/hooks/use-log-out"
import { readOwnRights } from "@/lib/api/session"
import { warned } from "@/lib/feedback/toast"
import * as store from "@/lib/session/store"

const START: Progress = { step: "password", busy: false, unsure: false }
// Leaving at the recovery codes loses them.
const CODES_WORDS = { title: "mustEnroll.leaveTitle", text: "mustEnroll.leaveText" }
// Leaving while nobody knows if the factor is on: the entry in the app can be the only way in.
const UNSURE_WORDS = { title: "mustEnroll.unsureTitle", text: "mustEnroll.unsureText" }

// What the page asks before "Log out", another address or a reload, or null.
function leaveWords({ step, busy, unsure }: Progress) {
  if (step === "codes") return CODES_WORDS
  // Only the first step sends something that cannot turn the factor on.
  return unsure || (busy && step !== "password") ? UNSURE_WORDS : null
}

// The server says that the session can open its page. It can say so while the user is not ready: a code is on
// its way, the recovery codes show, or their loss does. The page stays until the user goes on.
const isHeld = ({ step, busy }: Progress) => busy || step === "codes" || step === "lost" || step === "unknown"

// In front of the whole dashboard. A server can ask an account for a second factor that it does not have. Its
// session can then turn one on and log out, and the server refuses everything else. So this shows that one
// page at each address, and the frame, its polls and the page of the address do not mount. The address stays,
// and its page opens once the factor is on. The rule can start while a page is open, and an open form is lost
// then. The cache keeps no answer that no page watches, so the ones of before go too.
export function EnrollGate({ session, children }: { session: store.Session; children: ReactNode }) {
  const [progress, setProgress] = useState(START)
  const isShut = session.mustEnroll === true || isHeld(progress)
  if (!isShut) return children
  return (
    <UnsavedProvider>
      <EnrollPage session={session} progress={progress} setProgress={setProgress} />
    </UnsavedProvider>
  )
}

type EnrollPageProps = { session: store.Session; progress: Progress; setProgress: (next: Progress) => void }

function EnrollPage({ session, progress, setProgress }: EnrollPageProps) {
  const { t } = useTranslation()
  const { id, user } = session.identity
  const logOut = useLogOut()
  const title = useRef<HTMLHeadingElement>(null)
  const [round, setRound] = useState(0)
  const isOpening = useRef(false)
  const words = leaveWords(progress)
  useUnsaved(words === null ? 0 : 1, words ?? undefined)
  // The page can come in place of another one, so a screen reader starts at its title.
  useEffect(() => title.current?.focus(), [])
  // A page that goes leaves nothing for the next one.
  useEffect(() => () => setProgress(START), [setProgress])

  // The factor is on, and the user is done here. The console opens with the rights that the server gives now.
  async function open() {
    if (isOpening.current) return
    isOpening.current = true
    const found = store.get()?.mustEnroll ? await readOwnRights() : "read"
    isOpening.current = false
    if (found === "failed") return warned(t("mustEnroll.notOpen"), t("mustEnroll.notOpenHelp"))
    // If the server still asks, such as after an administrator took the new factor away, the steps start again.
    setRound((last) => last + 1)
    setProgress(START)
  }

  return (
    <div className="flex min-h-svh flex-col">
      <ContractLine />
      <main className="mx-auto w-full max-w-2xl flex-1">
        <Page>
          <PageHeader
            titleRef={title}
            title={t("factor.turnOnTitle")}
            about={t("mustEnroll.intro")}
            facts={t("mustEnroll.who", { name: user })}
            actions={
              <Button variant="outline" onClick={logOut}>
                {t("userMenu.logOut")}
              </Button>
            }
          />
          <StepsOnPage>
            <FactorSteps
              key={round}
              account={id}
              user={user}
              open
              onProgress={setProgress}
              onClose={() => void open()}
            />
          </StepsOnPage>
        </Page>
      </main>
    </div>
  )
}
