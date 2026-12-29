import { useMutation } from "@tanstack/react-query"
import { useTranslation } from "react-i18next"

import { useLeaveGuard } from "@/contexts/unsaved"
import { SUPERSEDED_PROBLEM_TYPE } from "@/lib/api/problem"
import { logOutChange } from "@/lib/api/session"
import { failed } from "@/lib/feedback/toast"

// "Log out". On success, the store is empty, and the dashboard layout opens the login
// page. A refusal keeps the session and shows the problem. A logout that a
// newer login stopped shows nothing. While the page holds changes that are
// not saved, it asks first, and the logout runs only after "Leave".
export function useLogOut(): () => void {
  const { t } = useTranslation()
  const { leave } = useLeaveGuard()
  const { mutateAsync: logOut } = useMutation(logOutChange())
  async function run() {
    const answer = await logOut()
    if (!answer.ok && answer.problem.type !== SUPERSEDED_PROBLEM_TYPE) failed(answer.problem, t)
  }
  return () => leave(() => void run())
}
