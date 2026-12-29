// Work that a person started: a change that sends again, a word to the other tabs, or a toast after an answer.
// Another tab can put the session of another person in the store while the work goes on. So the work keeps who
// started it, and compares that before each step that comes later.
import * as session from "./store.ts"
import { tell, type TabKind } from "./tabs.ts"

export type Work = {
  // Whether the store holds the person who started the work now. While the console reads the session, nobody knows.
  // Before each further send of a change, this must be true: the browser adds the cookie of whoever is here.
  isHere: () => boolean
  // Ends once the page can say something to the person who started the work. It waits for a read of the session,
  // and never ends where the person left: another account came, or somebody logged out. It ends where the
  // server ended the session, because the login page can say so. mayEnd is true for work that ends the session itself.
  here: (mayEnd?: boolean) => Promise<void>
  // Tells the other tabs what the work changed, with the end of the session that started it. Where the person left,
  // the other tabs only ask the server, and drop nothing of the next person.
  tell: (kind: TabKind) => void
}

export function startWork(): Work {
  const started = session.get()
  const account = started?.identity.id
  const isHere = () => session.get()?.identity.id === account
  return {
    isHere,
    here: async (mayEnd = false) => {
      // With no session at the start, there is nobody to compare.
      if (account === undefined) return
      await session.known()
      const state = session.state()
      if (isHere() || (state.kind === "none" && (mayEnd || state.reason === "expired"))) return
      await new Promise<never>(() => undefined)
    },
    tell: (kind) => tell(isHere() ? kind : "ended", started?.expiresAt),
  }
}
