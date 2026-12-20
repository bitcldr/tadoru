import { Trans } from "react-i18next"

import type { Phrase } from "@/lib/phrase"

// The words of a rule of who can transfer a zone, or of another title of
// several phrases, as one line: each phrase in turn, with the networks, the
// keys and the pins in the mono face. The phrases carry their own ", ", so
// nothing goes between them, and no element wraps one phrase.
export function RuleWords({ words }: { words: readonly Phrase[] }) {
  return words.map((phrase, index) => (
    <Trans
      key={index}
      i18nKey={phrase.key}
      values={phrase.values}
      components={{
        networks: <span className="font-mono break-all tabular-nums" />,
        keys: <span className="font-mono break-all" />,
        pins: <span className="font-mono break-all" />,
      }}
    />
  ))
}
