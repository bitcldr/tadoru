// The words of the choice in a key change on the tab "Signing" (features/zones/signing/key-choice.ts). Each row is a
// key of common.json and its English text. A change of a word changes this table and common.json together.
export const ZONE_KEY_CHOICE_WORDS: readonly (readonly [string, string])[] = [
  ["zones.signing.keyChoice.menu", "Actions for the change of the key"],
  ["zones.signing.keyChoice.open.finish", "Go on to the new key"],
  ["zones.signing.keyChoice.open.cancel", "Go back to the old key"],
  ["zones.signing.keyChoice.open.again", "Start the waits again"],
  ["zones.signing.keyChoice.sending", "Sending"],
  ["zones.signing.keyChoice.finish", "The key {{new}} stays, and the key {{old}} goes."],
  ["zones.signing.keyChoice.finishNoTags", "The new key stays, and the old key goes."],
  ["zones.signing.keyChoice.cancel", "The key {{old}} stays, and the key {{new}} goes."],
  ["zones.signing.keyChoice.cancelNoTags", "The old key stays, and the new key goes."],
  [
    "zones.signing.keyChoice.restart",
    "Each wait of this step starts again from zero, and what was stated about this step goes.",
  ],
  ["zones.signing.keyChoice.untilLast", "You can choose again until the server does the last step."],
  ["zones.signing.keyChoice.untilSigns", "You can choose again until the new key signs alone."],
  ["zones.signing.keyChoice.notBefore", "Do not change the DS records at the parent zone before this page says so."],
  [
    "zones.signing.keyChoice.notBeforePrivate",
    "Do not change the trust anchors of your resolvers before this page says so.",
  ],
  [
    "zones.signing.keyChoice.leaveNew",
    "If the parent zone has the new DS record already, do not delete it now. This page says when.",
  ],
  [
    "zones.signing.keyChoice.leaveNewPrivate",
    "If a resolver has the new trust anchor already, do not delete it now. This page says when.",
  ],
  [
    "zones.signing.keyChoice.afterVersion",
    "You can choose which key stays after the version of this step is in place.",
  ],
  [
    "zones.signing.keyChoice.tooLate",
    "The new key signs already, so the old one cannot come back. Start a new change after this one.",
  ],
  ["zones.signing.keyChoice.question", "Start the waits of {{name}} again?"],
  ["zones.signing.keyChoice.done.finish", "The change of {{name}} goes on to the new key"],
  ["zones.signing.keyChoice.done.cancel", "The change of {{name}} goes back to the old key"],
  ["zones.signing.keyChoice.done.again", "The waits of {{name}} start again"],
  ["zones.signing.keyChoice.late", "The server kept this choice. The steps show what stands now."],
  ["zones.signing.keyChoice.ended", "No change of the key runs any more."],
  ["zones.signing.keyChoice.made", "This choice stands now. The steps of the change show what comes."],
  ["zones.signing.keyChoice.storage", "The server could not store this, so nothing changed. Try again."],
  ["zones.signing.keyChoice.closed", "This choice is not possible now. Look at the state of the zone."],
  ["zones.signing.keyChoice.moved", "The step moved on. Read it again."],
  ["zones.signing.keyChoice.follow", "Show the step of now"],
  [
    "zones.signing.keyChoice.againText",
    "The same button sends the same request again, and the server never does it twice.",
  ],
  [
    "zones.signing.keyChoice.unsureClosed",
    "It is not known yet if the choice for {{name}} was kept. Open the form again to send the same request.",
  ],
  [
    "zones.signing.keyChoice.leaveText",
    "It is not known yet if a choice about a key was kept. If you leave, the console can no longer send the same request again. The page of the zone then says what stands.",
  ],
]
