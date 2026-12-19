// The words of the zones pages that replace the records of a name and type, and that keep the
// comments and the expiry times of records. Each row is a key of common.json and its English text.
// A change of a word changes this table and common.json together.
export const REPLACE_AND_NOTES_WORDS: readonly (readonly [string, string])[] = [
  ["zones.replaceSet.box", "Replace the records of this name and type"],
  [
    "zones.replaceSet.help",
    "The records of this name and type that the zone serves now leave, and the new records of your changes take their place. For example, with the name www and the type A, the old addresses of www go, and the address of this record stays. A record that is off stays off.",
  ],
  [
    "zones.replaceSet.already",
    "Your changes replace the records of this name and type. This record joins the new records.",
  ],
  [
    "zones.replaceSet.ttlHelp",
    "In seconds. Every record of this name and type takes this TTL after the replace. An empty TTL takes the new TTL that Edit gives this name and type, else the TTL of your other new records of it. Without either, it keeps the TTL that the zone serves now, or the default of the zone.",
  ],
  ["zones.replaceSet.listTitle", "Names and types to replace"],
  [
    "zones.replaceSet.listHelp",
    "The records of each name and type that the zone serves now leave. The new records of your changes take their place.",
  ],
  ["zones.replaceSet.undoLabel", "Undo the replace of {{set}}"],
  ["zones.replaceSet.replaced", "Replaced"],
  ["zones.replaceSet.reviewVerb", "Replace the records of"],
  ["zones.replaceSet.leave", "These records leave:"],
  ["zones.replaceSet.noneLeave", "The zone serves no other record of this name and type now."],
  ["zones.replaceSet.morePages", "Records of this name and type on pages that are not loaded can leave too."],
  ["zones.replaceSet.noneLoaded", "No loaded record of this name and type leaves."],
  [
    "zones.edit.ttlDiffers",
    "This record must have the TTL of the other records of this name and type, else the save is refused. Undo it, and add it again with an empty TTL or their TTL.",
  ],
  [
    "zones.replaceSet.noComment",
    "This record leaves with the replace of its name and type, so it takes no comment. Undo the replace to change its comment.",
  ],
  [
    "zones.replaceSet.droppedNote",
    "This record leaves with the replace of its name and type, so the change of its comment and expiry time is dropped:",
  ],
  ["zones.edit.savedSameSerial", "Changes saved to {{name}}. The serial stays at {{serial}}."],
  [
    "zones.edit.reviewHelpNotes",
    "Save changes sends them as one change of the zone. A comment and an expiry time do not move the serial.",
  ],
  ["zones.notes.comment", "Comment"],
  [
    "zones.notes.commentHelp",
    "Words for people, such as why the record exists or who asked for it. The comment goes into no answer and no copy of the zone on another server, and it does not move the serial.",
  ],
  ["zones.notes.expiry", "Expiry time"],
  [
    "zones.notes.expiryHelp",
    "The time at which the server removes the record from the zone, in the time zone of this computer. The server can remove it later, while it holds removals, such as for a frozen zone. Use it for a record that you need for a short time, such as a test or a guest. Give such a record a short TTL, because other servers can keep a copy until its TTL ends.",
  ],
  ["zones.notes.clearExpiry", "Clear the expiry time"],
  [
    "zones.notes.carryPast",
    'This time is in the past, so the edited record cannot keep it. Pick a later time, or click "Clear the expiry time".',
  ],
  ["zones.notes.noExpiry", "No expiry time"],
  ["zones.notes.noComment", "No comment"],
  ["zones.notes.past", "Past its expiry time"],
  ["zones.notes.editComment", "Edit comment"],
  ["zones.notes.editBoth", "Edit comment and expiry time"],
  ["zones.notes.editTitle", "Edit the comment of a record"],
  ["zones.notes.editBothTitle", "Edit the comment and expiry time of a record"],
  ["zones.notes.reviewComment", "Change the comment of"],
  ["zones.notes.reviewExpiry", "Change the expiry time of"],
  ["zones.notes.reviewBoth", "Change the comment and expiry time of"],
  ["zones.notes.newComment", "New comment:"],
  ["zones.notes.newExpiry", "New expiry time:"],
  [
    "zones.notes.dropped",
    "This record is gone from the zone, so the change of its comment and expiry time is dropped:",
  ],
  ["zones.notes.commentLong", "This comment is longer than 1024 bytes. Make it shorter."],
  ["zones.notes.commentControl", "This comment holds a tab, a line end or another control character. Take it out."],
  [
    "zones.notes.commentMark",
    "The zone file reads a word of this comment as a time. Put a space after the semicolon at the start of that word.",
  ],
  ["zones.notes.expiryPast", "This time is in the past. Pick a time that is still to come."],
  ["zones.notes.expiryFar", "This time is after the year 9999. Pick an earlier time."],
  [
    "zones.notes.expiryUnread",
    "This time does not exist on the clock of this computer, such as an hour that a clock change skips. Pick another time.",
  ],
  ["zones.notes.expiryIncomplete", "Give the whole date and time, or clear the field."],
  ["zones.recordExpiry.title", "Expiry times"],
  ["zones.recordExpiry.label", "Expiry times"],
  [
    "zones.recordExpiry.help",
    "With expiry times on, a record of this zone can have an expiry time, and the server removes the record from the zone at that time. Use it for a record that you need for a short time, such as a test or a guest. With expiry times off, no record of the zone has one, and the text ;expires= in the zone file is only a comment. To turn expiry times off, clear the expiry time of each record first.",
  ],
  ["zones.recordExpiry.onLine", "The server removes each record of this zone at its expiry time."],
  ["zones.recordExpiry.offLine", "The records of this zone have no expiry time."],
  ["zones.recordExpiry.titleOf", "Expiry times of {{name}}"],
  ["zones.recordExpiry.saved", "Expiry times of {{name}} saved as revision {{revision}}"],
  [
    "zones.recordExpiry.pastOn",
    'Records of this zone have an expiry time that has passed, so they would leave the zone at once. Remove each such record, or give its mark ;expires= a later time with "Replace records from a file". Then turn expiry times on.',
  ],
  [
    "zones.recordExpiry.held",
    "Records of this zone still have an expiry time. Clear the expiry time of each such record. Then turn expiry times off.",
  ],
]
