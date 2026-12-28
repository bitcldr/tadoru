// The words of the row "Transfer identity" of This node, the client identity of zone transfers. Each
// row is a key of common.json and its English text. A change of a word changes this table and
// common.json together.
export const TRANSFER_IDENTITY_WORDS: readonly (readonly [string, string])[] = [
  ["settings.transferIdentity.label", "Transfer identity"],
  ["settings.transferIdentity.short", "The key that this node shows to a primary that asks for a client certificate."],
  [
    "settings.transferIdentity.help",
    'The key and the certificate that this node shows to a primary that asks for a client certificate before it sends a zone. A secondary zone shows them where its zone.toml sets primary_client_certificate = true. A primary takes this node by the pin of the key: put the pin in client_certificate of its transfer rule. The console never shows the key, only its pin. The first such zone makes the identity, and so does "Make identity". "Replace identity" makes a new key with a new pin, and each primary that pins the old key then refuses this node until it gets the new pin. So add the new pin to each primary beside the old one, check one transfer from each, and then remove the old pin. A node that is restored from the archive of another node shows the same pin, so replace its identity before its secondary zones show it.',
  ],
  ["settings.transferIdentity.pin", "Key pin (SHA-256)"],
  ["settings.transferIdentity.copy", "Copy pin"],
  ["settings.transferIdentity.copied", "Pin copied"],
  ["settings.transferIdentity.fingerprint", "Certificate fingerprint (SHA-256)"],
  ["settings.transferIdentity.valid", "Valid"],
  ["settings.transferIdentity.validSpan", "From {{from}} until {{until}}"],
  ["settings.transferIdentity.absent", "Not made yet."],
  [
    "settings.transferIdentity.unreadable",
    "The identity in force does not read, so each zone that shows it fails its transfers.",
  ],
  [
    "settings.transferIdentity.unopened",
    "The store of the identity did not open, so each zone that shows it fails its transfers.",
  ],
  ["settings.transferIdentity.unread", "The transfer identity did not load."],
  [
    "settings.transferIdentity.busy",
    "A change of the identity is not settled yet, so the server names no pin. Try again in a few seconds.",
  ],
  ["settings.transferIdentity.adminOnly", "An admin can make or replace the identity."],
  [
    "settings.transferIdentity.viewer",
    "A person who can change the settings of this node can see the transfer identity.",
  ],
  ["settings.transferIdentity.make", "Make identity"],
  ["settings.transferIdentity.replace", "Replace identity"],
  ["settings.transferIdentity.running.make", "Making identity"],
  ["settings.transferIdentity.running.replace", "Replacing identity"],
  ["settings.transferIdentity.replaceAsk", "Replace the transfer identity?"],
  [
    "settings.transferIdentity.replaceDescription",
    "This removes the key of the pin {{pin}}. The new key has a new pin, and each primary that pins the old key refuses this node until you add the new pin to its transfer rule.",
  ],
  [
    "settings.transferIdentity.replaceDescriptionUnreadable",
    "This removes the identity in force, which does not read. The new key has a new pin, and each primary that pins the old key refuses this node until you add the new pin to its transfer rule.",
  ],
  ["settings.transferIdentity.replaceReading", "The page reads the identity in force first."],
  [
    "settings.transferIdentity.replaceBlocked",
    "The page could not read an identity to replace. Close this question, and read the identity again.",
  ],
  ["settings.transferIdentity.replaceChanged", "The identity changed since the page showed it."],
  [
    "settings.transferIdentity.replaceMoved",
    'The identity is not the one that this question named, so the replace changed nothing. If it is yours, click "Cancel" and use its pin.',
  ],
  [
    "settings.transferIdentity.replaceMovedOwn",
    'The identity is not the one that this question named, so the replace changed nothing. Your replace before probably took. Click "Cancel" to keep this identity.',
  ],
  [
    "settings.transferIdentity.replaceMovedNone",
    "The identity is not the one that this question named, so the replace changed nothing.",
  ],
  [
    "settings.transferIdentity.replaceMovedReading",
    "The identity is not the one that this question named, so the replace changed nothing. The page reads the identity in force.",
  ],
  [
    "settings.transferIdentity.replaceMovedBlocked",
    "The identity is not the one that this question named, so the replace changed nothing, and the page could not read the identity in force. It can come from your replace before, or from another admin. Close this question, and read the identity again.",
  ],
  [
    "settings.transferIdentity.replaceMovedAbsent",
    'The identity is not the one that this question named, so the replace changed nothing. The node has no identity now. Close this question, and click "Make identity".',
  ],
  [
    "settings.transferIdentity.replaceResend",
    '"Replace identity" sends the replace again with the same pin, {{pin}}. The server did not say whether it took. Where it took, that pin is no longer in force, and the server changes nothing.',
  ],
  [
    "settings.transferIdentity.replaceResendUnreadable",
    '"Replace identity" sends the replace again for the identity that does not read. The server did not say whether it took. Where it took, the server changes nothing.',
  ],
  [
    "settings.transferIdentity.made",
    "Transfer identity made. Add its pin to each primary that asks for a client certificate.",
  ],
  [
    "settings.transferIdentity.replaced",
    "Transfer identity replaced. Add the new pin to each primary that pinned the old one.",
  ],
  ["settings.transferIdentity.exists", "This node has a transfer identity already. The page shows it."],
  [
    "settings.transferIdentity.makeBusy",
    "Another make of the identity runs. Read the identity again before you try again.",
  ],
  [
    "settings.transferIdentity.storeBusy",
    "This request changed nothing, but an earlier one can still take. Read the identity again before you try again.",
  ],
  ["settings.transferIdentity.unwritten", "The change did not take. The identity of before stays in force."],
  [
    "settings.transferIdentity.makeUnreadable",
    "The identity in force does not read, so a make keeps it. Replace it to make a new one with a new pin.",
  ],
  [
    "settings.transferIdentity.uncertain",
    "The server could not confirm the change. The row says what the page knows, with the pin from before the change.",
  ],
  ["settings.transferIdentity.reasonAdminOnly", "An admin sees why."],
  [
    "settings.transferIdentity.doubt.unknown",
    "The page does not know yet whether the change took. Read the identity again before you change it.",
  ],
  [
    "settings.transferIdentity.doubt.changed",
    "The identity changed after the change went out. The pin above is the one in force.",
  ],
  [
    "settings.transferIdentity.doubt.changedNone",
    "The identity changed after the change went out, and the node has no identity that reads now.",
  ],
  [
    "settings.transferIdentity.doubt.unchanged",
    "The identity is still the one from before. A change that the server did not confirm can still take, so read it again before you replace it.",
  ],
  ["settings.transferIdentity.doubt.before", "Pin before the change:"],
  ["settings.transferIdentity.doubt.beforeNone", "Before the change, the node had no identity that reads."],
]
