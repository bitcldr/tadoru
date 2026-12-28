// The words of the tab "Signing" on the page of a primary zone. tests/features/zones/words.test.ts reads
// this table. Each row is a key of common.json and its English text. A change of a word changes this table
// and common.json together.
export const ZONE_SIGNING_WORDS: readonly (readonly [string, string])[] = [
  ["zones.tabs.signing", "Signing"],
  ["zones.signing.off", "The zone is turned off, so it gives no answer."],
  ["zones.signing.keyReady", "The key of this zone is in place, and the zone asks for no signature."],
  ["zones.signing.held", "The server does not know which key the parent zone names, so this name gives no answer."],
  [
    "zones.signing.heldYou",
    "You decide what happens to the name, with the command tadoru zone signing override on the server.",
  ],
  ["zones.signing.heldAdmin", "An administrator decides what happens to the name."],
  ["zones.signing.ends", "The first signature ends on {{at}}. The server makes new ones before that."],
  ["zones.signing.endsOnly", "The first signature ends on {{at}}."],
  [
    "zones.signing.ended",
    "The first signature ended on {{at}}. A resolver that checks signatures refuses each answer that has no good signature left.",
  ],
  [
    "zones.signing.endUnknown",
    'The server does not say now when the first signature ends. This can last a moment after a change of the zone. Then click "Read again".',
  ],
  ["zones.signing.noRenewal", "The server can make no new signatures in this state of the zone."],
  ["zones.signing.renewalAgain", "The server tries again by itself. The log of the server has the cause in full."],
  ["zones.signing.emptyTitle", "This zone is not signed"],
  [
    "zones.signing.emptyHelp",
    "A signature proves to a resolver that an answer of the zone is real and that nobody changed it on the way.",
  ],
  ["zones.signing.warnings", "What needs a look"],
  ["zones.signing.serials", "Clients see {{serial}}. Your records have {{source}}."],
  ["zones.signing.serialsAbout", "About the two serials"],
  ["zones.signing.serialsTitle", "The two serials"],
  [
    "zones.signing.serialsHelp",
    "A serial is the number that tells other servers that a zone changed. The signed zone has a serial of its own. It also grows when the server makes new signatures and no record changed, so it can be higher than the serial of your records.",
  ],
  ["zones.signing.keys", "Keys"],
  ["zones.signing.keysHelp", "This is the public part of the key. The private part stays on the server."],
  ["zones.signing.tag", "Tag"],
  ["zones.signing.algorithm", "Algorithm"],
  ["zones.signing.jobLabel", "Job"],
  ["zones.signing.keyStateLabel", "State"],
  ["zones.signing.openKey", "Show the key {{tag}}"],
  ["zones.signing.panelTitle", "Key {{tag}}"],
  ["zones.signing.panelAbout", "The public part of a key of the zone"],
  ["zones.signing.dnskey", "DNSKEY record"],
  [
    "zones.signing.keyWait",
    "Do not give this key to the parent zone yet. If the parent zone has it already, leave it there.",
  ],
  ["zones.signing.keyNotSigning", "This key does not sign the zone. Do not give it to the parent zone."],
  ["zones.signing.keyInPlace", "In place"],
  ["zones.signing.keyOther", "Does not sign"],
  ["zones.signing.state.not_signed", "Not signed"],
  ["zones.signing.state.key_ready", "Not signed, with a key"],
  ["zones.signing.state.waits", "Waits for its first signatures"],
  ["zones.signing.state.stopped", "Stopped"],
  ["zones.signing.state.signed", "Signed"],
  ["zones.signing.state.held", "Held"],
  ["zones.signing.stateOther", "The server gives a state that this console does not know: {{word}}"],
  [
    "zones.signing.stop.signing_held",
    "The server does not know which key the parent zone names, so the zone gives no answer.",
  ],
  [
    "zones.signing.stop.signed_before",
    "The zone was served signed before, and now it asks for no signature. So it gives no answer. Put the table [signing] back into its zone.toml.",
  ],
  [
    "zones.signing.stop.signing_lost",
    "The server lost what it knew about the signing, so it cannot say which zones were signed. The zone gives no answer. Read the log of the server.",
  ],
  [
    "zones.signing.stop.signing_owed",
    "A step of the signing did not end, so the zone gives no answer. The server tries again by itself, and its log has the cause. If this stays, restart the server.",
  ],
  [
    "zones.signing.stop.signing_files",
    "A file of a signed version of the zone is in the way, so the zone gives no answer. The line under the name of the zone says more.",
  ],
  [
    "zones.signing.stop.waits_for_signature",
    "The zone asks for signatures, and the server made none yet. Until then, the zone gives no answer. If this stays, read the log of the server.",
  ],
  [
    "zones.signing.stop.not_served",
    "The server does not serve the zone now, for example because the zone is turned off.",
  ],
  [
    "zones.signing.stop.other",
    "Something other than the signing stops the zone. The line under the name of the zone says what.",
  ],
  ["zones.signing.stopOther", "The zone gives no signed answer. The server gives this reason: {{word}}."],
  [
    "zones.signing.renewal.clock",
    "The last try for new signatures failed, because the server cannot trust the clock of its machine.",
  ],
  ["zones.signing.renewal.no_key", "The last try for new signatures failed, because the zone has no key file."],
  [
    "zones.signing.renewal.key_unreadable",
    "The last try for new signatures failed, because the server cannot read the key file of the zone.",
  ],
  [
    "zones.signing.renewal.key_changed",
    "The last try for new signatures failed, because the key file is not the one that signed the zone last.",
  ],
  [
    "zones.signing.renewal.no_room",
    "The last try for new signatures failed, because the server has no room for the new version of the zone.",
  ],
  [
    "zones.signing.renewal.disk",
    "The last try for new signatures failed, because the server could not read or write its files.",
  ],
  [
    "zones.signing.renewal.not_settled",
    "The last try for new signatures failed, because an earlier change of the signing did not end.",
  ],
  [
    "zones.signing.renewal.busy",
    "The last try for new signatures failed, because the server had too many changes at once.",
  ],
  [
    "zones.signing.renewal.file_lost",
    "The last try for new signatures failed, because the file of the new version was lost.",
  ],
  ["zones.signing.renewal.other", "The last try for new signatures failed."],
  ["zones.signing.renewalOther", "The last try for new signatures failed. The server gives this reason: {{word}}."],
  [
    "zones.signing.keyFault.unreadable",
    'The server could not read the key file of the zone. Look at the disk of the server, then click "Read again".',
  ],
  [
    "zones.signing.keyFault.refused",
    "The server refuses the key file of the zone. The file or its directory has the wrong kind, owner, mode or name.",
  ],
  ["zones.signing.keyFault.damaged", "The key file of the zone is damaged."],
  [
    "zones.signing.keyFault.later_form",
    "A newer version of the server wrote the key file of the zone, so this one cannot read it.",
  ],
  ["zones.signing.keyFault.other_zone", "The key file of the zone is the one of another zone."],
  ["zones.signing.keyFaultOther", "The key file of the zone gives no key. The server gives this reason: {{word}}."],
  [
    "zones.signing.warning.facts_unknown",
    "The server cannot read which names were signed or are held, so this name can be one of them. Read the log of the server.",
  ],
  [
    "zones.signing.warning.no_proof_of_time",
    "The server has no proof that its clock is right, so no wait of the signing ends. After each start of the server, make sure that the date of its machine is right. Then run tadoru zone clock resume there.",
  ],
  [
    "zones.signing.warning.expire_too_long",
    "The EXPIRE of the SOA record is too long. A secondary with no contact to this server can then answer with signatures that ended. Make EXPIRE shorter.",
  ],
  [
    "zones.signing.warning.retired_keys",
    "Old key files of the zone stay on the disk of the server, and no backup has them. While the parent zone can still name an old key, copy its file to a safe place.",
  ],
  [
    "zones.signing.warning.other_key_file",
    "The key file of the zone is missing, or it is not the one that signed the zone last. So the server makes no new signatures. Put that key file back before the signatures end.",
  ],
  [
    "zones.signing.warning.other_policy",
    "The table [signing] of the zone asks for other keys than its key file has. So the server makes no new signatures. Put the table back as it was before the signatures end.",
  ],
  [
    "zones.signing.warning.backup_needs_passphrase",
    "A backup of this server needs a passphrase now. Without one, the server refuses the backup. Look at each timer that makes one.",
  ],
  ["zones.signing.warningOther", "The server gives a warning that this console does not know: {{word}}."],
  [
    "zones.signing.expireNumbers",
    "The EXPIRE of the SOA record is {{expire, number}} seconds. A secondary with no contact to this server can then answer with signatures that ended. Use at most {{most, number}} seconds ({{span}}).",
  ],
  [
    "zones.signing.retiredCount_one",
    "{{count, number}} old key file of the zone stays on the disk of the server, and no backup has it. While the parent zone can still name the old key, copy the file to a safe place.",
  ],
  [
    "zones.signing.retiredCount",
    "{{count, number}} old key files of the zone stay on the disk of the server, and no backup has them. While the parent zone can still name an old key, copy its file to a safe place.",
  ],
  ["zones.signing.job.csk", "Signs everything"],
  ["zones.signing.job.ksk", "Signs the keys"],
  ["zones.signing.job.zsk", "Signs the records"],
  ["zones.signing.jobOther", "{{word}}"],
  ["zones.signing.keyState.active", "In use"],
  ["zones.signing.keyState.incoming", "Comes"],
  ["zones.signing.keyState.outgoing", "Goes"],
  ["zones.signing.keyStateOther", "{{word}}"],
  ["zones.signing.stateOff", "Turned off"],
  [
    "zones.signing.otherKeyFile",
    "The key file of the zone is missing, or it is not the one that signed the zone last.",
  ],
]
