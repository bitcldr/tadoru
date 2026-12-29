// The words of the Overview page. Each row is a key of common.json and its English text. A change
// of a word changes this table and common.json together.
export const OVERVIEW_WORDS: readonly (readonly [string, string])[] = [
  ["overview.range.24h", "24 hours"],
  ["overview.range.7d", "7 days"],
  ["overview.range.30d", "30 days"],
  ["overview.range.label", "Time range"],
  ["overview.health.label", "Health of the server: {{summary}}"],
  ["overview.health.loading", "Reading the health of the server"],
  ["overview.health.unknown", "The health of the server is not known"],
  ["overview.health.normal", "All systems normal"],
  ["overview.health.degraded_one", "{{count, number}} problem needs your attention"],
  ["overview.health.degraded", "{{count, number}} problems need your attention"],
  ["overview.health.failing_one", "{{count, number}} part of the server fails"],
  ["overview.health.failing", "{{count, number}} parts of the server fail"],
  ["overview.health.blocklists", "{{failing}} of {{total}} blocklists serve no rules"],
  ["overview.health.blockingOff", "Blocking is off"],
  ["overview.health.blockingTill", "Blocking is off until {{time}}"],
  ["overview.health.blockingState", "Blocking is in the state {{state}}"],
  ["overview.health.dnssec", "DNSSEC validation fails"],
  ["overview.health.clock", "The clock of the server is wrong"],
  ["overview.health.discovery", "Encrypted DNS is not advertised"],
  ["overview.health.refused", "A change was refused"],
  ["overview.health.restart_one", "{{count, number}} saved setting waits for a restart of the server"],
  ["overview.health.restart", "{{count, number}} saved settings wait for a restart of the server"],
  ["overview.running", "Running since {{since}}"],
  ["overview.health.certificate.expired", "The certificate {{file}} has expired"],
  ["overview.health.certificate.expires_soon", "The certificate {{file}} expires in {{count}} days"],
  ["overview.health.certificate.expires_soon_one", "The certificate {{file}} expires in {{count}} day"],
  ["overview.health.certificate.reload_failed", "The certificate {{file}} could not be read"],
  ["overview.health.certificate.renewal_failing", "The certificate {{file}} could not be renewed"],
  ["overview.health.certificate.waiting_for_acme", "The certificate {{file}} waits for its first ACME order"],
  ["overview.health.certificate.waiting_for_files", "The certificate {{file}} waits for its first read"],
  ["overview.health.certificate.other", "The certificate {{file}} is in the state {{state}}"],
  ["overview.health.zone", "The zone {{zone}} takes no update: {{reason}}"],
  ["overview.health.zoneOther", "The zone {{zone}} needs your attention: {{reason}}"],
  ["overview.health.zoneSigning.zone_signatures_ended", "A signature of the zone {{zone}} ended"],
  ["overview.health.zoneSigning.signatures_from_the_future", "A signature of the zone {{zone}} begins later than now"],
  ["overview.health.zoneSigning.renewal_failing", "The new signatures of the zone {{zone}} are late"],
  ["overview.health.zoneSigning.not_renewed", "Nothing makes new signatures for the zone {{zone}}"],
  ["overview.health.zoneSigning.expire_too_long", "The EXPIRE of the zone {{zone}} is too long for its signatures"],
  ["overview.health.zoneSigning.no_room_for_rollover", "The server has no room to change the key of the zone {{zone}}"],
  ["overview.health.zoneSigning.rollover_waits", "The key of the zone {{zone}} waits for its change"],
  ["overview.health.zoneSigning.key_change_waits", "The key change of the zone {{zone}} waits"],
  ["overview.health.held", "The name {{name}} gives no answer"],
  ["overview.health.signingClock.no-time-witness", "The signing of zones waits for somebody to confirm the clock"],
  ["overview.health.signingClock.other", "The clock for the signing of zones needs your attention"],
  [
    "overview.health.help.held.off",
    "A zone with this name is turned off. The link opens it. Turn it on. If the name still gives no answer, the page of the zone says why.",
  ],
  ["overview.health.help.held.on", "A zone with this name is on. The link opens it."],
  [
    "overview.health.help.held.stub",
    "A stub zone has this name, but the server still holds the name back. An administrator decides.",
  ],
  [
    "overview.health.help.held.localRoot",
    "The local root has this name, but the server still holds the name back. An administrator decides.",
  ],
  [
    "overview.health.help.held.decide",
    "No zone has this name. A resolver that checks DNSSEC signatures refuses an answer with no signature, so the server gives none. An administrator decides: bring the zone back, or give the name up. Zones has the steps.",
  ],
  [
    "overview.health.help.held.retries",
    "The server tries the step again by itself. If this line stays, read the log of the server, and restart the server.",
  ],
  ["overview.health.help.held.log", "Read the log of the server. It says why."],
  ["overview.health.help.held.unread", "The name was signed with DNSSEC, or can have been. Zones lists the name."],
  [
    "overview.health.help.signingClock.no-time-witness",
    "A DS record names the key of a zone in the zone above it. The server waits for days before it says that the record can go there, and it counts these waits only with a clock that it trusts. The wait before the signing of a zone can stop does not end either. The zones answer as before. A time client, a program that sets the clock from the internet, confirms the clock by itself.",
  ],
  ["overview.health.help.signingClock.other", "The gray words above say what to do."],
  ["overview.health.tokens_one", "{{count, number}} API token ends within 14 days"],
  ["overview.health.tokens", "{{count, number}} API tokens end within 14 days"],
  [
    "overview.health.guessedCodes_one",
    "Somebody has the password of {{account}} and guesses codes: {{count, number}} wrong code",
  ],
  [
    "overview.health.guessedCodes",
    "Somebody has the password of {{account}} and guesses codes: {{count, number}} wrong codes",
  ],
  ["overview.health.localRoot", "The resolver does not use its local copy of the root zone"],
  ["overview.cards.queries", "Queries"],
  ["overview.cards.blocked", "Blocked"],
  ["overview.cards.share", "{{share}} of queries"],
  ["overview.cards.cached", "Answered from cache"],
  ["overview.cards.rules", "Rules on lists"],
  ["overview.cards.noLists", "No blocklists"],
  ["overview.cards.activity", "Query activity"],
  ["overview.cards.responseTime", "Response time"],
  ["overview.cards.blocklists", "Blocklists"],
  ["overview.cards.currentRules", "Current count"],
  ["overview.cards.openQueries", "Open query log"],
  ["overview.cards.slowQueries", "Inspect slow queries"],
  ["overview.cards.openBlocklists", "Open blocklists"],
  ["overview.cards.last.24h", "Last 24 hours"],
  ["overview.cards.last.7d", "Last 7 days"],
  ["overview.cards.last.30d", "Last 30 days"],
  ["overview.cards.p50", "p50"],
  ["overview.cards.p95", "p95"],
  ["overview.cards.p99", "p99"],
  [
    "overview.cards.p50Info",
    "Half the answers in this range took less than this time. For example, under 0.1 ms is common where most answers come from the cache.",
  ],
  [
    "overview.cards.p95Info",
    "95 of 100 answers in this range took less than this time. The slower ones often went to another server, which takes longer than the cache.",
  ],
  [
    "overview.cards.p99Info",
    "99 of 100 answers in this range took less than this time. A high value can point to a slow internet link, or a slow server that this one asks.",
  ],
  [
    "overview.cards.latencySince",
    "The times count from <time>{{time}}</time> on. An older Tadoru release counted the hours before it, but kept no times that add up over a range.",
  ],
  [
    "overview.cards.latencyNone",
    "No hour of this range has times. An older Tadoru release counted its hours, but kept no times that add up over a range.",
  ],
  ["overview.cards.latencySome", "Some hours of this range have no times."],
  ["overview.cards.latencyBehind", "The times of the newest hours can be a few minutes behind the query log."],
  ["overview.chart.title", "Queries per hour, by answer"],
  ["overview.chart.summary", "The most queries in one hour: {{queries, number}}, at {{time}}."],
  ["overview.chart.blockedSummary", "The most blocked queries in one hour: {{blocked, number}}, at {{time}}."],
  ["overview.chart.failedSummary", "The most failed queries in one hour: {{failed, number}}, at {{time}}."],
  ["overview.chart.behind", "The counts from <time>{{time}}</time> on can be a few minutes behind the query log."],
  ["overview.chart.behindNewest", "The counts of the newest hours can be a few minutes behind the query log."],
  ["overview.series.cached", "Cached"],
  ["overview.series.answered", "Answered"],
  ["overview.series.blocked", "Blocked"],
  ["overview.series.failed", "Failed"],
  ["overview.top.names", "Top names"],
  ["overview.top.blocked", "Top blocked names"],
  ["overview.top.devices", "Top devices"],
  ["overview.top.name", "Name"],
  ["overview.top.device", "Device"],
  ["overview.top.queries", "Queries"],
  ["overview.top.blockedShare", "Blocked"],
  ["overview.top.blockedCount", "Blocked queries"],
  ["overview.top.noBlocked", "No blocked queries in this range"],
  [
    "overview.top.blockedSince",
    'The list counts from {{time}} on. An older Tadoru release kept no list for the hours before it. The size of the query log, the privacy settings or a clear can also take a list, and so can "Keep one query in", which can keep no row of them.',
  ],
  [
    "overview.top.blockedNone",
    'This range has no list. An older Tadoru release kept none for its hours. The size of the query log, the privacy settings or a clear can also take a list, and so can "Keep one query in", which can keep no row of them.',
  ],
  [
    "overview.top.blockedMissing",
    'Some hours after {{time}} have no list. An older Tadoru release kept none for them. The privacy settings or a clear can also take a list, and so can "Keep one query in", which can keep no row of them.',
  ],
  ["overview.top.blockedInexact", "Some hours of this range hold only part of their blocked names, or none."],
  [
    "overview.top.reachSince",
    'The list counts from {{time}} on. Older hours lost their lists to the size of the query log, to the privacy settings, to a clear in the query log, or to "Keep one query in", which can keep no row of them.',
  ],
  [
    "overview.top.reachNone",
    'This range has no list. Its hours lost their lists to the size of the query log, to the privacy settings, to a clear in the query log, or to "Keep one query in", which can keep no row of them.',
  ],
  [
    "overview.top.reachMissing",
    'Some hours after {{time}} lost their lists to the privacy settings, to a clear in the query log, or to "Keep one query in", which can keep no row of them.',
  ],
  ["overview.meaning.cached", "Answered from the cache, with no question to another server"],
  [
    "overview.meaning.answered",
    "Every other answer: from a zone, from another server, from the cache past its time to live, or a refusal of this server",
  ],
  ["overview.meaning.blocked", "Blocked by a blocklist, a rule, or a blocked name of the group of the device"],
  [
    "overview.meaning.failed",
    "SERVFAIL: no records, only the code of an error, for example because no server replied in time",
  ],
  ["overview.upstreams.title", "Upstream servers"],
  ["overview.upstreams.lastHour", "Last hour"],
  ["overview.upstreams.since", "Since {{time}}"],
  ["overview.upstreams.none", "This server has no forwarders, and it does not ask from the root servers down."],
  ["overview.upstreams.server", "Server"],
  ["overview.upstreams.names", "Names"],
  ["overview.upstreams.otherNames", "All other names"],
  ["overview.upstreams.transport", "Transport"],
  ["overview.upstreams.state", "State"],
  ["overview.upstreams.inUse", "In use"],
  ["overview.upstreams.inUseInfo", "This server asks this upstream server in its turn."],
  ["overview.upstreams.suspect", "Suspect"],
  [
    "overview.upstreams.suspectInfo",
    "This upstream server gave no reply three times in a row. This server now checks it with a question of its own. If no reply comes, the upstream server rests.",
  ],
  ["overview.upstreams.resting", "Resting"],
  [
    "overview.upstreams.restingInfo",
    'This upstream server gave no reply, so this server asks it only if the others fail. If all the servers for these names rest, each question that the cache cannot answer fails until one of them replies to a check. The checks are not counted, so "Failed" can stay at 0 while it is down.',
  ],
  ["overview.upstreams.otherStateInfo", "A state that this console does not know yet."],
  ["overview.upstreams.p50", "p50"],
  [
    "overview.upstreams.p50Info",
    'Half the usable answers took less than this time. "Answered" says how many answers that is. With few answers, the time can jump.',
  ],
  ["overview.upstreams.p95", "p95"],
  [
    "overview.upstreams.p95Info",
    "95 of 100 usable answers took less than this time. With few answers, one slow answer sets it.",
  ],
  ["overview.upstreams.asked", "Asked"],
  ["overview.upstreams.askedInfo", "How many times this server asked. An answer from the cache asks nobody."],
  ["overview.upstreams.answered", "Answered"],
  [
    "overview.upstreams.answeredInfo",
    "The attempts that brought an answer that this server could use. Only these have a time.",
  ],
  ["overview.upstreams.failed", "Failed"],
  [
    "overview.upstreams.failedInfo",
    "The attempts with no usable answer, such as no reply in time, an error code or a connection that broke. A connection that is refused is not always counted, and the checks of a resting server never are. So a server with 0 here can still be down.",
  ],
  ["overview.upstreams.dropped", "Dropped"],
  [
    "overview.upstreams.droppedInfo",
    "The attempts that this server stopped because another server answered first. They have no time.",
  ],
  [
    "overview.upstreams.droppedNote",
    "A row with many dropped attempts is slower than its p50 and p95 say, because the slow answers are the ones that this server dropped.",
  ],
  ["overview.upstreams.countsSince", "Counts since"],
  ["overview.upstreams.walk", "All name servers, from the root down"],
  [
    "overview.upstreams.walkInfo",
    'This server finds answers itself: it asks the name servers of DNS, from the root servers down. This row adds up all of them. The questions for the list of the root servers are not counted, so "Asked" can stay at 0 while no root server replies.',
  ],
  ["overview.donut.answered", "How answered"],
  ["overview.parts.cached.meaning", "Answered from the cache of this server, the answers that it got before"],
  ["overview.parts.authoritative.label", "Authoritative"],
  ["overview.parts.authoritative.meaning", "Answered from a zone of this server"],
  ["overview.parts.resolved.label", "Resolved"],
  ["overview.parts.resolved.meaning", "Found by this server, from the root servers down"],
  ["overview.parts.forwarded.label", "Forwarded"],
  ["overview.parts.forwarded.meaning", "Sent to an upstream server"],
  ["overview.parts.written.label", "Written by this server"],
  ["overview.parts.written.meaning", "An answer that this server wrote itself, such as a refusal"],
  [
    "overview.parts.failed_one",
    "{{count, number}} query failed with SERVFAIL, so its device got no records, only the code of an error.",
  ],
  [
    "overview.parts.failed",
    "{{count, number}} queries failed with SERVFAIL, so their devices got no records, only the code of an error.",
  ],
  [
    "overview.parts.failures_one",
    "{{count, number}} query failed, so its device got no records, only the code of an error, such as SERVFAIL or REFUSED.",
  ],
  [
    "overview.parts.failures",
    "{{count, number}} queries failed, so their devices got no records, only the code of an error, such as SERVFAIL or REFUSED.",
  ],
  ["overview.parts.showFailed", "Show failed queries"],
  [
    "overview.parts.missing_one",
    "{{count, number}} query has no source. An older Tadoru release counted it, but not by source.",
  ],
  [
    "overview.parts.missing",
    "{{count, number}} queries have no source. An older Tadoru release counted them, but not by source.",
  ],
  ["overview.donut.queries_one", "query"],
  ["overview.donut.queries", "queries"],
  ["overview.donut.total_one", "{{count, number}} query in all."],
  ["overview.donut.total", "{{count, number}} queries in all."],
  ["overview.donut.counted_one", "The ring counts {{count, number}} query."],
  ["overview.donut.counted", "The ring counts {{count, number}} queries."],
  ["overview.donut.biggest", "The biggest part is {{part}}, with {{share}}."],
  ["overview.donut.info.queries", "Queries"],
  ["overview.donut.info.share", "Share of the ring"],
  ["overview.donut.info.holds", "It holds"],
  ["overview.parts.cachedKinds.fresh", "In its time to live"],
  ["overview.parts.cachedKinds.stale", "Past its time to live"],
  ["overview.parts.cachedKinds.synthesized", "Made from a denial proved before"],
  ["overview.typeParts.other", "Other"],
  ["overview.typeParts.otherMeaning", "Every other record type"],
  [
    "overview.typeParts.missing_one",
    "{{count, number}} query has no record type. An older Tadoru release counted it, but not by record type.",
  ],
  [
    "overview.typeParts.missing",
    "{{count, number}} queries have no record type. An older Tadoru release counted them, but not by record type.",
  ],
  ["overview.typeParts.numbered", "A type with no name, by its number"],
  ["overview.typeParts.unknown", "A type that this console does not describe"],
  ["overview.typeParts.more_one", "{{count, number}} more type"],
  ["overview.typeParts.more", "{{count, number}} more types"],
  ["overview.typeParts.serverOther", "Rarer types"],
  ["overview.typeParts.serverOtherInfo", "Past the 32 most frequent types of an hour, which the server does not name"],
  ["overview.transportParts.udp.label", "UDP"],
  ["overview.transportParts.udp.meaning", "Plain DNS over UDP, which anybody on the network can read"],
  ["overview.transportParts.tcp.label", "TCP"],
  ["overview.transportParts.tcp.meaning", "Plain DNS over TCP, which anybody on the network can read"],
  ["overview.transportParts.tls.label", "DoT"],
  ["overview.transportParts.tls.meaning", "DNS over TLS, encrypted"],
  ["overview.transportParts.https.label", "DoH"],
  ["overview.transportParts.https.meaning", "DNS over HTTPS, encrypted"],
  ["overview.transportParts.h3.label", "DoH3"],
  ["overview.transportParts.h3.meaning", "DNS over HTTPS on HTTP/3, encrypted"],
  ["overview.transportParts.quic.label", "DoQ"],
  ["overview.transportParts.quic.meaning", "DNS over QUIC, encrypted"],
  ["overview.transportParts.other.label", "Other"],
  ["overview.transportParts.other.meaning", "A transport that this console does not know yet"],
  [
    "overview.transportParts.missing_one",
    "{{count, number}} query has no transport. An older Tadoru release did not record its transport, or the privacy settings left it out.",
  ],
  [
    "overview.transportParts.missing",
    "{{count, number}} queries have no transport. An older Tadoru release did not record their transports, or the privacy settings left them out.",
  ],
  ["overview.devices", "Active devices per hour"],
  ["overview.devicesCount", "Devices"],
  ["overview.devicesUnknown", "Not counted"],
  ["overview.devicesSummary", "The most devices in one hour: {{devices, number}}, at {{time}}."],
  ["overview.devicesUncounted_one", "{{count, number}} hour was not counted."],
  ["overview.devicesUncounted", "{{count, number}} hours were not counted."],
  [
    "overview.devicesNote",
    'Some hours with queries have no count of devices. An older Tadoru release did not record it, the privacy settings left it out, no query of the hour names a device, or "Keep one query in" kept no row in the hour.',
  ],
  [
    "overview.sample.one",
    "These figures are estimates. The query log keeps one query in {{n, number}} as a row, and each kept query stands for {{n, number}} queries. The counts of the page stay exact.",
  ],
  [
    "overview.sample.mixed",
    'These figures are estimates. "Keep one query in" was not the same for the whole range, some hours kept no row, or an older Tadoru release did not record how its rows were kept. The counts of the page stay exact.',
  ],
  ["overview.sample.unknown", "These figures are estimates. The counts of the page stay exact."],
  [
    "overview.sample.alone",
    'No list names the queries of this range. The query log kept no row of them, because "Keep one query in" was above 1. The counts of the page stay exact.',
  ],
  [
    "overview.sample.devices",
    "In some hours, the query log kept only some of its queries as rows. Those hours count only the devices of the kept rows, so the real number can be higher.",
  ],
  ["overview.sample.devicesTip", "Kept rows only"],
  ["overview.qtypes", "Record types"],
  ["overview.transports", "Transports"],
  ["overview.noQueries", "No queries in this range"],
  ["overview.rcodes", "Response codes"],
  ["overview.codeParts.other", "Other"],
  ["overview.codeParts.otherMeaning", "Every other response code"],
  ["overview.codeParts.otherExample", "For example, NOTIMP answers a kind of request that this server does not take."],
  [
    "overview.codeParts.missing_one",
    "{{count, number}} query has no response code. An older Tadoru release counted it, but not by response code.",
  ],
  [
    "overview.codeParts.missing",
    "{{count, number}} queries have no response code. An older Tadoru release counted them, but not by response code.",
  ],
  [
    "overview.codeParts.facts.NOERROR",
    "Most answers carry it, also an empty one, where the name exists but has no record of the type asked. A blocked name carries it too, because blocking answers with the address 0.0.0.0 by default.",
  ],
  [
    "overview.codeParts.facts.NXDOMAIN",
    "A blocked name counts here only where blocking is set to answer that the name does not exist. That is not the default.",
  ],
  ["overview.codeParts.facts.SERVFAIL", "The chart of queries shows these queries as Failed."],
  ["overview.codeParts.numbered", "A code with no name, by its number"],
  ["overview.codeParts.unknown", "A code that this console does not describe"],
  ["overview.codeParts.more_one", "{{count, number}} more code"],
  ["overview.codeParts.more", "{{count, number}} more codes"],
  ["overview.codeParts.serverOther", "Rarer codes"],
  ["overview.codeParts.serverOtherInfo", "Past the 16 most frequent codes of an hour, which the server does not name"],
  [
    "overview.parts.cached.fact",
    "Each answer stays in the cache for its time to live (TTL), the seconds that the owner of the name sets. This server counts the TTL as at most a day by default. After that, it keeps the answer for three more days, so it can still answer when your internet link is down.",
  ],
  [
    "overview.parts.cached.kinds",
    "An answer past its TTL goes out only when no new answer comes in time. A denial proved before is a signed proof that a range of names does not exist.",
  ],
  [
    "overview.parts.cached.example",
    "For example, a phone opens the same site twice in a minute, and the second answer comes from the cache. Many answers past their TTL can show that your internet link or the upstream servers were down.",
  ],
  [
    "overview.parts.authoritative.fact",
    "A zone is a set of names and their records that this server holds, such as the names under home.arpa. This server answered from it and asked no other server. The Zones page lists your zones. This server also holds some names of its own, such as localhost, and counts them here.",
  ],
  [
    "overview.parts.authoritative.example",
    "For example, a laptop asks for nas.home.arpa, and your zone home.arpa holds its address. The answer comes at once, even when your internet link is down.",
  ],
  [
    "overview.parts.written.fact",
    "This server wrote this answer itself, with no zone behind it. Most of these answers hold only a response code, the word that says how the question went, such as these three:",
  ],
  [
    "overview.parts.written.refused",
    'REFUSED: the server would not answer this question for this device. For example, a device outside "Who can use the resolver" in This node asks for a name on the internet. If the device is yours, add its address, or its subnet, a range of addresses, to that list, or to "Who can use the encrypted resolver" when it asks over DoT, DoH or DoQ.',
  ],
  [
    "overview.parts.written.servfail",
    "SERVFAIL: the server could not get an answer. For example, no server that it asks replied in time.",
  ],
  [
    "overview.parts.written.formerr",
    "FORMERR: the question breaks the rules of DNS. For example, a program sent one query with two questions.",
  ],
  [
    "overview.parts.blocked.fact",
    'A rule matched the name: a blocklist, a blocked name or a pattern on the Rules page, or a blocked name of the group of the device. The device got the blocked answer, by default the one of "Answer to a blocked name" in Blocking, such as 0.0.0.0, so it cannot reach that name. A name that the device asked for, and that is blocked, never goes to an upstream server, the server that this one asks.',
  ],
  [
    "overview.parts.blocked.example",
    'For example, a TV asks for the name of an ad server and gets 0.0.0.0, so it shows no ad. If a site that you need stops working, find its blocked names in the Query log, and add them to "Allowed names" on the Rules page.',
  ],
  [
    "overview.parts.forwarded.fact",
    'An upstream server is a resolver, a DNS server that finds answers for others, that this server asks, such as one of the "Forwarders" in DNS. The cache had no current answer, so this server sent the question there and passed the answer on.',
  ],
  [
    "overview.parts.forwarded.dnssec",
    "An answer that fails the DNSSEC check, the check of the signatures that prove that an answer is real, goes out as SERVFAIL and counts here.",
  ],
  [
    "overview.parts.forwarded.example",
    "For example, a laptop opens a site whose answer is not in the cache, or whose TTL ended. The server asks a forwarder, and then keeps the answer in the cache for the next device.",
  ],
  [
    "overview.parts.resolved.fact",
    'In the recurse mode of "Resolution mode" in DNS, this server finds each answer itself, with no forwarder. It asks the root servers, the servers at the top of DNS, and then the servers of each level below. It starts at the closest servers that it already knows.',
  ],
  [
    "overview.parts.resolved.dnssec",
    "An answer that fails the DNSSEC check, the check of the signatures that prove that an answer is real, goes out as SERVFAIL and counts here.",
  ],
  [
    "overview.parts.resolved.example",
    "For example, the first time a device asks for www.example.com, the server asks a root server where com is. It then asks a server of com where example.com is, and a server of example.com for the address.",
  ],
  ["overview.typeParts.facts.A", "An A record holds an IPv4 address of the name, four numbers such as 192.0.2.10."],
  [
    "overview.typeParts.examples.A",
    "For example, a laptop asks for the A record of example.com before it opens the site.",
  ],
  [
    "overview.typeParts.facts.AAAA",
    "An AAAA record holds an IPv6 address of the name, the newer and longer form, such as 2001:db8::10.",
  ],
  [
    "overview.typeParts.examples.AAAA",
    "For example, a phone asks for the A and the AAAA records of a site at the same time, and uses the address that connects first. Without IPv6 on your network, it uses the A record.",
  ],
  [
    "overview.typeParts.facts.HTTPS",
    "An HTTPS record tells a browser how to reach the HTTPS service of the name, such as its ports and whether it speaks HTTP/3.",
  ],
  [
    "overview.typeParts.examples.HTTPS",
    "For example, a recent browser or an Apple device asks for it beside A and AAAA before it opens a site. Many names have no HTTPS record, and the answer is then empty.",
  ],
  [
    "overview.typeParts.facts.PTR",
    "A PTR record holds the name of an address, the reverse of an A record. A device asks for it to show a name in place of an address.",
  ],
  [
    "overview.typeParts.examples.PTR",
    'For example, a computer asks for the PTR record of 192.168.1.20 to show the name of that device. While "Answer private reverse names" in DNS is on, this server answers for private addresses itself, and no question goes to the internet. The answer is empty, unless a zone of yours holds the name.',
  ],
  [
    "overview.typeParts.facts.TXT",
    "A TXT record holds free text, such as a proof of who owns a domain or the mail rules of the domain.",
  ],
  [
    "overview.typeParts.examples.TXT",
    "For example, a mail server on your network asks for the TXT records of a domain to read which servers can send mail for it.",
  ],
  [
    "overview.typeParts.otherExample",
    "For example, MX names the mail servers of a domain, SRV names the host and the port of a service, and SOA gives the facts of a zone.",
  ],
  [
    "overview.transportParts.udp.about",
    "UDP sends each question as one short message, with no connection first. It is the fastest way to ask, and the most common.",
  ],
  [
    "overview.transportParts.udp.example",
    "For example, most phones, TVs and computers ask over UDP. Some move to encrypted DNS by themselves when this server offers it.",
  ],
  [
    "overview.transportParts.udp.fact",
    'An address of "DNS addresses" in This node that names no port takes port {{listen}}. Devices ask on port 53, so give the address that they use with port 53.',
  ],
  [
    "overview.transportParts.tcp.about",
    "TCP opens a connection first, and then sends the question. It is slower than UDP, but it carries a large answer.",
  ],
  [
    "overview.transportParts.tcp.example",
    "For example, a device asks again over TCP when an answer was too large for UDP, such as a long list of TXT records.",
  ],
  [
    "overview.transportParts.tcp.fact",
    'It comes to the "DNS addresses" too, on port {{listen}} where an address names none.',
  ],
  [
    "overview.transportParts.tls.about",
    "DoT sends DNS inside TLS, the encryption of HTTPS sites, on a port of its own. Others on the network cannot read the names that a device asks for.",
  ],
  [
    "overview.transportParts.tls.example",
    'For example, an Android phone asks over DoT when its "Private DNS" names this server. The server needs a certificate for that name.',
  ],
  [
    "overview.transportParts.tls.fact",
    'An address of "DNS over TLS addresses" in This node that names no port takes port {{tls_listen}}.',
  ],
  [
    "overview.transportParts.https.about",
    "DoH sends DNS inside HTTPS, the way a browser loads a web page. Others on the network cannot read it, and it looks like other web traffic.",
  ],
  [
    "overview.transportParts.https.example",
    "For example, a browser whose secure DNS names the DoH address of this server, or an iPhone with an encrypted DNS profile for this server, asks over DoH.",
  ],
  [
    "overview.transportParts.https.fact",
    'An address of "DNS over HTTPS addresses" in This node that names no port takes port {{https_listen}}.',
  ],
  [
    "overview.transportParts.https.proxyFact",
    'A proxy can send it to the "Plain HTTP addresses", on port {{http_listen}} where an address names none, or to the local socket.',
  ],
  [
    "overview.transportParts.https.olderFact",
    "An hour that an older Tadoru release counted holds its queries over HTTP/3 here too, and none in DoH3.",
  ],
  [
    "overview.transportParts.h3.about",
    "DoH3 is DoH on HTTP/3, which runs on UDP. It is encrypted like DoH, and it needs no TCP connection first.",
  ],
  [
    "overview.transportParts.h3.example",
    'For example, a browser that asks over DoH moves to DoH3 by itself when "DNS over HTTP/3 addresses" holds the same IP address.',
  ],
  [
    "overview.transportParts.h3.fact",
    'An address of "DNS over HTTP/3 addresses" in This node that names no port takes UDP port {{http3_listen}}.',
  ],
  [
    "overview.transportParts.quic.about",
    "DoQ sends DNS over QUIC, a newer encrypted transport on UDP. It is quick like UDP and encrypted like DoT.",
  ],
  [
    "overview.transportParts.quic.example",
    "For example, a device or an app that you set up with the DoQ address of this server asks over DoQ.",
  ],
  [
    "overview.transportParts.quic.fact",
    'An address of "DNS over QUIC addresses" in This node that names no port takes UDP port {{quic_listen}}.',
  ],
  [
    "overview.health.help.blocklists",
    "A list that serves no rules blocks nothing. For example, the address of the list is wrong, or the server has not read the list yet. Blocklists shows the state of each list.",
  ],
  [
    "overview.health.help.blockingOff",
    "Devices get the real answer for every name, also for ads and trackers. The switch at the top of the page turns blocking on again.",
  ],
  [
    "overview.health.help.blockingTill",
    "Until then, devices get the real answer for every name, also for ads and trackers.",
  ],
  [
    "overview.health.help.blockingState",
    "The console does not know this state, so it cannot say whether blocking works. The switch at the top of the page shows the state.",
  ],
  [
    "overview.health.help.blockingSetting",
    "Devices get the real answer for every name, also for ads and trackers, until the setting Blocking of the Blocking page turns blocking on again. The switch at the top of the page cannot turn it on.",
  ],
  [
    "overview.health.help.certificate.expired",
    "Devices that use encrypted DNS (DoT, DoH or DoQ) do not trust this server until a new certificate serves. The browser also warns on this console. Put a new certificate file in place, or check ACME, the way the server gets a certificate by itself, in This node.",
  ],
  [
    "overview.health.help.certificate.expires_soon",
    "When it expires, devices that use encrypted DNS (DoT, DoH or DoQ) stop trusting this server. Put a new file in place, or check that ACME, the way the server gets a certificate by itself, renews it.",
  ],
  [
    "overview.health.help.certificate.reload_failed",
    "The server reads the certificate files again when they change, and each hour. It refused the last read, or a change of the password of a PKCS #12 file waits for the next read. Where a certificate served before, it still serves. Where none served yet, devices cannot use encrypted DNS (DoT, DoH or DoQ) until a read works. The gray words above say why. If they name a refusal, fix what they name, such as the owner or the mode of a file, or the password of a PKCS #12 file, and the next read serves it.",
  ],
  [
    "overview.health.help.certificate.renewal_failing",
    "ACME is the way the server gets and renews a certificate by itself, such as a free one from Let's Encrypt. Its last order failed. An older certificate, where there is one, serves until it expires. Before the first certificate, devices cannot use encrypted DNS. The gray words above say why, and the server tries again after an hour.",
  ],
  [
    "overview.health.help.certificate.waiting_for_acme",
    "ACME is the way the server gets a certificate by itself, such as a free one from Let's Encrypt. Until its first order finishes, encrypted DNS has no certificate to show.",
  ],
  [
    "overview.health.help.certificate.waiting_for_files",
    "A PKCS #12 file holds the certificate and its key in one file. The server waits for its first read of this file, so no certificate serves, and devices cannot use encrypted DNS (DoT, DoH or DoQ). This follows a change of its password, and the server reads the file again at once.",
  ],
  [
    "overview.health.help.certificate.selfSigned.expired",
    'This server makes its own certificate, and it did not make a new one in time. Devices that use encrypted DNS (DoT, DoH or DoQ) refuse it, and the browser warns on this console. Most often the server does not trust the clock of this machine yet, so it cannot make a certificate that ends later. Set up a time client, a program that sets the clock from the internet, such as systemd-timesyncd. Or wait for the end of "Clock wait after a start" in This node. The gray words above say why. A new certificate has a new fingerprint, so compare it with tadoru health on the machine before you accept the warning. The troubleshooting page of the server manual lists each cause under "A self-signed certificate that does not serve".',
  ],
  [
    "overview.health.help.certificate.selfSigned.expires_soon",
    'This server makes its own certificate again 30 days before its end, and it checks every hour. This one ends soon, so no renewal ran, and none reported a failure. For example, the store pki/self-signed/ of the state root is missing. When it expires, devices that use encrypted DNS (DoT, DoH or DoQ) refuse it. Read the log of the server and the output of tadoru health on the machine. Make sure that pki/self-signed/ is in place, or restart the server. A clock that the server does not trust yet shows as "could not be renewed", not here. The troubleshooting page of the server manual lists each cause under "A self-signed certificate that does not serve".',
  ],
  [
    "overview.health.help.certificate.selfSigned.renewal_failing",
    'This server makes its own certificate, and it could not make, store or serve the new one. The certificate before it, where there is one, still serves until it ends. Where none served yet, devices cannot use encrypted DNS (DoT, DoH or DoQ). The gray words above say why. Where a new certificate waits, the server tries again every minute. It waits where the store was busy at a save, such as during a backup, or where the server could not make it current. Where the store was busy at the renewal itself, or the server could not make or write the certificate, the server tries again at its check every hour. Where the server does not trust the clock of this machine yet, it cannot make a certificate that ends later. Set up a time client, a program that sets the clock from the internet, such as systemd-timesyncd. Or wait for the end of "Clock wait after a start" in This node. The troubleshooting page of the server manual lists each cause under "A self-signed certificate that does not serve".',
  ],
  [
    "overview.health.help.certificate.other",
    "A newer server gives a state that this console does not know. Check the certificate settings in This node.",
  ],
  [
    "overview.health.help.dnssec",
    'DNSSEC is the check of the signatures that prove that an answer is real. A test found a server on the way that strips the signatures or does not answer, or a problem with the root keys, the keys that the check starts from. Names with signatures can then fail with SERVFAIL, the code that says the server could not get an answer. Pick forwarders that keep the signatures, or add a broken name to "Names not checked" in DNS.',
  ],
  [
    "overview.health.help.clock",
    'The clock of this machine is earlier than this release of Tadoru. While "Check DNSSEC signatures" is on, names with signatures can fail with SERVFAIL, the code that says the server could not get an answer, and the server orders no ACME certificate. Set the time, or start a time client, a program that sets the clock from the internet, such as systemd-timesyncd.',
  ],
  [
    "overview.health.help.discovery",
    'Some devices ask this server for its encrypted addresses, and then move to encrypted DNS by themselves. This server does not name all of them now, for example because no certificate serves yet. Check "Server name" in This node, and that a certificate serves.',
  ],
  [
    "overview.health.help.zoneCopy",
    "Each name of the zone gets an error until a copy from its primaries loads. Make sure that a primary runs, and that it allows this server to transfer the zone.",
  ],
  ["overview.nextSteps.title", "No device asked this server in this time range"],
  [
    "overview.nextSteps.point",
    "Set the address of this machine as the DNS server on your router. Then each device of your network asks this server.",
  ],
  ["overview.nextSteps.addList", "Add a blocklist"],
  ["overview.nextSteps.addListWhy", "to block ads and trackers."],
  ["overview.nextSteps.ask", "Ask a name with the DNS client"],
  ["overview.nextSteps.askWhy", "to see that the server answers."],
  ["overview.health.details", "Details"],
  ["overview.health.showAll", "Show all {{total, number}}"],
  ["overview.health.zoneUnchecked", "The copy of the zone {{zone}} loaded with no check"],
  [
    "overview.health.help.zoneUnchecked",
    'The zone answers from its copy. The copy has signatures, but the ZONEMD check was off when it loaded, so the server did not check that the copy is real. To check it, set "ZONEMD check of a secondary zone" in DNS to verify. If the zone.toml of the zone names its own zonemd, change it there. This line goes away when a new copy passes the check. If no new copy passes the check, the zone stops answering when its copy expires. So look at the page of the zone after the change.',
  ],
  ["overview.health.zoneSignatures.signatures_end_soon", "The signatures in the copy of the zone {{zone}} end soon"],
  ["overview.health.zoneSignatures.signatures_ended", "Signatures in the copy of the zone {{zone}} ended"],
  [
    "overview.health.help.zoneSignatures.signatures_end_soon",
    "A signature proves to other resolvers that an answer of the zone is real, and it works only until its end. The zone still answers. Only the primary of the zone can make new signatures, and this server then copies them. Make sure that the primary still signs the zone, and that the last check of the copy worked. This line goes away when a copy with new signatures loads.",
  ],
  [
    "overview.health.help.zoneSignatures.signatures_ended",
    "A signature proves to other resolvers that an answer of the zone is real, and it works only until its end. The zone still answers, but a resolver that checks DNSSEC signatures refuses each answer that has no good signature left. Only the primary of the zone can make new signatures, and this server then copies them. Make sure that the primary signs the zone, and that this server can reach it. This line goes away when a copy with new signatures loads.",
  ],
  ["overview.health.zoneCopy.unloaded", "The zone {{zone}} has no copy yet, so it cannot answer"],
  ["overview.health.zoneCopy.expired", "The copy of the zone {{zone}} expired, so it cannot answer"],
  [
    "overview.health.help.zone.stopped",
    "A stopped zone answers SERVFAIL, the code that says the server could not get an answer, for every name in it. For example, its journal, the file of its dynamic updates, does not read or does not match its files. The words after the colon say why.",
  ],
  [
    "overview.health.help.zone.at_files",
    "The zone answers from its files, and takes no dynamic update. A dynamic update is a change that a program sends over DNS, such as a DHCP server, the program that gives each device its address. The words after the colon say why.",
  ],
  [
    "overview.health.help.zone.unsettled",
    "A dynamic update did not finish, so the answers of the zone can hold it or not. A dynamic update is a change that a program sends over DNS, such as a DHCP server, the program that gives each device its address. Send the change again later, or restart the server.",
  ],
  [
    "overview.health.help.zone.frozen",
    "Somebody froze the zone to edit its files. It answers as before, and refuses each dynamic update until its thaw. A dynamic update is a change that a program sends over DNS, such as a DHCP server, the program that gives each device its address. Thaw it on the Zones page.",
  ],
  [
    "overview.health.help.zoneOther",
    "A newer server gives a state of the zone that this console does not know. The words after the colon say what it is. Zones shows the zone.",
  ],
  [
    "overview.health.help.zoneSigning.zone_signatures_ended",
    "A signature proves to other resolvers that an answer of the zone is real, and it works only until its end. The zone still answers, but a resolver that checks DNSSEC signatures refuses each answer that has no good signature left. This server signs the zone, so its log says why no new signature came. This line goes away when the zone has new signatures.",
  ],
  [
    "overview.health.help.zoneSigning.signatures_from_the_future",
    "A signature proves to other resolvers that an answer of the zone is real, and it works only from its start. The zone still answers, but a resolver that checks DNSSEC signatures refuses it. The clock of this machine went back, or it was ahead when the server signed the zone. Set the time. If no time client, a program that sets the clock from the internet, runs on this machine, also run tadoru zone clock resume there. The server then makes new signatures.",
  ],
  [
    "overview.health.help.zoneSigning.renewal_failing",
    "A signature proves to other resolvers that an answer of the zone is real, and it works only until its end. The zone still answers, and its old signatures still hold. The gray words above say why, or send you to the log of the server. If nobody fixes the cause before the old ones end, resolvers that check signatures refuse the answers.",
  ],
  [
    "overview.health.help.zoneSigning.not_renewed",
    "A signature proves to other resolvers that an answer of the zone is real, and it works only until its end. The zone still answers. The part of the server that makes new signatures stopped, or cannot look at the zones. Read the log of the server. If this line is still here after a few minutes, restart the server.",
  ],
  [
    "overview.health.help.zoneSigning.expire_too_long",
    "EXPIRE is a number in the SOA record of the zone. It says how long a secondary, a server that holds a copy of the zone, answers with no contact to this server. The zone still answers here. A secondary with no contact can go on with signatures that ended, and resolvers that check signatures refuse its answers. Make EXPIRE shorter.",
  ],
  [
    "overview.health.help.zoneSigning.no_room_for_rollover",
    "The zone still answers. A change of its key needs each signature twice for a time, and the signed zones then pass the most records that this server holds. Take records out of a zone.",
  ],
  [
    "overview.health.help.zoneSigning.rollover_waits",
    'The zone still answers, and its signatures are valid. The key that signs its records, the zone signing key (ZSK), is due for a change that does not go on. The gray words above name the cause. If this server makes no RSA key, set zsk_days to 0 in the signing of the zone, and the zone keeps its key. If the first DS record is not ready, run tadoru zone signing show on the server, with the ID of the zone. It says what the wait needs. If a step failed, read the log of the server. If no step came for two weeks, make sure that each name server of the zone answers with the newest version of the zone. Also make sure that this server can ask the parent zone for the name servers. If it cannot ask, the configuration page of the server manual says what to do under "Signing". This line can stay for a day after you fix the cause.',
  ],
  [
    "overview.health.help.guessedCodes",
    "Each code came with the right password. If {{account}} did not send them, give the account a new password. That ends its sessions and its API tokens, and this line goes away.",
  ],
  [
    "overview.health.help.keyChange.failing",
    "The zone still answers, and its signatures are valid. The change of its key goes in steps, and the server cannot do the next one. Both keys stay in the zone, and the server tries again. The log of the server says why it fails.",
  ],
  [
    "overview.health.help.keyChange.goal",
    "The zone still answers, and its signatures are valid. It has two keys that the parent zone can name, as after a restore, and nobody chose which one stays. Choose whether the change goes on or is canceled. Do not change the DS records at the parent zone before that. This line can stay for an hour after the choice.",
  ],
  [
    "overview.health.help.keyChange.parent_edit",
    "The zone still answers, and its signatures are valid. The change of its key runs for more than two weeks. A DS record at the parent zone tells resolvers which key to trust, and these records are not right yet. The signing of the zone says which ones to add and which ones to delete. Do each step in the order that it gives, or resolvers can refuse the zone.",
  ],
  [
    "overview.health.help.keyChange.zone_server",
    "The zone still answers, and its signatures are valid. The change of its key runs for more than two weeks. Each name server of the zone has to show its newest version, and at least one did not at the last look. Make sure that each one answers and has that version. The signing of the zone says which one is missing.",
  ],
  [
    "overview.health.help.keyChange.parent_server",
    "The zone still answers, and its signatures are valid. The change of its key runs for more than two weeks. This server asks each name server of the parent zone for the DS records, and at least one did not confirm the change at the last look. Make sure that this server can ask each of them. The signing of the zone says what is missing.",
  ],
  [
    "overview.health.help.keyChange.waits",
    "The zone still answers, and its signatures are valid. The change of its key runs for more than two weeks. A wait of the change was not over at the last look. The wait keeps the zone valid for each resolver that still has old answers, so do not cut it short. The signing of the zone says how long each wait takes.",
  ],
  [
    "overview.health.help.keyChange.other",
    "The zone still answers, and its signatures are valid. The change of its key needs somebody. The gray words above say why.",
  ],
  [
    "overview.health.help.tokens",
    "An API token is a secret that a script uses in place of a password. A script stops when its token ends. Find who uses the token, make a new token, and put it in the script before that day. Then revoke the old token, and this line goes away.",
  ],
  [
    "overview.health.help.tokensOwn",
    "An API token is a secret that a script uses in place of a password. A script stops when its token ends. The count is over all accounts, so the token can be of another account. If it is yours, make a new token, and put it in the script before that day. Then revoke the old token, and this line no longer counts it.",
  ],
  [
    "overview.health.help.localRoot",
    "The local root is a copy of the root zone that the resolver reads in place of the root servers. The copy is out of use for more than 15 minutes, so the resolver asks the root servers. The words of the server say why. Zones shows the zone.",
  ],
  [
    "overview.health.help.refused",
    "A change of the configuration failed its checks, so the server kept the last good configuration. The Audit page shows the change with the state Refused.",
  ],
  [
    "overview.health.help.restart",
    "Restart the server on its machine to apply the saved settings. Until then, the server runs with their old values.",
  ],
  ["overview.health.secret.link", "The server cannot read the secret {{name}}: its file is a symbolic link"],
  [
    "overview.health.secret.hard_link",
    "The server cannot read the secret {{name}}: its file has a second name, a hard link",
  ],
  ["overview.health.secret.not_a_file", "The server cannot read the secret {{name}}: its path is not a regular file"],
  ["overview.health.secret.wrong_owner", "The server cannot read the secret {{name}}: another account owns its file"],
  ["overview.health.secret.wrong_mode", "The server cannot read the secret {{name}}: the mode of its file is not 0600"],
  ["overview.health.secret.empty", "The server cannot read the secret {{name}}: its file is empty"],
  [
    "overview.health.secret.too_large",
    "The server cannot read the secret {{name}}: its file is longer than 1024 bytes",
  ],
  ["overview.health.secret.not_utf8", "The server cannot read the secret {{name}}: its file is not UTF-8 text"],
  [
    "overview.health.secret.bad_character",
    "The server cannot read the secret {{name}}: its file holds a NUL or a line break",
  ],
  [
    "overview.health.secret.bad_character_shared",
    "The server cannot read the secret {{name}}: its file holds a character that is not printable ASCII",
  ],
  [
    "overview.health.secret.unread",
    "The server cannot read the secret {{name}}: its file does not open or does not read",
  ],
  [
    "overview.health.secret.directory_link",
    "The server cannot read the secret {{name}}: secrets/ or {{directory}} is a symbolic link",
  ],
  [
    "overview.health.secret.directory_not_a_directory",
    "The server cannot read the secret {{name}}: secrets/ or {{directory}} is not a directory",
  ],
  [
    "overview.health.secret.directory_wrong_owner",
    "The server cannot read the secret {{name}}: another account owns secrets/ or {{directory}}",
  ],
  [
    "overview.health.secret.directory_wrong_mode",
    "The server cannot read the secret {{name}}: the mode of secrets/ or {{directory}} is not 0700",
  ],
  [
    "overview.health.secret.directory_unread",
    "The server cannot read the secret {{name}}: secrets/ or {{directory}} does not open or does not read",
  ],
  ["overview.health.secret.unsettled", "The last change of the secret {{name}} did not end in a known state"],
  ["overview.health.secret.other", "The server cannot read the secret {{name}}, for the reason {{reason}}"],
  [
    "overview.health.help.secret.mode",
    "A secret, such as a password, is a file under {{directory}} of the state root of the server. The server reads it only where the file has the mode 0600 and the directories secrets/ and {{directory}} have the mode 0700, so no other account can read it. Run chmod 600 on the file, or chmod 700 on the directory, then restart the server.",
  ],
  [
    "overview.health.help.secret.owner",
    "A secret, such as a password, is a file under {{directory}} of the state root of the server. The server reads it only where the account that runs the server owns the file and the directories secrets/ and {{directory}}. As root, give them to that account with chown, then restart the server.",
  ],
  [
    "overview.health.help.secret.kind",
    "A secret, such as a password, is a regular file under {{directory}} of the state root of the server. The server follows no symbolic link, so no other file can take its place. Put a regular file at the path, then restart the server. Or remove it, and the secret is then not set.",
  ],
  [
    "overview.health.help.secret.hard_link",
    "A secret is a file under secrets/ of the state root of the server. The server reads it only where the file has one name, so nobody can read or change it through another one. Remove the other name of the file, or write the secret again.",
  ],
  [
    "overview.health.help.secret.directory_kind",
    "The secrets of the server, such as a password, are files in the directories secrets/ and {{directory}} of the state root of the server. The server follows no symbolic link, so no other directory can take their place. Put a real directory at the path, then restart the server. A removal of either directory clears every secret in it.",
  ],
  [
    "overview.health.help.secret.value",
    "A secret, such as a password, is a file under {{directory}} of the state root of the server. It holds 1 to 1024 bytes of UTF-8 text, with no NUL and no line break, also not at the end. Write the value again in that form, then restart the server. Or remove the file, and the secret is then not set.",
  ],
  [
    "overview.health.help.secret.value_shared",
    "A secret, such as a password, is a file under {{directory}} of the state root of the server. This one holds 1 to 1024 bytes of printable ASCII, which is the space, the letters without accents, the digits and the usual signs, with no line break, also not at the end. Write the value again in that form, then restart the server. Or remove the file, and the secret is then not set.",
  ],
  [
    "overview.health.help.secret.unread",
    "A secret, such as a password, is a file under {{directory}} of the state root of the server. The server could not open or read the file or its directory, for example because of the permissions of the state root or a fault of the disk. Fix the cause, then restart the server.",
  ],
  [
    "overview.health.help.secret.unsettled",
    "The last write or removal of the secret ended in a state that the server does not know, so it cannot say which value is on the disk. You do not have to do anything: a restart of the server, or the next change of the secret, reads the disk again.",
  ],
  [
    "overview.health.help.secret.other",
    "A newer server gives a reason that this console does not know. The log of the server names the file and the reason.",
  ],
  ["overview.health.tsigKeys.link", "The server cannot read its key file: the file is a symbolic link."],
  ["overview.health.tsigKeys.not_a_file", "The server cannot read its key file: it is not a plain file."],
  ["overview.health.tsigKeys.wrong_owner", "The server cannot read its key file: another account owns the file."],
  ["overview.health.tsigKeys.wrong_mode", "The server cannot read its key file: the mode of the file is not 0600."],
  ["overview.health.tsigKeys.too_large", "The server cannot read its key file: the file is too large."],
  ["overview.health.tsigKeys.unread", "The server cannot read its key file: the disk did not give its text."],
  ["overview.health.tsigKeys.not_toml", "The server cannot read its key file: its text is not TOML."],
  [
    "overview.health.tsigKeys.version",
    "The server cannot read its key file: its version is not one that this server reads.",
  ],
  [
    "overview.health.tsigKeys.bad_entry",
    "The server cannot read its key file: a key in it is not one that the server takes.",
  ],
  ["overview.health.tsigKeys.duplicate", "The server cannot read its key file: it holds two keys of one name."],
  [
    "overview.health.tsigKeys.too_many",
    "The server cannot read its key file: it holds more keys than the server takes.",
  ],
  [
    "overview.health.tsigKeys.directory_link",
    "The server cannot read its key file: a directory of the file is a symbolic link.",
  ],
  [
    "overview.health.tsigKeys.directory_not_a_directory",
    "The server cannot read its key file: a directory of the file is not a directory.",
  ],
  [
    "overview.health.tsigKeys.directory_wrong_owner",
    "The server cannot read its key file: another account owns a directory of the file.",
  ],
  [
    "overview.health.tsigKeys.directory_wrong_mode",
    "The server cannot read its key file: the mode of a directory of the file is not 0700.",
  ],
  [
    "overview.health.tsigKeys.directory_unread",
    "The server cannot read its key file: the disk did not give a directory of the file.",
  ],
  [
    "overview.health.tsigKeys.unsettled",
    "The last change of a key did not end in a known state, so the server serves no key now.",
  ],
  ["overview.health.tsigKeys.other", "The server cannot read its key file, for the reason {{reason}}."],
  [
    "overview.health.help.tsigKeys.owner",
    "On the host of the server, give the file to the account that runs the server. Give the file the mode 0600, and its directories the mode 0700. While the file does not read, the server holds no key, so every signed transfer, NOTIFY and update fails.",
  ],
  [
    "overview.health.help.tsigKeys.kind",
    "On the host of the server, put the file and its directories in place of the link or of the other kind of file. Keep the text of the file, because it holds every key. While the file does not read, the server holds no key, so every signed transfer, NOTIFY and update fails.",
  ],
  [
    "overview.health.help.tsigKeys.damaged",
    "Restore the file from a backup, or fix its text by hand. Do not delete the file, because it holds every key. While the file does not read, the server holds no key, so every signed transfer, NOTIFY and update fails.",
  ],
  [
    "overview.health.help.tsigKeys.unread",
    "The disk did not read the file. Look at the log of the server and at the disk. While the file does not read, the server holds no key, so every signed transfer, NOTIFY and update fails.",
  ],
  [
    "overview.health.help.tsigKeys.unsettled",
    "The next change of a key reads the file again and clears this, and so does a restart of the server. An administrator can add or remove a key. While the file does not read, the server holds no key, so every signed transfer, NOTIFY and update fails.",
  ],
  [
    "overview.health.help.tsigKeys.other",
    "Look at the log of the server. While the file does not read, the server holds no key, so every signed transfer, NOTIFY and update fails.",
  ],
  ["overview.health.transferIdentity.unreadable", "The client identity of zone transfers does not read"],
  ["overview.health.transferIdentity.unopened", "The store of the client identity of zone transfers did not open"],
  ["overview.health.transferIdentity.other", "The client identity of zone transfers has the state {{state}}"],
  [
    "overview.health.help.transferIdentity.unreadable",
    "To keep the pin, stop the server, put back current and the generation that it names in pki/transfer-client/ of the state root, both from one backup, and start the server. Or replace the identity on This node, and give its new pin to each primary. Each secondary zone that shows the client certificate fails its transfers until then.",
  ],
  [
    "overview.health.help.transferIdentity.unopened",
    "On the host of the server, give pki/transfer-client/ of the state root the mode 0700 and the account that runs the server. The server opens it again by itself within 60 seconds. Each secondary zone that shows the client certificate fails its transfers until then.",
  ],
  [
    "overview.health.help.transferIdentity.other",
    "Look at the log of the server. Each secondary zone that shows the client certificate fails its transfers until then.",
  ],
  [
    "overview.health.help.witness.bound",
    "A stopped zone answers SERVFAIL, the code that says the server could not get an answer, for every name in it. Its serial, the number that tells other servers that the zone changed, has no room left to grow.",
  ],
  [
    "overview.health.help.witness.fenced",
    "A stopped zone answers SERVFAIL, the code that says the server could not get an answer, for every name in it. The state of this server came from a restore, so another server can hold a later serial of the zone. A serial is the number that tells other servers that the zone changed.",
  ],
  [
    "overview.health.help.witness.history_lost",
    "A stopped zone answers SERVFAIL, the code that says the server could not get an answer, for every name in it. This server lost its record of the serials of its zones, so another server can hold a later serial of the zone. A serial is the number that tells other servers that the zone changed.",
  ],
  [
    "overview.health.help.witness.waits",
    "A stopped zone answers SERVFAIL, the code that says the server could not get an answer, for every name in it. Its serial, the number that tells other servers that the zone changed, must move past one that this server served before.",
  ],
  [
    "overview.health.help.witness.freeze_uncertain",
    "A stopped zone answers SERVFAIL, the code that says the server could not get an answer, for every name in it. The server cannot know whether the zone is frozen, for example because its journal, the file of its dynamic updates, is gone or damaged.",
  ],
  [
    "overview.health.help.witness.behind",
    "A stopped zone answers SERVFAIL, the code that says the server could not get an answer, for every name in it. The copy of this secondary zone has an older serial than the one that this server served before, or the same serial with other records. A serial is the number that tells other servers that the zone changed.",
  ],
  [
    "overview.health.help.witnessSteps.primary",
    "If this is a secondary zone, a copy from another server, make sure first that its primary answers. The reset deletes the copy here.",
  ],
  [
    "overview.health.help.witnessSteps.reset",
    "On the host, stop the server. Run tadoru zone witness reset with the DNS name of the zone, such as home.arpa. It starts the history of the serial again.",
  ],
  [
    "overview.health.help.witnessSteps.thawStopped",
    "If the words after the colon name a thaw, run it now, while the server is stopped.",
  ],
  [
    "overview.health.help.witnessSteps.startReset",
    "Start the server. Each secondary, a server that holds a copy of the zone, then needs a fresh transfer, as the command says.",
  ],
  [
    "overview.health.help.witnessSteps.serials",
    "Look at every zone that stopped after a restore or after a lost record. Read its serial on each secondary, a server that holds a copy of the zone, for example with dig soa @secondary home.arpa. A secondary is ahead if its serial is later than the one on the Zones page.",
  ],
  [
    "overview.health.help.witnessSteps.raise",
    "On the host, stop the server. For each zone with a secondary that is ahead, run tadoru zone witness raise with the DNS name of the zone, such as home.arpa, and the highest serial that a secondary holds.",
  ],
  [
    "overview.health.help.witnessSteps.accept",
    "Then run tadoru zone witness accept. It takes every other zone that stopped after a restore or after a lost record. If it leaves a zone out, it says what to do.",
  ],
  ["overview.health.help.witnessSteps.start", "Start the server."],
  [
    "overview.health.help.witnessSteps.thaw",
    "If the words after the colon say that the zone is frozen, finish the edit of its files first, because a thaw serves them as they are. Then run tadoru zone thaw with the id of the zone, such as home-arpa, and --serial-bump.",
  ],
  [
    "overview.health.help.witnessSteps.words",
    "In each other case, do what the words after the colon say. If they name nothing to do, wait.",
  ],
  [
    "overview.health.help.witnessSteps.journal",
    "On the host, stop the server. If the words after the colon say that the journal does not read to its end, run tadoru zone journal cut with the id of the zone, such as home-arpa. It drops the updates past the damage. If no part of the journal reads, run tadoru zone journal remake in its place. It drops every update that the files of the zone do not hold.",
  ],
  [
    "overview.health.help.witnessSteps.edit",
    "Finish each edit of the files of the zone. If you state that the zone is not frozen, the next start takes the edit in.",
  ],
  [
    "overview.health.help.witnessSteps.settle",
    "Run tadoru zone journal settle-freeze with the id of the zone. If the journal is gone, add --not-frozen. If somebody froze the zone and did not thaw it, add --frozen-at and the serial at the head of the journal. In every other case, add --not-frozen.",
  ],
  [
    "overview.health.help.witnessSteps.moveSerial",
    "On its primary, move the serial past the one that the words after the colon name. The zone answers again when the new copy loads.",
  ],
  [
    "overview.health.help.witnessSteps.resetCopy",
    "If you cannot do that, make sure that a primary answers, because a reset deletes the copy here. Then stop this server, run tadoru zone witness reset with the DNS name of the zone, such as home.arpa, and start the server. The zone transfers again.",
  ],
  ["overview.health.exposure.allow_recursion", "The resolver answers every public address in {{ranges}}"],
  ["overview.health.exposure.rate_bypass", "No rate limit holds any public address in {{ranges}}"],
  ["overview.health.exposure.other", "The setting {{setting}} lets in every public address in {{ranges}}"],
  [
    "overview.health.help.exposure.allow_recursion",
    'The list "Who can use the resolver" in This node allows {{ranges}}, and the server listens at {{addresses}}. So strangers can make this server resolve names, for example to flood somebody else with its answers. Allow only the networks of your own devices, such as 192.168.0.0/16. If you run a public resolver on purpose, you do not have to do anything.',
  ],
  [
    "overview.health.help.exposure.rate_bypass",
    'The list "No rate limit for" in This node holds {{ranges}}, so one client can send as many queries as it likes and make the server slow for your devices. Keep only the addresses that need it, such as a monitoring machine.',
  ],
  [
    "overview.health.help.exposure.other",
    "A newer server names a setting that this console does not know. It holds {{ranges}}. The log of the server says more.",
  ],
  ["overview.health.telemetry.off.not_linux", "The query log is off: a query log in memory needs Linux"],
  ["overview.health.telemetry.off.no_store_id", "The query log is off: its store in memory has no id"],
  ["overview.health.telemetry.off.place_unread", "The query log is off: the file telemetry.place does not read"],
  [
    "overview.health.telemetry.off.place_unwritten",
    "The query log is off: the file telemetry.place could not be written",
  ],
  [
    "overview.health.telemetry.off.place_unrecorded",
    "The query log is off: the file telemetry.place could not record where it runs",
  ],
  ["overview.health.telemetry.off.unfit", "The query log is off: the hourly counts do not fit its memory"],
  ["overview.health.telemetry.off.unreachable", "The query log is off: a directory of the server does not open"],
  ["overview.health.telemetry.off.not_memory", "The query log is off: the runtime root is not on a tmpfs"],
  ["overview.health.telemetry.off.ramfs", "The query log is off: the runtime root is on ramfs, which has no size"],
  ["overview.health.telemetry.off.unbounded", "The query log is off: the tmpfs of the runtime root has no size"],
  ["overview.health.telemetry.off.one_directory", "The query log is off: the runtime root is the state root"],
  [
    "overview.health.telemetry.off.open_path",
    "The query log is off: another account can change a directory on the way to the runtime root",
  ],
  ["overview.health.telemetry.off.directory", "The query log is off: the server cannot use the directory of its store"],
  ["overview.health.telemetry.off.store_file", "The query log is off: the server cannot use a file of its store"],
  [
    "overview.health.telemetry.off.no_room",
    'The query log is off: the tmpfs has less free room than "Memory for the query log"',
  ],
  ["overview.health.telemetry.off.moved", "The query log is off: the directory of its store moved during the start"],
  ["overview.health.telemetry.off.unopenable", "The query log is off: its store did not open"],
  [
    "overview.health.telemetry.off.unmeasured",
    "The query log is off: the room for an upgrade of its store could not be measured",
  ],
  ["overview.health.telemetry.off.no_thread", "The query log is off: its writer did not start"],
  ["overview.health.telemetry.off.panicked", "The query log is off: its writer stopped before the store opened"],
  ["overview.health.telemetry.off.below_least", "The query log is off: its memory is under 128 MiB"],
  ["overview.health.telemetry.off.busy", "The query log is off: an earlier start still holds its files"],
  ["overview.health.telemetry.off.other", "The query log is off, for the reason {{reason}}"],
  [
    "overview.health.telemetry.full.allowance",
    'The query log in memory records nothing now: it is at "Memory for the query log"',
  ],
  [
    "overview.health.telemetry.full.mount",
    "The query log in memory records nothing now: its tmpfs has too little free room",
  ],
  ["overview.health.telemetry.full.sqlite", "The query log in memory records nothing now: SQLite found its tmpfs full"],
  ["overview.health.telemetry.full.checkpoint", "The query log in memory records nothing now: a checkpoint failed"],
  ["overview.health.telemetry.full.log_room", "The query log has no room now"],
  ["overview.health.telemetry.full.other", "The query log in memory records nothing now, for the reason {{reason}}"],
  [
    "overview.health.telemetry.unmeasured",
    "The query log in memory records nothing now: its room could not be measured",
  ],
  ["overview.health.telemetry.writesStopped", "The query log records nothing until a restart of the server"],
  ["overview.health.telemetry.damaged_one", "{{count, number}} file of the query log is damaged"],
  ["overview.health.telemetry.damaged", "{{count, number}} files of the query log are damaged"],
  ["overview.health.telemetry.countsWait", "The hourly counts wait for a write, so the query log drops each question"],
  ["overview.health.telemetry.countsStopped", "The hourly counts take no new hour in this run of the server"],
  ["overview.health.telemetry.countsFrom", "The hourly counts in memory start at {{month}}"],
  ["overview.health.telemetry.clearWaits", "A clear in the query log waits"],
  ["overview.health.telemetry.clearStopped", "A clear in the query log stopped until a restart of the server"],
  ["overview.health.telemetry.clearRestarts_one", "A clear in the query log started again {{count, number}} time"],
  ["overview.health.telemetry.clearRestarts", "A clear in the query log started again {{count, number}} times"],
  ["overview.health.telemetry.emptied.room", "The query log in memory started empty: its upgrade did not fit the room"],
  [
    "overview.health.telemetry.emptied.marker_unread",
    "The query log in memory started empty: a reset that a stop left does not read",
  ],
  ["overview.health.telemetry.emptied.other", "The query log in memory started empty, for the reason {{reason}}"],
  ["overview.health.telemetry.oldCopy.left", "An old copy of the query log stays at its old place"],
  ["overview.health.telemetry.oldCopy.unknown", "The server cannot know where an old copy of the query log is"],
  ["overview.health.telemetry.oldCopy.unread", "The old place of the query log does not read"],
  ["overview.health.telemetry.oldCopy.other", "An old copy of the query log is in the state {{state}}"],
  ["overview.health.telemetry.restart.disk", "The query log moves to the disk at the next restart of the server"],
  ["overview.health.telemetry.restart.memory", "The query log moves to memory at the next restart of the server"],
  [
    "overview.health.telemetry.restart.other",
    "The query log moves to the place {{storage}} at the next restart of the server",
  ],
  [
    "overview.health.telemetry.restart.room",
    "The query log in memory takes {{mib}} MiB, not {{now}} MiB, at the next restart of the server",
  ],
  [
    "overview.health.device.gone",
    'The device of the listener {{listener}} in "$t(settingsFields.node.{{setting}}.label, {"defaultValue": "{{setting}}"})" is gone. Sockets that take no query: {{sockets}} of {{total}}',
  ],
  [
    "overview.health.device.made_again",
    'The device of the listener {{listener}} in "$t(settingsFields.node.{{setting}}.label, {"defaultValue": "{{setting}}"})" was made again. Sockets that take no query: {{sockets}} of {{total}}',
  ],
  [
    "overview.health.device.renamed",
    'The device of the listener {{listener}} in "$t(settingsFields.node.{{setting}}.label, {"defaultValue": "{{setting}}"})" is named {{name}} now. Sockets on it: {{sockets}} of {{total}}',
  ],
  [
    "overview.health.device.other",
    'The listener {{listener}} in "$t(settingsFields.node.{{setting}}.label, {"defaultValue": "{{setting}}"})" is in the state {{state}}. Sockets in that state: {{sockets}} of {{total}}',
  ],
  [
    "overview.health.help.telemetry.off.linux",
    'No query and no statistic is recorded, and DNS answers. "Where the query log lives" asks for memory, which works on Linux alone. Set it to "disk", then restart the server.',
  ],
  [
    "overview.health.help.telemetry.off.memory",
    'No query and no statistic is recorded, and DNS answers. A query log in memory lives on a tmpfs, a file system in memory, at the runtime root of the server, such as /run/tadoru. The tmpfs needs a size, and its free room must hold "Memory for the query log". Give the runtime root such a tmpfs, such as the shared /run of the machine or one of its own, or set "Where the query log lives" to "disk". Then restart the server.',
  ],
  [
    "overview.health.help.telemetry.off.roots",
    'No query and no statistic is recorded, and DNS answers. A query log in memory lives at the runtime root of the server, such as /run/tadoru, apart from the state root, the directory where the server keeps its data. Only the account of the server may change the directories on the way to it. The gray words above say which directory is wrong. Fix it, or set "Where the query log lives" to "disk", then restart the server.',
  ],
  [
    "overview.health.help.telemetry.off.unfit",
    'No query and no statistic is recorded, and DNS answers. The data of a query log in memory takes three quarters of its room, and the hourly counts of "Keep the hourly counts for" must fit a quarter of that. They do not. Lower "Keep the hourly counts for", or raise "Memory for the query log", then restart the server.',
  ],
  [
    "overview.health.help.telemetry.off.unfitDays",
    'No query and no statistic is recorded, and DNS answers. "Keep the hourly counts for" asks for {{days}} days of hourly counts, and the memory of the query log holds {{fit}}. Lower it to {{fit}} days, or raise "Memory for the query log" to {{mib}} MiB, then restart the server.',
  ],
  [
    "overview.health.help.telemetry.off.place",
    'No query and no statistic is recorded, and DNS answers. The server records where the query log is in telemetry.place, a file in its state root, the directory where it keeps its data. The gray words above say what went wrong. The troubleshooting page of the server manual says what to do under "The place file of the query log".',
  ],
  [
    "overview.health.help.telemetry.off.store",
    "No query and no statistic is recorded, and DNS answers. The store of the query log did not open, or its writer stopped. The gray words above say why, such as a full disk or too little memory. Read the log of the server, fix the cause, then restart the server.",
  ],
  [
    "overview.health.help.telemetry.off.least",
    'No query and no statistic is recorded, and DNS answers. A query log in memory needs "Memory for the query log" of 128 MiB at least, and this node runs with less. Raise it to 128 MiB or more, or set "Where the query log lives" to "disk". Then restart the server.',
  ],
  [
    "overview.health.help.telemetry.off.other",
    "A newer server gives a reason that this console does not know. The gray words above and the log of the server say why.",
  ],
  [
    "overview.health.help.telemetry.full.allowance",
    'The store of the query log, with the recent writes that it has not folded in yet, would pass "Memory for the query log". So the query log in memory drops each new row and counts it. DNS answers. It records again by itself once a checkpoint, the step that folds the recent writes into the store, gives the room back. Where it stays, lower "Room for the query log", or raise "Memory for the query log" and restart the server.',
  ],
  [
    "overview.health.help.telemetry.full.mount",
    'The tmpfs, the file system in memory at the runtime root, has less free room than the next write needs. Another program can fill the same tmpfs, such as the shared /run. So the query log in memory drops each new row and counts it. DNS answers. It records again by itself once there is room. Where it stays, give the tmpfs more room than "Memory for the query log", or lower "Room for the query log".',
  ],
  [
    "overview.health.help.telemetry.full.sqlite",
    'SQLite, the database of the query log, found its tmpfs full. So the query log in memory drops each new row and counts it. DNS answers. It records again by itself once a checkpoint, the step that folds the recent writes into the store, gives the room back. Where it stays, give the tmpfs more room than "Memory for the query log", or lower "Room for the query log".',
  ],
  [
    "overview.health.help.telemetry.full.checkpoint",
    "A checkpoint, the step that folds the recent writes into the store, failed while a reader held the query log, so the recent writes keep their room. So the query log in memory drops each new row and counts it. DNS answers. It records again by itself once a checkpoint works. Where it stays, read the log of the server, or restart the server.",
  ],
  [
    "overview.health.help.telemetry.full.log_room",
    'The query log keeps to its room: "Room for the query log" on the disk. In memory, it keeps to half of "Memory for the query log", or to "Room for the query log" where that is smaller. At that room, the server deletes the oldest rows. Where no row can go yet, or the disk is full, the query log drops each new question and counts it. DNS answers. The gray words above say what waits. It records again by itself once there is room. Where it stays, free space on the disk of the query log, or give it more room, then restart the server. The troubleshooting page of the server manual says more under "The query log has no room".',
  ],
  [
    "overview.health.help.telemetry.full.other",
    "A newer server gives a reason that this console does not know. The gray words above say what the store measured.",
  ],
  [
    "overview.health.help.telemetry.unmeasured",
    "The server measures the free room of the tmpfs, the file system in memory at the runtime root, before it writes, and the call {{call}} failed. So the query log in memory drops each new row and counts it. DNS answers. The gray words above give the error. It records again by itself once a measure works. Where it stays, read the log of the server, or restart the server.",
  ],
  [
    "overview.health.help.telemetry.writesStopped",
    'A step of the query log failed, and a new try does not fix it. So the query log takes no new row until a restart, and counts each question that it drops. A clear in the query log clears nothing until then. DNS answers. The gray words above name the step and its error, such as a full or failing disk. Fix that, then restart the server. The troubleshooting page of the server manual says more under "The query log writes nothing more until a restart".',
  ],
  [
    "overview.health.help.telemetry.damaged",
    'A part of these files does not read. The query log page and the statistics pass over it, so its rows are missing. The rest of the query log goes on, and DNS answers. The gray words above name each file, in the directory telemetry of the query log. You do not have to do anything. A start of the server moves a file in which nothing reads to set-aside. The troubleshooting page of the server manual says more under "A file of the query log is damaged".',
  ],
  [
    "overview.health.help.telemetry.damagedMore",
    'A part of these files does not read. The query log page and the statistics pass over it, so its rows are missing. The rest of the query log goes on, and DNS answers. The gray words above name the files of the first 64 damaged parts, and the server found more. You do not have to do anything. A start of the server moves a file in which nothing reads to set-aside. The troubleshooting page of the server manual says more under "A file of the query log is damaged".',
  ],
  [
    "overview.health.help.telemetry.countsWait",
    'A write of the hourly counts failed, such as for want of room, and waits for a new try. Until it works, the query log drops each new question and counts it. DNS answers. The gray words above say why. Fix what they name, such as free space on the disk of the query log. The troubleshooting page of the server manual says more under "The query log has no room".',
  ],
  [
    "overview.health.help.telemetry.countsStopped",
    "The hourly counts take no new hour in this run of the server. For example, a file of the counts comes from a later version of the server, after a return to an older version. The query log still records each question, and a version that reads the file counts them at its next start. DNS answers. The gray words above say why. Run the version of the server that wrote the file. A clear in the query log also deletes such a file, and the counts start again.",
  ],
  [
    "overview.health.help.telemetry.countsFrom",
    'A query log in memory keeps its hourly counts in half of "Memory for the query log". A new count did not fit, so the server deleted the counts of the oldest months. The overview shows no count before {{month}}. DNS answers. Raise "Memory for the query log", or lower "Keep the hourly counts for", then restart the server.',
  ],
  [
    "overview.health.help.telemetry.clearWaits",
    'A clear in the query log, from "Clear names" or "Clear devices", waits, such as for room. It goes on by itself. Until it ends, the query log page and the statistics answer that the server still clears the rows. DNS answers. The gray words above say why it waits.',
  ],
  [
    "overview.health.help.telemetry.clearStopped",
    'A step of a clear in the query log failed again and again, so the clear stopped for this run of the server. Until a restart, the query log page and the statistics answer that the server still clears the rows. DNS answers. The gray words above name the step and its error. Fix that, such as the disk, then restart the server. The next start goes on with the clear. The troubleshooting page of the server manual says more under "A redaction does not end".',
  ],
  [
    "overview.health.help.telemetry.clearRestarts",
    'More than 3 starts of the server went on with a clear in the query log from its first step, so the clear does not end. Each start can cost a part of the query log. DNS answers. Read the log of the server for the step that fails, fix it, then restart the server. The troubleshooting page of the server manual says more under "A redaction does not end".',
  ],
  [
    "overview.health.help.telemetry.emptied.room",
    'The new version of the server upgrades the store of the query log, and the upgrade needed more room than "Memory for the query log" gives. So the rows and the statistics of before are gone, and new ones are recorded from now on. DNS answers. To keep the rows at the next upgrade, raise "Memory for the query log", or lower "Keep the query log for" or "Room for the query log", before you upgrade.',
  ],
  [
    "overview.health.help.telemetry.emptied.marker_unread",
    "A stop came while a start emptied the store of the query log, and the mark that it left does not read. So this start finished the reset, and the rows and the statistics of before are gone. New ones are recorded from now on. You do not have to do anything.",
  ],
  [
    "overview.health.help.telemetry.emptied.other",
    "A newer server gives a reason that this console does not know. The gray words above and the log of the server say why.",
  ],
  [
    "overview.health.help.telemetry.oldCopy.left",
    'A change of "Where the query log lives" left the query log and the statistics of before in the directory in gray above. The server does not use that copy and never deletes it, and it takes room until you do. Check that the directory is the one that this server left. Then delete the files that the log of the server names, and nothing else, while no tadoru backup runs. The troubleshooting page of the server manual says more under "The place file of the query log".',
  ],
  [
    "overview.health.help.telemetry.oldCopy.unknown",
    'The server records where the query log is in telemetry.place, a file in its state root, the directory where it keeps its data. This start cannot tell whether an older copy is somewhere, so it deletes nothing. The query log still works. The gray words above say why. Where they say that telemetry.place is damaged or does not read, stop the server, delete telemetry.place, and start it again. Where they name the device and the inode of the state root, the file is not damaged, so do not delete it. Fix what they name, such as the owner or the mode of the state root or of a directory above it, then restart the server. The troubleshooting page of the server manual says more under "The place file of the query log".',
  ],
  [
    "overview.health.help.telemetry.oldCopy.unread",
    'The server cannot read the old place of the query log, so it cannot tell whether the old copy is still there, and keeps the record of it. The query log still works. The gray words above say why, such as a runtime root that is missing or was made again. Fix what they name. The troubleshooting page of the server manual says more under "The place file of the query log".',
  ],
  [
    "overview.health.help.telemetry.oldCopy.other",
    "A newer server gives a state that this console does not know. The log of the server names the old place.",
  ],
  [
    "overview.health.help.telemetry.restart",
    'A change of "Where the query log lives" or of "Memory for the query log" waits for a restart. Until then, the query log and the statistics stay where they started, and DNS answers as before. After a change of place, the copy at the old place stays until you delete it, and this icon names it.',
  ],
  [
    "overview.health.help.device.gone",
    "A listener with a device, such as 192.0.2.1:53@wg0, answers only the queries that arrive on that device. The device that these sockets, the doors of the listener, were bound to is gone, and no device has its name. So they take no query. For example, wg-quick down removed it, or it moved to another network namespace. Restart the server once the device is back. A save of the settings does not bind the listener again.",
  ],
  [
    "overview.health.help.device.made_again",
    "A listener with a device, such as 192.0.2.1:53@wg0, answers only the queries that arrive on that device. The device was deleted and made again under its name, such as by wg-quick down and wg-quick up. To the kernel, that is a new device, so these sockets, the doors of the listener, still hold the old one and take no query. Restart the server to bind them to the new device.",
  ],
  [
    "overview.health.help.device.renamed",
    "A listener with a device, such as 192.0.2.1:53@wg0, answers only the queries that arrive on that device. The device of these sockets, the doors of the listener, has another name now, and they still take its queries. A restart binds the entry to the device of its name, so the restart fails until a device has that name. Give the device its old name back, or change the entry to the new name, then restart the server.",
  ],
  [
    "overview.health.help.device.other",
    "A newer server gives a state that this console does not know. The log of the server names the listener and its sockets.",
  ],
  [
    "overview.health.help.device.restart",
    "A listener with a device answers only the queries that arrive on that device, and these sockets, the doors of the listener, do not hold the device of its name. The saved settings name another device for this address, so a restart binds {{entry}} in its place. Restart the server once that device is in place.",
  ],
]
