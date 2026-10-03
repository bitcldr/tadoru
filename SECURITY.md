# Security Policy

Ariadne is a DNS and DHCP server for a home network. It is in development, and it has no release
yet. Report a vulnerability in private, through GitHub, and not in a public issue.

## Supported versions

Ariadne has no release. Only the `main` branch gets fixes.

| Version          | Supported |
| ---------------- | --------- |
| `main`           | Yes       |
| Any other commit | No        |

When the first release comes, this table will name the releases that get fixes.

## How to report a vulnerability

1. Open the **Security** tab of the repository, and select **Report a vulnerability**.
2. Describe the problem, the commit you tested, and the configuration you used.
3. Add the smallest input that shows the problem, such as a DNS message in hex, a request to the
   API, or a configuration file.

Do not open a public issue, a pull request, or a discussion for a vulnerability. A public report
shows the problem to everybody before a fix exists.

One maintainer reads the reports in their own time. There is no fixed response time. You get an
answer that says whether the report is accepted. An accepted report gets a fix on `main` and a
GitHub security advisory, with credit to you if you want it.

## What is in scope

These parts read input from a network or from a person, so a fault in them is a vulnerability:

- The DNS wire format: the parse and the write of messages, names and records.
- The listeners: UDP, TCP, DNS over TLS, DNS over HTTPS and DNS over QUIC.
- The resolver: the forwarder, the recursive walk, the cache, and DNSSEC validation.
- The upstream clients over TLS, HTTPS and QUIC.
- The management API: accounts, passwords, sessions and tokens.
- The blocklists, the zone files and the configuration files that the server reads.
- The DHCP server, when it lands.

Examples of a vulnerability:

- A crash, a hang, or memory that grows without a limit, caused by one message or one request.
- An answer that the server accepts from a party that is not the upstream it asked (cache
  poisoning).
- A DNSSEC answer that validates when it must not.
- An API call that works without the role it needs.
- A secret that the server writes where it must not, such as in a log or a backup.

## What is out of scope

- A flood of traffic that needs more bandwidth or more machines than the server has.
- A fault in a dependency, such as rustls, ring, quinn or hyper. Report it to that project. If
  Ariadne uses the dependency in a way that makes the fault worse, report that here.
- A configuration that an operator chose and that the documentation warns against.
