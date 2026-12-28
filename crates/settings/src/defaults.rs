//! The commented default files written on a first boot.
//!
//! The model is `kitty.conf`: every setting appears, commented out, at its
//! default, with prose above it saying what it does and what values it takes.
//! Somebody who opens the file learns the whole of what there is to set without
//! going anywhere else, and somebody who greps for lines that are not comments
//! sees exactly what they changed.
//!
//! Five conventions, and they are conventions rather than preferences:
//!
//! - Prose is `#:`, settings are `#`. One character tells them apart, which a
//!   tool that strips the documentation needs and so does a person.
//! - Every setting is commented out, at its default, so a fresh file sets
//!   nothing and an upgrade's improved default reaches whoever did not override
//!   it.
//! - Sections fold, with `#: Name {{{` and `#: }}}`.
//! - Every setting states its range and its unit in words.
//! - A setting with no default of its own, and meaning only paired with
//!   another, appears in prose instead: a source's `url`, and `block_v4`
//!   beside `block_v6`. `mode = "address"` set beside them would conflict
//!   with the shipped `mode = "zero"`, so the prose carries a working
//!   combination, checked by its own test rather than by the one that
//!   uncomments every line at once.
//!
//! The text here is the source of the documentation, not a serialization of a
//! struct: a serialized struct loses the comments, and the comments are the
//! reason to open the file.

/// A config file this server writes on a first boot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConfigFile {
    Node,
    Server,
    Blocking,
    Clients,
    SignIn,
}

impl ConfigFile {
    /// Every file a first boot writes, in the order they are written.
    pub const ALL: &'static [Self] = &[
        Self::Node,
        Self::Server,
        Self::Blocking,
        Self::Clients,
        Self::SignIn,
    ];

    /// The name inside the config root.
    pub fn name(self) -> &'static str {
        match self {
            Self::Node => "node.toml",
            Self::Server => "server.toml",
            Self::Blocking => "blocking.toml",
            Self::Clients => "clients.toml",
            Self::SignIn => "sign-in.toml",
        }
    }

    /// Whether this file's contents are settings whose names this build knows.
    ///
    /// Each one but `clients.toml` is, though `blocking.toml` holds mostly entries an operator names. It gained
    /// two settings with the expiry rule (`refresh_hours` and `min_refresh_minutes`), so a
    /// version of this that answered `false` for it left both undocumented in the shipped file.
    /// Found by review. `clients.toml` holds entries only, and the zone files will as well:
    /// there is no setting to comment out, so the prose documents the shape of one entry
    /// instead. The tests below need to know which kind a file is, or they demand a documented
    /// default for a setting that does not exist.
    pub const fn names_its_settings(self) -> bool {
        match self {
            Self::Node | Self::Server | Self::Blocking | Self::SignIn => true,
            Self::Clients => false,
        }
    }

    /// The documented default content.
    pub fn default_text(self) -> &'static str {
        match self {
            Self::Node => NODE,
            Self::Server => SERVER,
            Self::Blocking => BLOCKING,
            Self::Clients => CLIENTS,
            Self::SignIn => SIGN_IN,
        }
    }
}

const NODE: &str = r#"#: node.toml - what this machine does.
#:
#: Node-local. Nothing here travels to another server in a cluster, because
#: every setting in this file is about this machine's own network.

#: Name {{{

#: The name of this node, as a person reads it: a label for the console and
#: for a list of nodes. It is not an identity, so a rename changes this alone.
#: 1 to 63 characters, of ASCII letters, digits, a hyphen, an underscore and a
#: dot, such as dns1 or dns1.example.net. None by default, so this file has no
#: line for it, and the console shows the host name of the machine. A first
#: change through the API writes the key under this paragraph. To set it by
#: hand, add a line like this one:
#:
#:     name = "dns1"

#: }}}

#: Listening {{{

#: The addresses to answer DNS on, each with its port. Both UDP and TCP are
#: served on every one of them, because a client that gets a truncated answer
#: over UDP asks again over TCP and expects the same server to be there.
#:
#: Port 53 needs privilege that a development run does not have, which is why
#: the default is 5300. A packaged installation binds 53.
#:
#: A wildcard address is refused. Answering from an address the query did not
#: arrive on makes a client discard the reply, and a machine with more than one
#: address will do exactly that.

# listen = ["127.0.0.1:5300"]

#: Where to answer DNS over TLS, on TCP for every entry. An address with a port
#: after it, or without one to use 853. A phone set to use this server as its
#: Private DNS speaks this, and nothing else.
#:
#: The rules of listen apply here too. Port 53 is refused, because that port
#: carries plain DNS. An address and port that listen also names is refused,
#: because one TCP port is plain or encrypted, not both.
#:
#: Empty by default. An address here needs a certificate, in two settings that
#: have no default and so are not written below. tls_certificate_file is the
#: certificate chain as a PEM file, the leaf first, and tls_private_key_file is
#: the key of that leaf as a PEM file. Both take an absolute path, and one
#: without the other is refused. For example:
#:
#:     tls_certificate_file = "/etc/letsencrypt/live/dns.example.net/fullchain.pem"
#:     tls_private_key_file = "/etc/letsencrypt/live/dns.example.net/privkey.pem"
#:
#: The server reads both files where they are. Keep them outside the config
#: root and the state root. A key file in the config root goes into each
#: revision and into each archive of a backup, and no passphrase encrypts it
#: there.
#:
#: In place of the two files, tls_pkcs12_file can name one PKCS #12 file that
#: holds the chain and its key, such as a file that Windows or a router exports.
#: Keep it outside the config root and the state root. A PKCS #12 file that is
#: in the config root at the first start goes into the revisions and into each
#: archive of a backup, and the passphrase of the backup does not encrypt it
#: there.
#: It has no default either, and it cannot go with the two files. Its password is
#: a secret of the node, which the API sets and this file never holds. Set the
#: password first, then name the file. For example:
#:
#:     tls_pkcs12_file = "/etc/tadoru-tls/server.p12"

# tls_listen = []

#: On a node with no other source of a certificate, such as one on a private
#: network with no name in public DNS, the server can make a certificate of its
#: own and keep it under the state root. It names tls_server_name, localhost and
#: the addresses of the encrypted listeners and of the doors, and is made again
#: with the same key before it ends. A browser warns at the first visit: compare
#: the fingerprint that tadoru health gives. It cannot go with the files above
#: or with acme_names below.

# tls_self_signed = false

#: The names on a certificate that the server gets and renews by itself from
#: an ACME authority, such as Let's Encrypt, in place of the two files above.
#: A host name per entry, up to 100. An IP address and a name written twice
#: are refused, and so is a wildcard such as *.example.net, unless
#: acme_challenge = "dns-01". Empty by default, which turns ACME off.
#:
#: A name here cannot go with tls_certificate_file or tls_pkcs12_file, because
#: one certificate serves every name. It needs an encrypted listener above or below, and
#: acme_terms_agreed = true. Try acme_directory = "letsencrypt-staging" first:
#: its limits are higher, and a phone does not trust what it issues.

# acme_names = []

#: The ACME authority: "letsencrypt", "letsencrypt-staging", or the https://
#: URL of a directory, such as one of step-ca on your own network.

# acme_directory = "letsencrypt"

#: Whether you read the terms of the authority and agree to them. Only you can
#: agree, so the server orders nothing until this is true.

# acme_terms_agreed = false

#: Optional mailto: addresses for the account at the authority.

# acme_contact = []

#: How the authority checks that the names are yours. "http-01" asks on port 80
#: of acme_http_listen. "tls-alpn-01" asks on port 443 over TLS, which
#: tls_listen or https_listen answers. "dns-01" asks for a TXT record in a zone
#: of this server, which the server writes and removes.

# acme_challenge = "http-01"

#: Where to answer the http-01 challenge, on TCP for every entry. An address
#: with a port after it, or without one to use 80. The rules of tls_listen
#: apply, and an address and port another listener names is refused. One of
#: http_listen can be here too, and then answers both.

# acme_http_listen = []

#: The addresses that the wait of dns-01 does not ask, up to 16, such as the
#: public address of a router with no NAT loopback. Before it tells the
#: authority, the server asks each name server of the zone for the record, and
#: such a router drops a query from inside to its own public address. IP
#: addresses with no port, and only with acme_challenge = "dns-01".

# acme_dns01_skip = []

#: Where to answer DNS over HTTPS, on TCP for every entry, with the certificate
#: above. An address with a port after it, or without one to use 443. Browsers
#: and the Apple platforms ask for a URL, https://<host><http_path>, rather than
#: a host name on port 853. The rules of listen apply, and an address and port
#: that another listener names is refused. Empty by default, and an address here
#: needs the two certificate files.

# https_listen = []

#: Where to answer plain HTTP from a reverse proxy, such as Caddy or nginx, that
#: holds the TLS session with the client. An address with a port after it, or
#: without one to use 8053. It answers only the proxies in http_trust, and 403
#: to anybody else. An address that acme_http_listen names too answers the
#: http-01 challenge to anybody as well. Empty by default.

# http_listen = []

#: Whether to answer plain HTTP from a reverse proxy on doh.sock, a Unix socket
#: in the runtime directory. The file mode of the socket decides who connects,
#: so add the proxy's user to the group of the server.

# http_socket = false

#: The URL path of every HTTP listener. It starts with / and holds no ?, # or
#: space, and is not under /.well-known/acme-challenge/.

# http_path = "/dns-query"

#: The reverse proxies whose client header this server believes. An address or
#: a subnet per entry, and an entry that starts with ! denies its range inside a
#: wider entry. Up to 64 entries, deny entries counted. Empty by default, and
#: a list whose allow entries hold every public IPv4 address or all of
#: 2000::/4, such as 0.0.0.0/0, is refused.

# http_trust = []

#: The header a trusted proxy names the client in. The server reads the last
#: address of the last such header, which is the one the proxy wrote.

# http_client_header = "X-Forwarded-For"

#: Whether a browser that opens the path of DNS over HTTPS gets a page that
#: says how to use the address, rather than an error.

# http_help_page = true

#: Where to answer DNS over QUIC, on UDP for every entry, with the certificate
#: above. An address with a port after it, or without one to use 853. QUIC
#: carries each query on its own stream, so one lost packet delays one answer
#: alone. The rules of listen apply, and port 53 is refused. An address and port
#: that listen also names is refused, because listen holds UDP on it. The same
#: address and port in tls_listen is allowed, because that one is TCP. Empty by
#: default, and an address here needs the two certificate files.

# quic_listen = []

#: Where to answer DNS over HTTPS on HTTP/3, on UDP for every entry, with the
#: certificate above. An address with a port after it, or without one to use
#: 443. An address and port that listen or quic_listen names is refused, and
#: the same one in https_listen is allowed. Empty by default, and an address
#: here needs the two certificate files.

# http3_listen = []

#: The idle timeout every QUIC listener announces, in seconds. A connection with
#: no traffic for this long closes, or sooner where the client asks for less. A
#: phone that reconnects too often wants a longer one. 5 to 300.

# quic_idle_timeout_seconds = 30

#: How many queries or requests one QUIC connection can have open at once. A
#: client that wants more waits for one to finish. 1 to 1000.

# quic_max_streams = 100

#: How many connection attempts wait for a QUIC listener to take them. Past it,
#: a new attempt is dropped with no answer, and the client sends it again. 16
#: to 4096.

# quic_backlog = 256

#: How long a plain TCP connection can wait for a query, in seconds, before its
#: first one too. DNS over TLS keeps its own idle wait of 30 seconds. 1 to 300.

# tcp_idle_timeout_seconds = 10

#: How long the rest of a message over TCP or TLS can take once its length
#: arrived, in seconds. It closes a client that sends one octet a second to hold
#: a place, and a long value lets one client hold a place for longer. 1 to 60.

# tcp_read_timeout_seconds = 10

#: How long one answer over TCP or TLS can take to reach the client, in
#: seconds. A client that stops reading is closed after it. 1 to 60.

# tcp_write_timeout_seconds = 10

#: How many connections wait for the accept of each TCP listener of DNS: plain
#: TCP, DNS over TLS, DNS over HTTPS and http_listen. Past it the kernel drops a
#: new handshake, and the client tries again. The kernel cuts it at
#: net.core.somaxconn with no word. 16 to 4096.

# tcp_backlog = 128

#: The receive and the send buffer of each UDP socket of a DNS listener, in KiB:
#: each worker of listen, and the sockets of quic_listen and http3_listen. A
#: burst larger than the receive buffer is dropped by the kernel, and
#: dns_udp_kernel_drops_total counts it. The kernel caps them at
#: net.core.rmem_max and net.core.wmem_max, and the server writes a warning
#: where it gave less. 64 to 65536. None by default, so the settings are not
#: written below, and each socket keeps the default of the kernel. For example:
#:
#:     udp_receive_buffer_kib = 4096
#:     udp_send_buffer_kib = 1024

#: The host name that a client reaches the encrypted listeners of this node by.
#: A client that asks plain DNS for _dns.resolver.arpa gets the encrypted
#: endpoints of this node, with this name, and can move to them.
#:
#: A host name of two labels or more, with no final dot, such as
#: dns.example.net. An IP address, a wildcard, and resolver.arpa or a name under
#: it are refused. A name here needs an address in tls_listen, https_listen,
#: quic_listen, http3_listen, console_listen or api_listen. A node with none in
#: the first four names no endpoint, whatever the name. None by default, so the
#: setting is not written below, and the node names no endpoint. For example:
#:
#:     tls_server_name = "dns.example.net"

#: Whether this node answers _dns.resolver.arpa with its encrypted endpoints,
#: where tls_server_name names a host. Turn it off to keep every client on the
#: transport it chose.

# advertise_encrypted = true

#: Which clients this server resolves for. An address or a subnet per entry, and
#: a query from anywhere else is answered REFUSED with the RA bit clear.
#:
#: The default is loopback and the private ranges, so a box plugged in behind a
#: router answers the house and nothing beyond it. A resolver that answers the
#: internet is found and used to amplify an attack within hours.
#:
#: A name this server holds a zone for is answered whatever this list says,
#: because that answer is data on this machine rather than work done for a
#: stranger. A cached answer is not: it is the same work with the cost already
#: paid, so it needs the list.
#:
#: These ranges are not every address a home network uses. A house with a routed
#: IPv6 prefix from its provider has global addresses on the inside, and no
#: default can guess the prefix. Add your own /56 or /64 to this list.
#:
#: An entry that starts with ! denies its range inside a wider entry, so
#: ["10.0.0.0/8", "!10.1.0.0/16"] leaves out one subnet. For each client, the
#: entry with the longest prefix that holds it decides.
#:
#: Up to 64 entries, deny entries counted. An empty list resolves for nobody,
#: which is a server that answers its own zones alone.

# allow_recursion = [
#   "127.0.0.0/8",
#   "::1",
#   "10.0.0.0/8",
#   "172.16.0.0/12",
#   "192.168.0.0/16",
#   "169.254.0.0/16",
#   "fe80::/10",
#   "fc00::/7",
# ]

#: Whether a client at an address that is not global, such as 10.0.0.5, gets
#: recursion over plain UDP at an address of listen that is global.
#:
#: Off by default. The internet routes no such address, but a machine of the
#: internet can forge one as the source of a datagram. So the server answers it
#: as a client outside allow_recursion, from its zones alone.
#:
#: Turn it on where your own clients ask a global address of this node from such
#: a source, as a VPN client can. TCP and the encrypted transports do not read
#: it, because a handshake proves the source.

# recursion_private_on_global = false

#: Which clients this server resolves for when a query arrives over TLS. It
#: replaces allow_recursion for those queries, and it reads the same entries,
#: deny entries that start with ! too.
#:
#: The default is the same as that of allow_recursion. A phone outside the house
#: arrives from an address nobody knows in advance, so it needs this list to be
#: ["0.0.0.0/0", "::/0"]. That gives any stranger who connects the resolver, the
#: blocking and the local zones. The rate limits still apply. A forged source
#: address cannot reach this list, because TLS needs the TCP handshake first.
#:
#: Up to 64 entries.

# encrypted_allow_recursion = [
#   "127.0.0.0/8",
#   "::1",
#   "10.0.0.0/8",
#   "172.16.0.0/12",
#   "192.168.0.0/16",
#   "169.254.0.0/16",
#   "fe80::/10",
#   "fc00::/7",
# ]

#: Clients no rate limit applies to, such as a monitoring box that asks every
#: name every minute. An address or a subnet per entry.
#:
#: Up to 64 entries. Empty by default.

# rate_bypass = []

#: Senders whose EDNS Client Subnet option this server honours, where
#: ecs_accept in server.toml is "trusted": a resolver in front of this one, whose
#: own clients the option names. An address or a subnet per entry.
#:
#: Up to 64 entries. Empty by default.

# ecs_trust = []

#: Load balancers that put a PROXY protocol header in front of what they relay,
#: to name the client behind them. A source in the list must send the header on
#: every DNS listener, and a source outside it never has one read. So a listed
#: address cannot ask plain DNS. An address or a subnet per entry. Entries that
#: together hold every public IPv4 address or all of 2000::/4, such as
#: 0.0.0.0/0, are refused.
#:
#: Up to 64 entries. Empty by default.

# proxy_protocol_from = []

#: Where the metrics endpoint listens, or empty to turn it off.
#:
#: On the loopback address by default: these numbers describe the inside of the
#: server and belong to whoever runs it.

# metrics_listen = "127.0.0.1:9153"

#: Where to serve the web console and the management API on one origin, over
#: TLS. An address with a port after it, or without one to use 5343. The rules
#: of listen apply, and an address and port of another TCP listener is refused.
#: Empty by default, and an address here needs the two certificate files or
#: acme_names.
#:
#: The socket in the runtime directory is always served, and it is how the
#: command-line interface reaches this server. A binary built without the
#: console refuses an address here.

# console_listen = []

#: Whether each address of console_listen also answers HTTP/3, on the UDP port
#: of the same address and port. The rules and the certificate are those of the
#: door over TCP, with no 0-RTT. Open the UDP port in the firewall too. The UDP
#: port of a door is its own either way: no DNS listener can take it.

# console_http3 = false

#: The address that people open the console at, such as https://dns1.lan:5343. A
#: login at a provider of sign-in.toml sends the browser back there. Write the
#: scheme, the host in lower case and the port alone, with no / at the end and
#: no :443. It has no default, so this file has no line for it. An admin who
#: confirmed it a short time ago alone changes it, or somebody who writes this
#: file. To set it, add a line like this one:
#:
#:     console_url = "https://dns1.lan:5343"

#: Where to serve the management API alone, over TLS, for a script on another
#: host. An address with a port after it, or without one to use 8453. The rules
#: of console_listen apply. Empty by default.

# api_listen = []

#: The reverse proxies whose client header console_listen and api_listen
#: believe. An address or a subnet per entry, and an entry that starts with !
#: denies its range inside a wider entry. Up to 16 entries, deny entries
#: counted. Empty by default, and a list whose allow entries hold every public
#: IPv4 address or all of 2000::/4, such as 0.0.0.0/0, is refused.

# api_trust = []

#: The header a proxy of api_trust names the client in.

# api_client_header = "X-Forwarded-For"

#: }}}

#: Workers {{{

#: How many UDP workers to run, each with its own socket. Zero means one per
#: core, which is what a server should use. An address that starts serving with
#: this revision gets this count; an address already served keeps its count
#: until a restart.
#:
#: Between 0 and 256.

# udp_workers = 0

#: Source ports no query goes out from, such as a port a VPN on this machine
#: uses. A number for one port, or a string such as "8000-8100" for a range.
#: Empty means the operating system picks every port. A list that leaves fewer
#: than 4096 of the ports from 1024 up is refused.

# exclude_ports = []

#: The addresses of this machine that queries go out from. Each query uses one,
#: chosen at random among those of the destination's family. A family with no
#: entry is left to the operating system. Empty means the operating system
#: picks, which is right on a machine with one address of each family. An
#: address this machine does not hold is refused where the revision becomes
#: active.

# outbound_addresses = []

#: The proxy that the requests of this server for itself go through, those that
#: outbound_proxy_for names: the downloads of the lists, the requests of ACME,
#: the update check, the forwarders, and the requests to the sign-in provider.
#: http:// or socks5://, then an IP address and its port, such as
#: "socks5://127.0.0.1:9050" for the SOCKS port of Tor. A name is refused, and
#: so is a user part: the user goes in outbound_proxy_user, and its password in
#: the node secret outbound_proxy_password. Empty means every request connects
#: direct.
#:
#: A request through the proxy never falls back to a direct connection. The
#: forwarders go through it only where outbound_proxy_for names them.
#:
#: outbound_proxy_user names the user of the proxy, where it asks for one: 1 to
#: 255 bytes, and through an HTTP proxy no colon and no control character. It
#: has no default. Both kinds of proxy send the user and the password with no
#: encryption on the network to the proxy. For example:
#:
#:     outbound_proxy_user = "dns"

# outbound_proxy = ""

#: Which requests go through the proxy: any of "blocklists", "acme", "updates",
#: "forwarders" and "sign-in", each once. The forwarders are left out by
#: default, because many proxies tunnel to port 443 alone. The requests to the
#: sign-in provider are left out too, because the provider often runs in the
#: same network. An empty list beside a proxy is refused.

# outbound_proxy_for = ["blocklists", "acme", "updates"]

#: The hosts and networks that go direct rather than through the proxy: a host
#: suffix such as "lan", which holds lan and every name under it, an address, or
#: a subnet such as "10.0.0.0/8". A name is never looked up to test it against a
#: subnet. A suffix with a leading dot or under onion is refused.
#:
#: Up to 64 entries.

# outbound_proxy_bypass = []

#: Whether the server asks the list of releases of the project on GitHub, about
#: once a day, for a newer release than the one that runs. It names one in
#: GET /api/info, and never downloads or installs it. Off by
#: default, and then it asks nothing. The request takes the route of "updates"
#: above. GitHub learns the address of this node or of its proxy, and the version
#: of the server.

# update_check = false

#: Whether a pre-release counts as a newer release. A server that runs a
#: pre-release counts pre-releases whatever this says.

# update_prereleases = false

#: How often the answer cache is written to disk, in minutes, so a restart
#: starts with the names the house already asked for. 0 turns this off and
#: deletes the file. A longer interval writes less, which matters on an SD card.
#:
#: Between 0 and 1440 minutes.

# cache_snapshot_minutes = 15

#: The names a time client on this network asks for, each with every name below
#: it. They answer without DNSSEC validation while no time client has set the
#: clock, so a machine with no clock battery can find the time and then validate
#: everything else. Read the names from the time client's own configuration. An
#: empty list leaves every signed name failing until the clock is set.
#:
#: Up to 64 names.

# clock_grace_names = ["pool.ntp.org", "ntp.ubuntu.com", "time.cloudflare.com", "time.google.com", "time1.google.com", "time2.google.com", "time3.google.com", "time4.google.com", "time.apple.com", "time.windows.com", "time.nist.gov"]

#: How long after a start the clock counts as unconfirmed where no time client
#: has set it. A signature time that fails inside the window is read as this
#: machine's clock rather than as a broken zone. 0 trusts the clock at once. A
#: shorter window applies at once; a longer one waits for the next start.
#:
#: Between 0 and 60 minutes.

# clock_grace_minutes = 10

#: The file whose presence says a time client set the clock since this machine
#: booted. An absolute path, or an empty string where the time client writes
#: none. systemd-timesyncd writes the file below, and the manual shows a unit
#: that writes one for chrony. A file that never appears ends the window with
#: the clock trusted, which an empty string does at once.

# clock_synchronized_file = "/run/systemd/timesync/synchronized"

#: How much the server logs, for every part of it. One of "error", "warn",
#: "info", "debug" or "trace". The environment variable TADORU_LOG wins where it
#: is set, and it also takes a level for each part, such as
#: "info,resolver=debug". A new value takes effect at once.

# log_level = "info"

#: How the server writes a log line. "text" is for a person. "json" is one JSON
#: object to a line, for a log collector. The environment variable
#: TADORU_LOG_FORMAT wins where it is set. A new value takes effect at once.

# log_format = "text"

#: How many days of log files to keep in logs/ of the state root, one file for
#: each day, from 0 to 365. 0 writes no file. A new value takes effect at once,
#: and a lower one deletes the older files at once.

# log_file_days = 0

#: The most room that the log files take in all, in MiB, from 16 to 65536.

# log_file_mib = 256

#: Write the time of each log line in the time zone of this machine, with its
#: offset, in place of UTC. The day of a log file follows the same zone. A new
#: value takes effect at once. A change of the zone of the machine shows after a
#: restart.

# log_local_time = false

#: Keep the four log lines that report a fault of one resolution: an answer
#: whose alias chain is too long, an answer with two aliases of one name, an
#: answer whose alias owns other data, and a reply that changed the case of the
#: question. Off drops them, and the lines about the server itself stay. The
#: environment variable TADORU_LOG wins where it is set. A new value takes
#: effect at once.

# log_resolution_errors = true

#: }}}

#: Query log store {{{

#: Where the query log and the statistics live. "disk" keeps them in the state
#: root. "memory" keeps them in the runtime root, on a tmpfs with a size, so no
#: query is written to a disk, and a reboot empties them. Where the runtime
#: root is no such tmpfs, or has too little room, DNS answers and the query log
#: is off, with the reason in the health. A change waits for a restart, and the
#: copy at the old place stays until you delete it.

# telemetry_storage = "disk"

#: The room of a query log in memory on its tmpfs, in MiB. The hourly counts
#: take one half, and the rows the other half, or retention_mib where that is
#: less. A file that holds 16 to 127 MiB still loads, with a warning, and a
#: start in memory then turns the query log off. A change waits for a restart.
#:
#: Between 128 and 4096 MiB.

# telemetry_memory_mib = 256

#: }}}
"#;

const SERVER: &str = r#"#: server.toml - how this server resolves.
#:
#: Shared. In a cluster every node runs the same copy of this file, because
#: nothing in it is about one machine.

#: Forwarding {{{

#: Where to send a question this server cannot answer itself. Each entry is an
#: address, with a port after it or left to default to 53. Names are not
#: accepted: a name needs a resolver to become an address, which is the thing
#: this list configures.
#:
#: With more than one, the fastest is preferred and the others keep receiving a
#: small share, so an upstream that recovers is noticed. Empty means this server
#: forwards nothing and answers only from its own data.
#:
#: The list holds 8 addresses at most, counting each address in the parentheses
#: of an encrypted entry.
#:
#: An entry such as tcp://192.0.2.1 asks over TCP alone, with no datagram first,
#: for a network that blocks UDP to a forwarder. It keeps one connection open for
#: its queries, and the server shows it back with its port, tcp://192.0.2.1:53.
#: Like a plain entry, it is not encrypted.
#:
#: A wildcard address and a port of zero are refused. Neither is somewhere to
#: send a query, and a wildcard means this machine. An address this machine
#: listens on is refused as the change is applied: every name no zone holds
#: would come back here and wait for itself.

# forwarders = []

#: How a question no zone and no forward below covers is answered. forward
#: hands it to the forwarders above. recurse walks from the root down to the
#: servers that hold the name, and needs no forwarders at all.
#:
#: forward is the default, because nobody compared the checks of a walk with
#: those of another validator yet. recurse beside a forwarders list that names
#: anything is refused, because the file then says two things.

# resolution = "forward"

#: The addresses the recursive mode asks for the root's servers when it knows
#: none. One IP address per entry, and no port. Left out, the server uses the
#: list built into it, which is the one the root's operator publishes. Write
#: this only for a root of your own.
#:
#: At most 64. An empty list is refused, and so is an address that is not a
#: host on a network, such as loopback. The built-in list has no spelling
#: here, so this setting has no line to uncomment. Write it as:
#:
#:     root_hints = ["192.0.2.53", "2001:db8::53"]

#: Whether each outgoing query writes its name in a random mixture of upper and
#: lower case, and refuses a reply whose question comes back in another one.
#: Every server treats the two as one name, and each letter is a bit a forged
#: answer has to guess. A server that rewrites the case is found and asked in
#: plain case for an hour. Turn it off only to debug a middlebox.

# case_randomization = true

#: Whether an answer is checked against the DNSSEC signatures of its zone, from
#: the root's keys down. A name whose chain of signatures is broken answers
#: SERVFAIL rather than with data somebody else wrote. Turn it off to rule
#: validation out while debugging a name.

# dnssec_validation = true

#: What a zone signed with SHA-1, DNSSEC algorithms 5 and 7, proves. "insecure"
#: treats the two as unsupported, as RFC 9905 says, so such a zone answers
#: without the AD bit. "validate" checks them as the other algorithms are
#: checked. A change empties the cache.

# dnssec_sha1 = "insecure"

#: Whether a cached, validated NSEC or NSEC3 record answers the other names it
#: proves absent, with no question upstream. It does nothing while validation
#: is off. A name a zone just added can stay absent here for up to three hours.
#: Turn it off to stop a checked denial answering names it was not stored
#: under. In the recursive mode, a name below a cached NXDOMAIN with an SOA
#: still gets that NXDOMAIN. A change keeps the answer cache. Turning it off
#: drops the ranges.

# aggressive_nsec = true

#: How long a name server is left alone after it answered for a zone as though
#: it did not hold it, which is called a lame server. It is left alone for that
#: zone only, and where every server of a zone is lame, the zone is asked
#: anyway.
#:
#: Between 30 and 1440 minutes. RFC 4697 recommends at least 30.

# lame_interval_minutes = 30

#: Whether the recursive mode asks a second name server of a zone where the
#: first takes three times its own average to reply. The first reply that is
#: of use wins. Turn it off, and a walk that asks one server sends no second
#: query. It acts where recursion_parallel is 1, and for background work. It
#: leaves the groups of recursion_parallel on.

# hedge = true

#: How many addresses of the name servers of a zone the recursive mode asks
#: at once at its first exchange with the zone, for a question that a client
#: waits for. The first reply of use wins. With 2 or 3, the name servers get
#: up to that many times the queries of a first exchange. A query that
#: carries part of a client's address goes alone. Background work, such as a
#: prefetch, walks as with 1: no group, and its hedge where hedge is on.
#:
#: 1 to 3.

# recursion_parallel = 1

#: How many queries one client address can send in a minute over TCP, DoT,
#: DoH, DoQ and DoH over HTTP/3, and that many times rate_window_minutes in its
#: window. Past it, this server drops the rest until the window ends, with a
#: REFUSED over a stream. A query over plain UDP spends the same count, and is
#: held to this bar only where rate_udp_queries_per_minute below is not set; it
#: gets no answer past its bar. The subnet of rate_prefix around the address, a
#: /24 for IPv4 and a /56 for IPv6 by default, is allowed eight times as many.
#: Zero turns this bar off, and the queries of those transports are still
#: counted where the bar of UDP is on. Where rate_udp_queries_per_minute is not
#: set, zero turns UDP off too, and nothing is counted.
#:
#: Between 0 and 1000000.

# rate_queries_per_minute = 1000

#: A second bar on the same count, for a query over plain UDP, as in
#: rate_udp_queries_per_minute = 100. A UDP source can be forged, and a reply to
#: a forged source is what a flood wants, so UDP can be held lower. A query over
#: TCP, DoT, DoH, DoQ or DoH over HTTP/3 passes under rate_queries_per_minute,
#: and spends the same count, so 900 queries over TCP leave 100 over UDP at a
#: bar of 1000. Between 0 and 1000000, and zero turns this bar off. No default
#: of its own: without it, UDP takes rate_queries_per_minute, as before.

#: How many answers of your zones one client address outside allow_recursion
#: gets in a minute over plain UDP, and that many times rate_window_minutes in
#: its window. A UDP source can be forged, and the answer goes to the address
#: it names. Past this bar such a client gets an empty answer with the TC bit
#: set, and a real resolver asks again over TCP. An answer with no record in
#: it, such as a bare REFUSED, is not counted. The subnet of rate_prefix is
#: allowed eight times as many. A client in rate_bypass is not held to it, and
#: neither is a client over TCP, DoT, DoH, DoQ or DoH over HTTP/3. Zero turns
#: this bar off.
#:
#: Between 0 and 1000000.

# rate_stranger_answers_per_minute = 60

#: How many answers of your zones every client outside allow_recursion gets
#: together in one second over plain UDP. Past it, each such client gets the
#: empty answer with the TC bit set until the second ends. 500 answers of 1232
#: bytes are about 5 Mbit/s, which bounds what forged queries can make this
#: server send to other addresses. A client of allow_recursion and a client in
#: rate_bypass never spend it. Zero turns this budget off.
#:
#: Between 0 and 1000000.

# rate_stranger_answers_per_second = 500

#: How many resolutions one client address can start in a minute, and that
#: many times rate_window_minutes in its window. A resolution is a question the
#: cache could not answer, which costs a forward or a walk from the root. Past it, this server drops that client's questions the cache
#: cannot answer, and still answers the ones it can. The subnet around the
#: address is allowed eight times as many. Zero turns the limit off.
#:
#: Between 0 and 100000.

# rate_resolutions_per_minute = 100

#: How many resolutions one client address can have running at once. It stops a
#: burst that neither rate sees. The subnet around the address is allowed eight
#: times as many. Zero turns the limit off.
#:
#: Between 0 and 1000.

# rate_resolutions_in_flight = 100

#: How many TCP connections one client address can hold open at once. Five
#: times as many can be opened in a minute, times rate_window_minutes in its
#: window, so opening and closing in a loop costs the same budget. A connection past either is closed before it is read.
#: The subnet around the address is allowed eight times as many. Zero turns both
#: limits off.
#:
#: Between 0 and 1000.

# rate_connections = 20

#: How many minutes one count of a client runs over. Each limit of a minute
#: above holds that many times as much over the window, and a client can spend
#: the whole of it at once: with 5, a client can send 5000 queries in its five
#: minutes, all in the first. Resolutions waiting and connections open are
#: counts of now, and the window does not change them. Where the table of
#: counts is full, the entry of a client at or over half of a limit is not
#: dropped to make room before its window ends, which is up to an hour at 60. A
#: change applies to every client at once.
#:
#: Between 1 and 60 minutes.

# rate_window_minutes = 1

#: The two prefix lengths that group the clients of the limits above, IPv4
#: then IPv6. The subnet of those lengths around each client address is allowed
#: eight times the limits of one address. "32/128" makes the subnet the
#: address, so two addresses are never counted together. A change applies at
#: once: each subnet starts its window again from the counts of its addresses.
#: The limits of a zone transfer keep a /24 and a /56.
#:
#: IPv4 from 8 to 32, and IPv6 from 32 to 128.

# rate_prefix = "24/56"

#: The largest answer over UDP that this server sends to a client, in bytes,
#: and the size that its answers offer. A client that offers less gets that
#: much, and never less than 512, and one with no EDNS gets 512. An answer that
#: does not fit is cut, and the client asks again over TCP. Above 1232, an
#: answer can be fragmented on the way, and a fragment can be lost or forged. A
#: larger value also lets a forged query bring back a larger answer to its
#: victim, so raise it only where the clients are known.
#:
#: Between 512 and 4096.

# edns_answer_payload = 1232

#: The size that this server offers in each query that it sends, to a forwarder
#: and to each server of the walk, in bytes. A server cuts an answer that does
#: not fit, and this server asks again over TCP. Above 1232, an answer can be
#: fragmented on the way, and a fragment can be lost or forged.
#:
#: Between 512 and 4096.

# edns_upstream_payload = 1232

#: Whether queries this server sends carry part of the client's address, so a
#: content network can answer from a server near that client. "off", or two
#: prefix lengths such as "24/56": the bits of an IPv4 client and of an IPv6
#: one. It costs the client privacy: every server on the way to a name learns
#: that part of the address. A server behind one public address gains nothing
#: from it, because its clients are on private addresses, which no option
#: carries.

# ecs_send = "off"

#: Whether an EDNS Client Subnet option from a sender in ecs_trust in node.toml
#: is honoured. "off" or "trusted". An option from anybody else is read and not
#: used, and the answer says it covers every client.

# ecs_accept = "off"

#: Zones whose servers never hear part of a client's address, beside the root,
#: every top-level domain, and the common public suffixes such as co.uk, which
#: this server already leaves out. Name a public suffix this server does not
#: know here.
#:
#: Up to 64 names. Empty by default.

# ecs_exclude = []

#: The networks that queries of the recursive mode carry in place of the
#: address of a client that sent no option, one of each family at most. For a
#: walk that leaves through a tunnel or a hosted network, or a house whose
#: clients are on private addresses: name the public network of your clients.
#: Every server that the walk asks, past the ones above, learns it. Each
#: network routes on the internet and is no longer than the bits of ecs_send,
#: which must be on.
#:
#: Such as ["192.0.2.0/24"], a documentation network that the check refuses in
#: a real file. Empty by default.

# ecs_network = []

#: How many resolutions this server runs at once, across every client. A query
#: past it is answered SERVFAIL rather than queued. This server holds 1024 query
#: sockets, and a resolution holds two at its worst, so the default leaves half
#: of them for everything else. A cached answer starts no resolution.
#:
#: Between 1 and 1024.

# max_concurrent_resolutions = 256

#: Whether the recursive mode reaches a name server over IPv6. "enabled" uses
#: whichever family answers faster, and asks both the first time. "disabled"
#: never uses IPv6, for a network with an IPv6 route and no IPv6 connection,
#: where every IPv6 address costs a timeout. "preferred" tries IPv6 first for a
#: server it has not measured yet.

# ipv6 = "enabled"

#: How much of a name the recursive mode tells each server on the way down.
#: relaxed tells each server only the next label, and where a server denies a
#: name in the middle of a chain, asks the whole name once at that zone. strict
#: never falls back, so a zone whose servers answer such a name wrongly stops
#: resolving here while other resolvers still reach it. off sends the whole
#: name to every server. The forwarding mode sends whole names whatever this
#: says.

# qname_minimization = "relaxed"

#: How much memory the recursive mode's store of zone cuts accounts for: which
#: servers hold which zone. Nothing in it is served to a client.
#:
#: At least 524288 bytes.

# delegation_bytes = 8388608

#: How long one resolution takes at most, across every attempt and every
#: upstream.
#:
#: The whole query is allowed this plus a small fixed amount for writing the
#: answer, so raising this raises how long a client waits before it is told the
#: server could not answer.
#:
#: Between 100 and 10000 milliseconds.

# resolution_deadline_ms = 3000

#: How long to wait for one upstream before trying somewhere else. The walk of
#: the recursive mode waits this long for each name server, and so does a
#: forwarder where forwarder_timeout_ms below is not set.
#:
#: Between 100 and 10000 milliseconds, and never more than the deadline above.

# upstream_timeout_ms = 2000

#: How many times to try a forwarder again after the first attempt fails,
#: where forwarder_retries below is not set. Every configured upstream is tried
#: at least once whatever this says, so a longer list is not cut short by a
#: small number here.
#:
#: Between 0 and 10.

# max_retries = 2

#: How long to wait for one forwarder before trying the next: an entry of
#: forwarders, or of the to of a [[forward]]. Set it apart from the walk, as in
#: forwarder_timeout_ms = 500, for forwarders near by and name servers far away.
#: Between 100 and 10000 milliseconds, and never more than the deadline above.
#: No default of its own: without it, a forwarder waits upstream_timeout_ms, as
#: before.

#: How many times to try a forwarder again after the first attempt fails, as in
#: forwarder_retries = 1. Between 0 and 10. Every forwarder of a list is still
#: tried at least once. No default of its own: without it, a forwarder takes
#: max_retries, as before.

#: How many forwarders one question asks at once. With 2, a question that a
#: client waits for goes to two forwarders of the list at once, and the first
#: answer that passes the checks wins. The forwarders get about twice the
#: queries, and the two that lead the order both see most names. Background
#: work, such as a prefetch, asks one at a time.
#:
#: 1 or 2.

# forwarder_concurrency = 1

#: How far one measurement moves an upstream's average round-trip time, in
#: hundredths. A fifth of the way is a long way: a single two second timeout
#: takes an average of one millisecond to four hundred, which is deliberate,
#: because an upstream that has just failed to answer is not the one to ask
#: next. It also means one lost packet costs an upstream its place for a while.
#:
#: Between 1 and 100 hundredths.

# latency_alpha = 20

#: }}}

#: Cache {{{

#: How much memory the cache accounts for. This is the number the cache can
#: measure, and it undercounts what the operating system reports: it counts what
#: the entries point at, not the allocator's own overhead. Leave room.
#:
#: At least 32768 bytes per shard, and the shard count comes from the machine.

# cache_bytes = 67108864

#: The shortest time to live an answer is stored with. A floor holds an answer
#: for longer than its owner asked for, which is this server overruling the
#: zone, so the default is none at all. An operator who wants the protection
#: sets it and knows they asked for it.
#:
#: Between 0 and 86400 seconds.

# minimum_ttl = 0

#: The longest. This stops a zone that publishes a week from pinning an answer
#: that has since changed, and it bounds how stale an entry can be after a
#: configuration change.
#:
#: Between 60 and 604800 seconds.

# maximum_ttl = 86400

#: How long a resolution failure is remembered, so an upstream outage does not
#: become a flood this server aims at itself: every client retries, and every
#: retry is an upstream query with its own timeout.
#:
#: Between 1 and 300 seconds, which is what RFC 9520 section 3.2 allows.

# failure_ttl = 60

#: How long a denial with no SOA record is kept: an NXDOMAIN, or an answer
#: with no record of the type asked, whose authority section contains no SOA.
#: An answer with no record and an NS set is a referral and is not kept, but
#: an NXDOMAIN with the NS set of the zone above the name is. Nothing in such
#: an answer says how long it holds, so RFC 2308 section 5 advises keeping
#: none, which 0 does. maximum_ttl caps it. The cache does not use it for the
#: names below it. Two resolvers that keep such denials and forward to each
#: other can pass one back and forth with no end, so keep 0 where this server
#: forwards to a resolver that can forward back to it.
#:
#: Between 0 and 300 seconds.

# denial_without_soa_ttl = 0

#: How long past its time to live an answer is kept, so that a name keeps
#: answering while every upstream is down (RFC 8767). 0 turns this off.
#:
#: Between 0 and 604800 seconds.

# stale_ttl = 259200

#: The time to live an answer goes out with once it is past its own.
#:
#: Between 1 and 300 seconds.

# stale_answer_ttl = 30

#: After a refresh failed, how long the old answer goes out at once, with no new
#: attempt.
#:
#: Between 1 and 300 seconds.

# stale_reset_ttl = 30

#: How long a query waits for a fresh answer before it gets the old one. 0 sends
#: the old answer at once and asks behind it.
#:
#: Between 0 and 1800 milliseconds.

# stale_max_wait_ms = 1800

#: How much of an answer's time to live is left, in percent, where a query for
#: it refreshes it before it expires. A popular name then never expires in the
#: cache. 0 turns this off.
#:
#: Between 0 and 50.

# prefetch_trigger_percent = 10

#: The shortest time to live an answer needs to be refreshed before it expires.
#: It must not exceed maximum_ttl.
#:
#: Between 1 and 86400 seconds.

# prefetch_minimum_ttl = 10

#: }}}

#: Rebinding {{{

#: Whether an answer from outside that points at a private address is refused.
#: DNS rebinding turns a name on the internet into a way to reach a machine on
#: this network. A page loads from a public site. The site's name answers
#: 192.168.1.1, and the browser then treats the router as that site's server.
#:
#: The refused ranges are 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16,
#: 127.0.0.0/8, 169.254.0.0/16, ::1, fe80::/10 and fc00::/7. An IPv4 address
#: written as an IPv6 one counts as the IPv4 address it is. 0.0.0.0 and :: are
#: not refused, because a filtering upstream answers 0.0.0.0 for a name it
#: blocks.
#:
#: Your own zone data is not read by this. The check reads what an upstream
#: answered, so a name this server is authoritative for is never refused by it.

# rebind_protection = true

#: Names whose private answers you expect, so the check lets them through. One
#: name per entry, and a name under an entry is not covered by it. Write the name
#: your clients ask for, and the chain behind it is covered too.
#:
#: At most 64 names.

# rebind_allow = []

#: Addresses and prefixes this network calls its own, added to the ranges above.
#: A provider that delegates a global IPv6 prefix to your house puts your own
#: machines on global addresses, and no default can guess which prefix you got.
#: Write it here, such as 2001:db8:1234::/56.
#:
#: One address or one prefix per entry, and at most 16 of them. A prefix of
#: length zero is refused, because it holds every address of its family. An IPv4
#: range written as an IPv6 one is refused too. Write the IPv4 form, which is
#: what this check reads such an answer as.
#:
#: 0.0.0.0 and :: stay served whatever you write here, the same as above.
#:
#: The alias rule reads this list as well, so an answer from outside whose alias
#: leads to one of these addresses is refused the same way.

# rebind_inside = []

#: The NAT64 prefixes this network reaches IPv4 through, such as 64:ff9b::/96.
#: An address inside one of these carries an IPv4 address, at a place the prefix
#: length decides, and that address is what the check reads. It then meets every
#: rule above, so an address this check calls inside is refused and any other one
#: is served. That is how a client behind a translator reaches a site with no
#: IPv6 of its own.
#:
#: This is a separate setting from the one above because it is a separate rule.
#: Naming a NAT64 prefix above refuses every IPv4-only site for your clients.
#: A prefix named here is read as a NAT64 one even where a range above holds it,
#: which is what a network-specific prefix inside your own delegation needs.
#:
#: An entry is an IPv6 prefix of length 32, 40, 48, 56, 64 or 96, which is where
#: RFC 6052 puts the address. At most 4 of them. Refused: any other length, the
#: well-known prefix at another length, a prefix outside the space a translator
#: can use, a prefix that sets the ninth octet, the same entry twice, and a
#: prefix that holds one you named above.

# rebind_nat64 = []

#: }}}

#: Local zones {{{

#: Whether this server answers the reverse zones of the private address ranges
#: itself.
#:
#: A query for 10.0.0.5.in-addr.arpa sent to the root servers tells a stranger
#: the shape of your network and comes back with nothing. This server answers it
#: instead. The same for 172.16.0.0/12, 192.168.0.0/16, the link-local ranges,
#: the documentation ranges and their IPv6 equivalents.
#:
#: Turning this off sends those queries to the forwarders. A router that knows
#: the names of your own addresses is the reason to do it.
#:
#: Seven names are answered here whatever this says. localhost answers 127.0.0.1
#: and ::1, and so does every name under it, such as db.localhost. test, invalid,
#: local and onion answer that the name does not exist, the four names themselves
#: included. home.arpa answers with a start-of-authority record and nothing else,
#: and every name under it does not exist. resolver.arpa answers with a
#: start-of-authority record, and every name under it exists and holds nothing,
#: but for the encrypted endpoints that tls_server_name names at
#: _dns.resolver.arpa.
#: No server on the internet holds a true answer for any of the seven.
#: local belongs to multicast DNS and onion to Tor, and a client that uses either
#: one does not ask this server. home.arpa is the one you are likely to write a
#: zone for, and your zone replaces the empty one.
#:
#: Your own zone wins wherever it covers one of these names. localhost is the
#: one exception: a zone of yours at localhost, or at any name under it, is
#: refused, because every program on the machine reads the name as itself.

# local_zones = true

#: }}}

#: Privacy {{{

#: Whether the query log stores the name that was asked for, the upstream that
#: answered, whose address can tell which suffix the name was under, and the path
#: of the answer, whose steps name the zones that a walk crossed.
#: Turning this off stops new rows carrying them; the rows already written keep
#: theirs until they are redacted or age out.
#:
#: What is not written cannot leak, which is why this is decided when the row is
#: written rather than when it is read.

# store_names = true

#: How long a query log row is kept, in days. The oldest go first, and the log
#: also has a size it will not grow past, whichever limit is reached first. A
#: change waits for a restart.
#:
#: Between 1 and 3650 days.

# retention_days = 30

#: The most room the segments of the query log rows take on their disk, in
#: MiB. Past it, the oldest whole segment goes. The hourly counts are apart
#: from it. A change waits for a restart.
#:
#: Between 64 and 262144 MiB.

# retention_mib = 1024

#: How long the hourly counts are kept, in days. Any days go with any
#: retention_mib, because the counts are apart from the rows. A change waits
#: for a restart.
#:
#: Between 30 and 3650 days.

# stats_retention_days = 1826

#: Whether the query log stores the address that asked. With this off, a query
#: still produces its row, or its count where keep_one_row_in keeps no row of
#: it, so the totals stay right and only the machine is removed.

# store_clients = true

#: Keep one question in this many as a row of the query log, and count every
#: other one in the hourly counts alone, which stay exact. The busiest names,
#: clients and blocked names, the devices and the percentiles come from the
#: kept rows. Updates and zone transfers are always kept. A change applies to
#: the next question.
#:
#: Between 1 and 1000.

# keep_one_row_in = 1

#: }}}

#: The audit {{{

#: How long the server keeps who did what. An admin alone changes this table,
#: and it stands below every setting above, because a setting written after
#: [audit] belongs to it.

# [audit]

#: How many days the audit keeps an entry. After that, an act and a login go,
#: and a change of the configuration loses its values and who made it. A
#: change of an account stays. It applies with no restart.
#:
#: Between 30 and 3650 days.

# keep_days = 365

#: }}}

#: Zone defaults {{{

#: The values a zone of yours gets where nobody wrote one. They are a table of
#: their own, so uncomment [zones] with them, and keep it below every setting
#: above: a setting written after [zones] belongs to the table.
#:
#: Every value here acts. serial moves the serial of a zone on each change the
#: server makes, query_from decides who gets answers from your zones, transfer
#: decides who can transfer them, and notify names the secondaries that hear of
#: each change. default_ttl and ns_ttl give the lifetime of a record that the
#: API adds, and POST /api/zones creates a zone with the rest.

# [zones]

#: The lifetime of a record that the API adds without one, in seconds. Between
#: 0 and 2147483647, the largest lifetime a record can carry.

# default_ttl = 3600

#: The lifetime of an NS set that the server writes, in seconds: the NS set of
#: a zone or a stub that the API creates, and an NS set that the API adds
#: without a lifetime, such as ns_ttl = 86400. Between 0 and 2147483647. No
#: default of its own: without it, an NS set takes default_ttl, as before.

#: How the server moves the serial of a zone on each change it makes. increment
#: adds one. unixtime writes the time, and date writes today as YYYYMMDD00, each
#: where that is ahead of the old serial, and adds one where it is not. A zone
#: with more than a hundred changes a day keeps increment, because date then
#: runs ahead of the calendar.

# serial = "increment"

#: The primary name server of a zone that the API creates, which its SOA and its
#: NS set name, such as name_server = "ns1.example.net". No default: no name is
#: right for every network, and a zone created without one is refused.

#: The mailbox of the person responsible for a created zone. A local part, such
#: as hostmaster, which the name of the zone completes, or a whole address, such
#: as first.last@example.com. A local part is letters, digits, dots and the signs
#: of a plain mailbox, at most 63 bytes. A quoted one, a space and a mailbox
#: outside ASCII are refused.

# responsible = "hostmaster"

#: The lifetime of the SOA record of a created zone, in seconds. Between 0 and
#: 2147483647.

# soa_ttl = 3600

#: How often a secondary checks the serial of a created zone, in seconds.
#: Between 60 and 2147483647.

# refresh = 3600

#: How long a secondary waits after a failed check, in seconds. Between 0 and
#: 2147483647.

# retry = 900

#: How long a secondary serves the zone without a check, in seconds. At least
#: refresh plus retry, and at most 2147483647. Two weeks by default.

# expire = 1209600

#: The lifetime of a negative answer from a created zone, in seconds. Between 0
#: and 2147483647.

# minimum = 300

#: The networks whose clients get answers from a zone, up to 64 entries. The
#: private and local ranges by default, as allow_recursion has them. A zone that
#: the internet asks, such as a public zone, a zone that a secondary outside them
#: copies, or the zone of a dns-01 check, needs query_from = ["0.0.0.0/0", "::/0"].

# query_from = [
#   "127.0.0.0/8",
#   "::1",
#   "10.0.0.0/8",
#   "172.16.0.0/12",
#   "192.168.0.0/16",
#   "169.254.0.0/16",
#   "fe80::/10",
#   "fc00::/7",
# ]

#: The secondaries that a zone notifies when its serial changes, for every zone
#: whose zone.toml names no list of its own. Up to 16 entries, each an address
#: with a port after it or left out for 53, such as 192.0.2.53 or
#: [2001:db8::53]:5300. Nobody by default. A NOTIFY goes to each entry at a
#: change of the serial and at each start, over UDP.

# notify = []

#: The TSIG key that signs the NOTIFY of every zone whose zone.toml names no
#: notify_key of its own, such as notify_key = "notify.example.com": a key that
#: tadoru tsig list shows. No default: a NOTIFY goes unsigned. A zone whose key
#: the server does not hold sends no NOTIFY, and the log warns.

#: The networks whose hosts can notify a secondary zone, beside its primaries,
#: for every secondary whose zone.toml names no list of its own. Up to 64
#: entries, each an address or a subnet, such as 10.0.0.0/24. None by default:
#: the primaries of a zone can always notify it. A NOTIFY from inside one of
#: them gets an answer, so keep the list to the hosts that notify.

# notify_from = []

#: The four bounds of the timers of a secondary zone, for every secondary whose
#: zone.toml names none of them. The refresh of the SOA of its copy is held
#: between min_refresh and max_refresh, and its retry between min_retry and
#: max_retry, then to at most the refresh. A key of a zone.toml takes the place
#: of the key here.
#:
#: The least time between two checks of the serial, in seconds. Between 60 and
#: 2147483647.

# min_refresh = 300

#: The most time between two checks of the serial, in seconds. At least
#: min_refresh (60 at the lowest), and at most 2147483647. One day by default.

# max_refresh = 86400

#: The least time before a secondary tries again after a failed check, in
#: seconds. Between 10 and 2147483647.

# min_retry = 60

#: The most time before a secondary tries again after a failed check, in
#: seconds. At least min_retry (10 at the lowest), and at most 2147483647.

# max_retry = 3600

#: What a copy of a secondary zone needs of its ZONEMD record (RFC 8976) to
#: load, for every secondary whose zone.toml names no zonemd of its own. verify:
#: where the copy holds a ZONEMD record that this server can check, the copy
#: must match it, and a copy with none loads. require: only a copy that matches
#: its ZONEMD record loads. off: nothing is checked. Each copy that a transfer
#: brings is checked, and so is each saved copy at a start.

# zonemd = "verify"

#: Who can transfer a zone to a secondary, for every zone whose zone.toml names
#: no rules of its own. No address can, by default, loopback included. Each rule
#: is a block with the networks it allows, 1 to 64 entries, and a file holds 16
#: rules at most. Write the blocks after every other key of [zones]: a key below
#: a block belongs to that rule.
#:
#:     [[zones.transfer.allow]]
#:     from = ["192.0.2.53", "2001:db8::53"]
#:
#: A client also needs to be inside query_from. A transfer goes over plain TCP,
#: DNS over TLS or DNS over QUIC. Over plain TCP an address is no proof of who
#: sent it: keep the servers on a network that you trust. Or add encrypted = true
#: and a key to the rule, or name the client_certificate of the secondary, so
#: that it takes TLS or QUIC alone.

#: }}}

#: Suffix forwarding {{{

#: Keep this section and the next one last in the file, and put every [[forward]]
#: you write at the end of it. In TOML, a setting written after a [[table]]
#: belongs to that table, so a store_names below a [[forward]] is a key of the
#: forward and the server refuses the file.

#: Which names go to a resolver you choose, rather than to the forwarders above.
#: Each one is a table with a suffix and one or more destinations:
#:
#:     [[forward]]
#:     suffix = "home.lan"
#:     to = ["192.168.1.1"]
#:     rebind_protection = false
#:
#:     [[forward]]
#:     suffix = "1.168.192.in-addr.arpa"
#:     to = ["192.168.1.1"]
#:     rebind_protection = false
#:
#: The first sends every name under home.lan to the router. The second sends the
#: reverse names of 192.168.1.0/24 there, so a lookup of 192.168.1.42 answers
#: with the name the router handed out. The router is the machine that knows those
#: names.
#:
#: A query whose name is inside a suffix goes to those addresses and nowhere else.
#: The longest matching suffix wins, so an entry for 1.168.192.in-addr.arpa and
#: one for in-addr.arpa can both exist, and the specific one decides. The one
#: exception is the DS question for the suffix itself. DS is data of the parent
#: zone, so that question goes to the forwarders above, or to recursion.
#:
#: A forward beats a reverse zone this server answers itself, which is the point
#: of it. A zone of your own beats a forward. A zone holds every name below its
#: name, so a forward for a zone of yours, or for a name inside one, is refused.
#: A forward at or below a delegation of the zone, an NS record below its apex,
#: is allowed, and a delegation to a server inside your network needs one.
#:
#: A destination takes every form of an entry in forwarders above, so
#: to = ["tls://dns.corp.example (10.0.0.53)"] asks over DNS over TLS. One forward
#: holds plain destinations or encrypted ones, not both, and 8 addresses in all.
#: A destination goes through the same checks as an entry in forwarders: no
#: wildcard address, no port of zero, and not an address this machine listens on.
#:
#: Both examples turn rebind_protection off. Your router answers private addresses for
#: the names it handed out, and the setting of that name refuses exactly those. Leave it
#: on for a forward to a resolver you do not control. Off covers the names of that
#: suffix alone, so a name outside it in the same answer is still refused.
#:
#: Two more keys are optional per forward:
#:
#:     dnssec = "insecure"
#:     note = "the vendor's chain is broken, and they expect a fix in March"
#:
#: Whether the suffix is validated. "validate" is the default, and it keeps the
#: guarantees a signed public suffix carries. "insecure" is for a local zone with
#: no chain to the root. A validating resolver reads unsigned data from a zone the
#: public tree does not hold as bogus, and answers SERVFAIL for every name in it.
#:
#: The note says why validation is off. It shows in this file, in the API and in
#: the log line of a load, and no client receives it. 255 bytes at most, no
#: control characters, and only on a forward that says "insecure". Use a #
#: comment for anything else you want to write down.
#:
#: "insecure" is for a suffix you forward to a resolver of your own. A public
#: name whose signatures are broken goes in a [[negative_trust_anchor]] below,
#: which ends by itself.
#:
#: The root is refused as a suffix, because forwarders above is the list for every
#: name. localhost and invalid are refused as well, because this server has to
#: answer those two itself. test is allowed.
#:
#: This file carries 32 forwards, each with 8 addresses at most.

#: }}}

#: Negative trust anchors {{{

#: A public name whose DNSSEC signatures are broken answers SERVFAIL for every
#: name under it. A negative trust anchor takes that name out of validation until
#: a time you give, so its names answer again, without the AD bit:
#:
#:     [[negative_trust_anchor]]
#:     suffix = "broken.example"
#:     until = 2026-10-01T18:00:00Z
#:     note = "their key rollover failed, and they expect a fix today"
#:
#: suffix is the name, and every name under it is covered. The root is refused,
#: because dnssec_validation above is the switch for every name. A name that is
#: never validated is refused too: a zone of your own, a forward with
#: dnssec = "insecure", or a name this server answers itself, such as home.arpa.
#:
#: until is a date, a time of day and an offset, such as Z for UTC. Without an
#: offset, the time names a different moment in every time zone, so it is
#: refused. After that moment the entry does nothing, and you delete it. A
#: change you apply refuses a new or changed until that is not in the future,
#: or that is more than 7 days after the change.
#:
#: note is optional, with the same bounds as the note of a forward. Unlike that
#: note, every answer under the suffix carries it to the client. probe is
#: optional and true by default. With probe on, a later release will end the
#: entry early once the names validate again.
#:
#: An entry acts while a revision that holds it runs, and stops at its until.
#: At both moments the server removes the cached answers under the suffix.
#: No entry acts while the server does not trust its clock.
#:
#: This file carries 32 entries, one per suffix.

#: }}}
"#;

const BLOCKING: &str = r#"#: blocking.toml - the lists this server blocks from.
#:
#: Shared. In a cluster every node runs the same copy of this file, because a
#: blocklist is policy rather than a fact about one machine.
#:
#: This file holds mostly entries rather than settings, so it ships empty: a
#: fresh install blocks nothing until you name a list here. Every entry below is
#: an example inside this prose, not a setting that is commented out.
#:
#: One answer does not wait for a list. canary below is on by default, so a
#: fresh install already refuses use-application-dns.net. Turn it off on a
#: server you never mean to name a list in.
#:
#: What this build does with the file: it reads it, checks every entry, refuses a
#: revision that names a source or a name it cannot use, fetches every source it
#: names, and blocks what they hold. A blocked name answers 0.0.0.0 for an A
#: question and :: for AAAA.

#: Whether blocking is on {{{

#: Whether this server blocks at all. false turns blocking off for every
#: client, and a restart keeps it off: no rule is tested, and the canary and
#: Private Relay answers below are off too. The lists stay current, so true
#: blocks again at once. tadoru blocking disable is the switch in memory beside
#: this, and blocking is in force only where both say on.

# enabled = true

#: }}}

#: How often a list is read {{{

#: How many hours between reads of a list that names no number of its own.
#:
#: Between 1 and 8760 hours. Both publishers change their lists daily.

# refresh_hours = 24

#: The shortest interval this server will use, in minutes, whatever a publisher
#: declares. A publisher says how long their file stays current, and a
#: declaration shorter than refresh_hours shortens the interval for that list,
#: down to this number. A longer one changes nothing.
#:
#: Between 1 minute and the hours of refresh_hours.

# min_refresh_minutes = 60

#: }}}

#: What to answer for a blocked name {{{

#: What this server answers when a rule blocks a name.
#:
#: zero answers 0.0.0.0 for A and :: for AAAA, and an empty answer for every
#: other type. It is the default, because it keeps a client talking to this
#: server rather than looking for another resolver.
#: nodata answers nothing at all, for every type.
#: nxdomain says the name does not exist, for every type. It blocks harder
#: and can break a name nobody blocked, because a resolver can take it to
#: mean nothing under the name exists either.
#: address answers block_v4, block_v6, or both, each of which is refused
#: unless mode is address:
#:
#:     mode = "address"
#:     block_v4 = "0.0.0.0"
#:     block_v6 = "::"

# mode = "zero"

#: How long a blocked answer lives, in seconds.
#:
#: Between 0 and 86400 seconds. Short on purpose: an operator allows a name,
#: and a client holding a five minute answer keeps failing for five minutes.

# answer_ttl_seconds = 2

#: Whether a TXT question about a blocked name answers with the list and the
#: rule that blocked it. On by default. A client that cannot read the query
#: log still learns why a name failed.

# block_report = true

#: Whether the names inside an answer are tested as well as the name asked
#: for. On by default. A tracker behind an alias of the site is blocked with
#: this on, and reached with it off.

# cname_blocking = true

#: }}}

#: Names this server answers about itself {{{

#: Whether use-application-dns.net is answered NXDOMAIN, which tells Firefox
#: that this network filters DNS. On by default. With it off, Firefox can turn
#: on a resolver of its own and this server sees none of that browser's queries.
#: Turn it off on a server that filters nothing.

# canary = true

#: What to do about the two names an Apple device starts Private Relay through.
#: allow by default, because Private Relay is a feature people pay for. block
#: refuses mask.icloud.com and mask-h2.icloud.com, and the device then sends its
#: queries here.
#:
#: Neither answer here is a firewall rule. A device that carries its own
#: resolver address past this server needs a rule on the router, and no setting
#: in this file replaces one.

# private_relay = "allow"

#: }}}

#: Clients this server never blocks {{{

#: An address or a subnet that is answered as though no rule matched it. Empty
#: by default. An address is bare, and a subnet carries its bits after `/`:
#: `192.168.1.10` or `192.168.10.0/24`, either family.

# bypass = []

#: }}}

#: What a body has to be to be served {{{

#: A body that arrives is tested against six numbers, two of them before it is
#: compiled and four after. A body that fails one is not served, and the source
#: keeps what it had. What they are for is the failure nothing else notices: a
#: list that answers with a maintenance page, or a download a proxy cut short.
#: Both compile into a set that blocks less than it should, and a name that is
#: not in a set is a name this server forwards.
#:
#: Every number here is also a key on a source, where one list is not like the
#: others. A source's own number wins over the file's. Three of them turn their
#: own check off at the end of their range, and each says so below.

#: The most decoded bytes one source's body may hold.
#:
#: Between 1024 bytes and 128 mebibytes, which is 134217728. The biggest list
#: published is about 46 megabytes of text.

# max_source_bytes = 67108864

#: How much of a body's rule lines may hold no usable name, as a percentage. An
#: error page from a web server reads as thousands of unreadable lines.
#:
#: Between 0 and 100 percent. A hundred turns this check off.

# max_invalid_percent = 20

#: The fewest rules a list may compile to: block rules for a list that blocks,
#: and allow rules for a list that allows. An empty body, or a maintenance page,
#: compiles into a set that blocks nothing and says nothing.
#:
#: Between 1 and 10000000 rules. A source with a path starts from a floor of one
#: rule rather than a hundred, because a file in this directory is what you
#: typed. This number applies to it as well, and min_rules on that source is how
#: you give it a floor of its own.

# min_rules = 100

#: How much of what a source held before a new body must still hold, as a
#: percentage. A list that lost half its names overnight is a broken publisher
#: rather than an edit.
#:
#: Between 0 and 100 percent. Zero turns this check off, for a publisher who
#: rewrites their list.

# min_share_percent = 50

#: The most bytes one source's compiled set may take.
#:
#: Between 1024 bytes and 268435456, which is the default. The biggest list
#: published compiles to about 55 megabytes. This number lowers the limit rather
#: than raising it: a set bigger than the default is one this build writes and
#: then cannot read back, which costs a fetch of that source at every start.

# max_compiled_bytes = 268435456

#: How far below the count its own header declares a body may read, as a
#: percentage. A download a proxy cut short passes every other number here.
#:
#: Between 0 and 100 percent. A hundred turns this check off.

# max_count_drift_percent = 5

#: }}}

#: Sources {{{

#: A source is a list somebody publishes. Each one is a table, and it needs an
#: id and one place to read from:
#:
#:     [[source]]
#:     id = "hagezi-pro"
#:     url = "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/pro-onlydomains.txt"
#:
#:     [[source]]
#:     id = "oisd-small"
#:     url = "https://small.oisd.nl/domainswild2"
#:
#: The id is yours to choose. Lower case letters, digits and hyphens, 40 bytes at
#: most, and no two sources share one: it names the files this server writes the
#: compiled list to, and the column a blocked query's log row carries.
#:
#: The url is https only. A list over plain HTTP is a list anybody on the path can
#: edit, and what they can edit is which names this server refuses to answer.
#:
#: A source can name a file instead, relative to this directory. No leading
#: slash, no `..`, and no symbolic link along the way:
#:
#:     [[source]]
#:     id = "ours"
#:     path = "blocklists/ours.txt"
#:
#: More keys are optional per source. Each has a default that is right for the
#: lists above.
#:
#:     action = "block"
#:
#: What the rules of the list do. "block" is the default. "allow" reads every
#: rule of the list as a name to allow, a plain name included, and cancels every
#: block of the groups that use the list. An allow source takes no exceptions.
#:
#:     subtree = true
#:
#: Whether a plain name in the list covers the names under it. On by default,
#: which is what both publishers mean: an entry for example.com blocks
#: example.com and subdomain.example.com, and does not block thiseexample.com.
#: Set it to false for a list whose entries mean the exact name and nothing else.
#:
#:     exceptions = "source"
#:
#: Whose blocks this list's own allow rules cancel. "source" is the default and
#: cancels its own blocks only. "global" cancels every source's, which is a thing
#: to give a publisher you trust with the whole policy: an advertising list that
#: allows a name would otherwise turn off a malware list somebody else maintains.
#:
#:     refresh_hours = 6
#:
#: How many hours between reads of this one list. It wins over the file's own
#: number and over the expiry the publisher declares. Leave it out and the
#: publisher decides, inside the two settings above.
#:
#: The six numbers of the section above are keys on a source as well:
#: max_source_bytes, max_invalid_percent, min_rules, min_share_percent,
#: max_compiled_bytes and max_count_drift_percent. A publisher who lists forty
#: names is real, and their min_rules is their own business.
#:
#: This server carries 64 sources at most.

#: }}}

#: Your own entries {{{

#: Names you block whatever a block list says. An allow source, and an @@ line
#: of a source with exceptions = "global", still allow them:
#:
#:     [[block]]
#:     name = "ads.example.net"
#:     note = "the smart television"
#:
#: Names you allow whatever the lists say:
#:
#:     [[allow]]
#:     name = "clicks.example.com"
#:     note = "the shop we buy from sends order mail through this"
#:
#: An entry covers the names under it, the same as a plain name in a source. An
#: allow entry here beats every block, from every list, because you looked at the
#: name and decided.
#:
#: The note is for whoever reads this file in a year. Nothing reads it, and it
#: goes in the audit trail of the change that added it.
#:
#: Each of the two lists holds 10000 entries at most.

#: }}}
"#;

const CLIENTS: &str = r#"#: clients.toml - who is asking, by name.
#:
#: Shared. In a cluster every node runs the same copy of this file, because a
#: client is policy rather than a fact about one machine.
#:
#: This file holds entries and no settings, so it ships empty: every query is the
#: client called default until you name a client here. Every entry below is an
#: example inside this prose.
#:
#: What a name is for: you read it instead of an address. The query log carries
#: it, so a row says kids-tablet beside the address that asked. A name changes no
#: answer yet, which is what a later release adds.
#:
#: store_clients = false in server.toml leaves out the name with the address. A row
#: naming the client still says which machine asked.

#: One client {{{

#: A client is a name and the ways to recognize it. Each one is a table with a
#: name and at least one selector:
#:
#:     [[client]]
#:     name = "kids-tablet"
#:     addresses = ["192.168.1.42"]
#:
#:     [[client]]
#:     name = "guest-network"
#:     subnets = ["192.168.20.0/24", "2001:db8:20::/64"]
#:
#:     [[client]]
#:     name = "iot"
#:     arrived_on = ["10.0.5.53"]
#:
#: The name is yours to choose. Lower case letters, digits and hyphens, 40 bytes
#: at most, and no two clients share one. The name default is taken: it is what
#: every query that matches no selector is called.
#:
#: addresses are source addresses, of either family, one machine each.
#:
#: subnets are prefixes, written with the bits after `/`. A bare address is a
#: range of one. A prefix is the link rather than the device, so every machine on
#: it is the same client. It is also what catches an IPv6 phone tomorrow: a phone
#: with privacy addresses changes its address every day and keeps its /64.
#:
#: arrived_on names addresses this server listens on. A query sent to one of them
#: is this client, whatever address it came from, unless an addresses or subnets
#: entry claims the asking address: those two ranks are read first. This is how
#: you say "the guest link" on a machine with an address per link. It works only
#: against the addresses node.toml names one at a time, because a wildcard listener
#: cannot say which of its addresses a packet arrived on.
#:
#: One client can name all three, and a client with none of them is refused: no
#: query can ever be it.
#:
#: This server carries 256 clients, and one client carries 64 selectors.

#: }}}

#: Which selector wins {{{

#: A query can match more than one client. The order is fixed, and it is not the
#: order of this file:
#:
#:   1. An exact address.
#:   2. The longest matching subnet, by the number of bits.
#:   3. An arrived_on address.
#:   4. default, which every unmatched query gets.
#:
#: Most specific first. Moving two blocks in this file changes nothing, which is
#: what makes the file reviewable.

#: }}}

#: What this file refuses {{{

#: The order above works only where the lookup holds one client per key. So a file
#: is refused, with both clients named, when it holds any of these:
#:
#:   Two clients naming one address.
#:   Two clients naming one subnet, however each is spelled.
#:   Two clients naming one arrived_on address.
#:   One client naming an address that another names as a whole subnet, such as
#:   10.0.0.1 and 10.0.0.1/32, which is one address written two ways.
#:
#: Two more are about the name rather than about a selector, so no rank comes into
#: them: two clients with one name, and a client called default.
#:
#: One client that names one selector twice is refused as well. That message names
#: the one client and says one entry is enough, because one block is all you edit.
#:
#: Two selectors are refused for a different reason. A /0 subnet matches every
#: address of its family, which is what default already means. It also hides every
#: arrived_on selector, because a subnet is read first. A link-local IPv6 address,
#: such as fe80::1, names a different machine on every link, so a rule about it is
#: a rule nobody can read. It is refused in all three lists, and so is a subnet
#: that holds the whole of fe80::/10, such as fe00::/8. An IPv4 link-local
#: address, such as 169.254.1.5, names one machine the way any other IPv4 address
#: does, so this server takes it.
#:
#: An address with a bit set outside its own prefix is refused as well.
#: 192.168.1.42/24 is rounded down to 192.168.1.0/24 by nothing here: write the
#: one you mean.

#: }}}
"#;

const SIGN_IN: &str = r#"#: sign-in.toml - how people sign in, beside the accounts of this server.
#:
#: An admin who confirmed it a short time ago alone changes this file through the
#: API. Each value is checked also while a provider is off.
#:
#: This version checks these settings and keeps them. It offers no login at a
#: provider yet.

#: Accounts from outside {{{

#: After how many days an account from outside of this server has to sign in there
#: again. Between 1 and 365.

# outside_login_days = 30

#: }}}

#: A provider of OpenID Connect {{{

#: One provider, such as Authentik, Keycloak or Google. The secret of the client
#: does not go in this file: a key for it is refused.

# [oidc]

#: Whether people can sign in at the provider. It needs name, issuer and
#: client_id below, and console_url of node.toml says where the provider sends
#: the browser back to.

# enabled = false

#: The name of the provider on the login page, such as "Company login". Up to 64
#: characters, with no space at an end.

# name = ""

#: The issuer, as the provider writes it, such as
#: "https://id.example.net/application/o/tadoru/". The / at the end counts. An
#: https address with no query.

# issuer = ""

#: Where the metadata of the provider are, for a provider that has them at
#: another place than below its issuer. Empty for the usual place.

# metadata_url = ""

#: The id of this server at the provider.

# client_id = ""

#: How this server proves itself there: "basic", in the header of the request, or
#: "post", in its body.

# client_auth = "basic"

#: What a login asks for. Up to 32 scopes, each once, with openid among them.

# scopes = ["openid", "profile"]

#: The claim that holds the groups of a person. 1 to 256 characters.

# groups_claim = "groups"

#: Who gets an account at the first login. "mapped" is a person in a group that a
#: group of this server is mapped to, "off" is nobody, and "all" is each person
#: that the provider lets in.

# sign_up = "mapped"

#: }}}
"#;

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::path::Path;

    /// Strip the leading `# ` from every setting line, so the file can be
    /// parsed as though every default were set. Parsing it as it ships would
    /// prove nothing, because as it ships it is entirely comments.
    fn uncomment(text: &str) -> String {
        text.lines()
            .filter(|line| !line.starts_with("#:"))
            .map(|line| line.strip_prefix("# ").unwrap_or(line))
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// Every setting line has prose above it. A setting added without
    /// documentation fails here rather than being noticed by a reader in a
    /// year.
    #[test]
    fn every_setting_is_documented() {
        for file in ConfigFile::ALL {
            let lines: Vec<&str> = file.default_text().lines().collect();
            for (n, line) in lines.iter().enumerate() {
                if !is_setting(line) {
                    continue;
                }
                let documented = lines[..n]
                    .iter()
                    .rev()
                    .take_while(|above| above.trim().is_empty() || above.starts_with("#:"))
                    .any(|above| above.starts_with("#:"));
                assert!(
                    documented,
                    "{}: `{line}` has no prose above it",
                    file.name()
                );
            }
        }
    }

    /// A setting line is a commented one holding an assignment: `# name = ...`.
    fn is_setting(line: &str) -> bool {
        line.starts_with("# ") && !line.starts_with("#:") && line.contains('=')
    }

    /// A fresh file sets nothing, so an upgrade's improved default reaches
    /// anybody who did not override it.
    #[test]
    fn a_fresh_file_is_inert() {
        for file in ConfigFile::ALL {
            let parsed: toml::Table = toml::from_str(file.default_text())
                .unwrap_or_else(|e| panic!("{}: {e}", file.name()));
            assert!(
                parsed.is_empty(),
                "{} sets {} things as it ships",
                file.name(),
                parsed.len()
            );
        }
    }

    /// The written default is the default the code uses, setting by setting.
    ///
    /// This is the test the whole format depends on. The value in the comment
    /// and the value in the code are two statements of one thing, and a wrong
    /// comment is worse than no comment: somebody reads it, believes it, and
    /// tunes against a number the server never had.
    ///
    /// It checks both directions. Uncommenting the file and validating it must
    /// produce exactly `default()`, which catches a comment that disagrees.
    /// The key set of the file must equal the key set of the type, which
    /// catches a setting that exists in the code and is documented nowhere.
    #[test]
    fn every_written_default_is_the_default_the_code_uses() {
        use crate::{Node, Server, node, raw, server};

        // node.toml
        let text = uncomment(ConfigFile::Node.default_text());
        let written: raw::Node = toml::from_str(&text).expect("node.toml uncommented");
        assert_eq!(
            Node::validate(written, Path::new(node::FILE)).expect("node.toml is valid"),
            Node::default(),
            "a default written in node.toml is not the default the code uses"
        );
        assert_eq!(
            keys(&text),
            keys(&to_text(&raw::Node::from(&Node::default()))),
            "node.toml and the Node type do not name the same settings"
        );

        // server.toml
        let text = uncomment(ConfigFile::Server.default_text());
        let written: raw::Server = toml::from_str(&text).expect("server.toml uncommented");
        assert_eq!(
            Server::validate(written, Path::new(server::FILE)).expect("server.toml is valid"),
            Server::default(),
            "a default written in server.toml is not the default the code uses"
        );
        // `forward` is left out of the comparison. It is an array of tables rather than a setting,
        // the same as `[[source]]` in `blocking.toml`, so the default file documents it in prose
        // and writes no key for it. The type still writes the key, because `GET /api/server` names
        // every setting and an operator reads `[]` there. `raw::forward_keys` is what holds the
        // manual page to its four keys, so leaving it out here hides nothing.
        let mut named = keys(&to_text(&raw::Server::from(&Server::default())));
        named.retain(|key| key != "forward" && key != "negative_trust_anchor");
        assert_eq!(
            keys(&text),
            named,
            "server.toml and the Server type do not name the same settings"
        );

        // blocking.toml, whose other tables are entries rather than settings. The comparison is
        // over the settings only: `From<&Blocking>` writes the sources and the entries this
        // default has none of, so comparing every key would compare an empty file with itself.
        let text = uncomment(ConfigFile::Blocking.default_text());
        let written: raw::Blocking = toml::from_str(&text).expect("blocking.toml uncommented");
        let written =
            crate::blocking::Blocking::validate(written, Path::new(crate::blocking::FILE))
                .expect("blocking.toml is valid");
        let default = crate::blocking::Blocking::default();
        // The two intervals, and then the six numbers a body is held to. The numbers are compared
        // as the gates get them rather than as the file holds them: a file that writes 100 and a
        // file that writes nothing both mean the same floor, and the first is what a documented
        // default looks like.
        assert_eq!(written.refresh(), default.refresh());
        assert_eq!(written.refresh_floor(), default.refresh_floor());
        assert_eq!(
            written.limits(),
            blocklist::gate::Limits::published(),
            "a default written in blocking.toml is not the number the gates use"
        );
        assert_eq!(
            written.blocked(),
            default.blocked(),
            "a default written in blocking.toml answers a blocked name differently"
        );
        assert_eq!(written.answer_ttl(), default.answer_ttl());
        assert_eq!(written.enabled(), default.enabled());
        assert_eq!(written.block_report(), default.block_report());
        assert_eq!(written.cname_blocking(), default.cname_blocking());
        assert_eq!(written.canary(), default.canary());
        assert_eq!(
            written.private_relay_blocked(),
            default.private_relay_blocked()
        );
        assert_eq!(written.bypass(), default.bypass());
        assert!(
            written.sources().is_empty(),
            "the file ships with no source"
        );
        assert!(written.blocks().is_empty() && written.allows().is_empty());
        assert_eq!(
            keys(&text),
            vec![
                String::from("answer_ttl_seconds"),
                String::from("block_report"),
                String::from("bypass"),
                String::from("canary"),
                String::from("cname_blocking"),
                String::from("enabled"),
                String::from("max_compiled_bytes"),
                String::from("max_count_drift_percent"),
                String::from("max_invalid_percent"),
                String::from("max_source_bytes"),
                String::from("min_refresh_minutes"),
                String::from("min_rules"),
                String::from("min_share_percent"),
                String::from("mode"),
                String::from("private_relay"),
                String::from("refresh_hours"),
            ],
            "blocking.toml names a setting this test does not know about"
        );

        // sign-in.toml, with the keys of its one table.
        let text = uncomment(ConfigFile::SignIn.default_text());
        assert_eq!(
            crate::sign_in::from_text(&text, Path::new(crate::sign_in::FILE)).expect("valid"),
            crate::sign_in::SignIn::default(),
            "a default written in sign-in.toml is not the default the code uses"
        );
        let typed = to_text(&raw::SignIn::from(&crate::sign_in::SignIn::default()));
        assert_eq!(keys(&text), keys(&typed));
        let table = |text: &str| {
            let table: toml::Table = toml::from_str(text).expect("valid TOML");
            table["oidc"]
                .as_table()
                .expect("a table")
                .keys()
                .cloned()
                .collect::<BTreeSet<_>>()
        };
        assert_eq!(table(&text), table(&typed));
        assert_eq!(table(&text).len(), 9);

        // A tripwire, because the comparison above has one blind spot: a field
        // added to a raw type and left `None` in `From` never reaches the text,
        // so it matches a file that never documents it. Counting the settings
        // makes adding one a deliberate act. Update the numbers when you do.
        // `tls_certificate_file`, `tls_private_key_file`, `tls_pkcs12_file`, `tls_server_name`, `console_url`, `outbound_proxy_user` and the two UDP
        // buffers are not among the 59, for the reason `root_hints` gives below: they have no default, so the file names them
        // in prose.
        assert_eq!(keys(&uncomment(ConfigFile::Node.default_text())).len(), 59);
        // `root_hints` is not among the 56 of the server. Its default is the list built into the server, which
        // has no spelling in the file, so the file documents it in prose and `From` leaves it out.
        // That is the blind spot above, taken on purpose, and the manual's row for it is held by
        // `raw::the_manual_names_every_setting`. `zones` and `audit` are two of the 56, tables, and the own
        // keys are counted next: sixteen, without `name_server`, `ns_ttl` and `notify_key`, which
        // have no default either.
        assert_eq!(
            keys(&uncomment(ConfigFile::Server.default_text())).len(),
            56
        );
        let written: toml::Table =
            toml::from_str(&uncomment(ConfigFile::Server.default_text())).expect("valid TOML");
        let zones = written["zones"].as_table().expect("[zones] is a table");
        let mut named: Vec<&String> = zones.keys().collect();
        named.sort();
        let from = toml::Value::try_from(raw::Server::from(&Server::default())).unwrap();
        let mut typed: Vec<&String> = from["zones"]
            .as_table()
            .expect("[zones] is a table")
            .keys()
            .collect();
        typed.sort();
        assert_eq!(
            named, typed,
            "[zones] and its type do not name the same settings"
        );
        assert_eq!(named.len(), 16);
        assert!(
            ConfigFile::Server.default_text().contains("root_hints = ["),
            "server.toml documents root_hints"
        );
    }

    /// `node.toml` documents `name` in prose, with no setting line, because it has no default.
    /// The example it gives is one the server takes.
    #[test]
    fn the_node_file_documents_its_name() {
        use crate::{Node, node, raw};

        let text = ConfigFile::Node.default_text();
        let example = text
            .lines()
            .find_map(|line| {
                line.strip_prefix("#:")
                    .map(str::trim_start)
                    .and_then(|line| line.strip_prefix("name = "))
            })
            .expect("node.toml gives an example of name");
        let written: raw::Node = toml::from_str(&format!("name = {example}")).expect("valid TOML");
        let checked = Node::validate(written, Path::new(node::FILE)).expect("a name it takes");
        assert_eq!(checked.name(), Some("dns1"));
        assert!(
            !keys(&uncomment(text)).contains(&String::from("name")),
            "node.toml sets name when uncommented"
        );
    }

    /// A `[[forward]]` written where the file documents it does not eat the settings below it.
    ///
    /// In TOML a bare key after a `[[table]]` belongs to that table. So a `[[forward]]` section in
    /// the middle of the file would make `store_names` a key of the forward, and
    /// `deny_unknown_fields` would refuse the whole file. Review found that, and the section moved
    /// to the end.
    ///
    /// Two checks. No setting line comes after the section that documents the entry, so an entry
    /// written inside that section has no setting below it to take. And the file with every setting
    /// written out, plus that entry, is a file the server reads.
    #[test]
    fn a_forward_added_where_the_file_says_leaves_the_settings_alone() {
        use crate::{Server, raw, server};

        let file = ConfigFile::Server.default_text();
        let header = file
            .find("#: Suffix forwarding")
            .expect("the file documents the entry");
        let below: Vec<&str> = file[header..]
            .lines()
            .filter(|line| is_setting(line))
            .collect();
        assert!(
            below.is_empty(),
            "server.toml documents [[forward]] above {below:?}, which a forward would swallow"
        );

        let text = format!(
            "{}\n[[forward]]\nsuffix = \"home.lan\"\nto = [\"192.168.1.1\"]\n",
            uncomment(file)
        );
        let written: raw::Server = toml::from_str(&text)
            .unwrap_or_else(|error| panic!("a forward at the end of the file: {error}"));
        let server = Server::validate(written, Path::new(server::FILE)).expect("valid server.toml");
        assert_eq!(server.forwards().len(), 1);
        assert!(server.store_names(), "the settings kept their own values");
        assert_eq!(server.retention_days(), 30);
    }

    /// The settings a piece of TOML names, sorted, so two files can be compared
    /// without caring what order they were written in.
    fn keys(text: &str) -> Vec<String> {
        let table: toml::Table = toml::from_str(text).expect("valid TOML");
        let mut keys: Vec<String> = table.keys().cloned().collect();
        keys.sort();
        keys
    }

    fn to_text<T: serde::Serialize>(value: &T) -> String {
        toml::to_string(value).expect("the raw type serializes")
    }

    /// The prose above a setting states the range the code enforces.
    ///
    /// The value comparison above cannot see this. A range widened in the code
    /// and left alone in the prose, or the reverse, leaves a file that documents
    /// a value the server refuses. Somebody reads "between 0 and 999", writes
    /// 400, and the server will not start.
    ///
    /// The prose is written "Between LOW and HIGH", so both numbers are looked
    /// for in the paragraph above the setting. It is a text match on purpose:
    /// the file is documentation for a person, and this checks the person's
    /// numbers rather than a machine-readable copy of them.
    #[test]
    fn the_prose_states_the_range_the_code_enforces() {
        use crate::rules::{Limit, Rule};
        use crate::{Node, Server};

        /// The `Range` limits of a table of rules. A key of `[zones]` is found by the part after
        /// `zones.`, as the prose writes it under `# [zones]`.
        fn ranges(rules: &[Rule]) -> Vec<(&'static str, i64, i64)> {
            let mut ranges = Vec::new();
            for rule in rules {
                let setting = rule.setting;
                let setting = setting.strip_prefix("zones.").unwrap_or(setting);
                let setting = setting.strip_prefix("audit.").unwrap_or(setting);
                let setting = setting.strip_prefix("oidc.").unwrap_or(setting);
                for limit in rule.limits {
                    if let Limit::Range { least, most } = *limit {
                        ranges.push((setting, least, most));
                    }
                }
            }
            ranges
        }

        let mut server = ranges(Server::RULES);
        server.extend(ranges(crate::audit::RULES));
        // `expire` is at least `refresh` plus `retry`, so its prose states the floor in words
        // rather than as a number. Its top is a number, and stays under test.
        let mut floor_in_words = Vec::new();
        for (setting, low, high) in ranges(crate::zone_defaults::RULES) {
            match setting {
                "expire" => floor_in_words.push((setting, high)),
                _ => server.push((setting, low, high)),
            }
        }
        assert_eq!(floor_in_words.len(), 1, "[zones] has no range of expire");
        for (setting, high) in floor_in_words {
            let prose = prose_above(ConfigFile::Server.default_text(), setting)
                .unwrap_or_else(|| panic!("server.toml: {setting} has no prose"));
            assert!(
                prose.contains(&high.to_string()),
                "server.toml: the prose for {setting} never says its highest value {high}\n{prose}"
            );
            assert!(
                prose.contains("refresh plus retry"),
                "server.toml: the prose for {setting} never says its floor\n{prose}"
            );
        }
        for setting in ["max_retries", "retry"] {
            assert!(
                server.iter().any(|(ranged, ..)| *ranged == setting),
                "the rules of server.toml give no range of {setting}"
            );
        }

        let files = [
            (ConfigFile::Node, ranges(Node::RULES)),
            (ConfigFile::Server, server),
            (ConfigFile::Blocking, ranges(crate::Blocking::RULES)),
            (ConfigFile::SignIn, ranges(crate::sign_in::RULES)),
        ];

        // A setting with no default of its own has no line, so its prose names it with an example
        // value, as `ns_ttl = 86400` and `forwarder_retries = 1`, and that paragraph is the one to
        // read.
        let without_line = |file: ConfigFile, setting: &str| {
            let named = match file {
                ConfigFile::Server => &[
                    "ns_ttl",
                    "forwarder_timeout_ms",
                    "forwarder_retries",
                    "rate_udp_queries_per_minute",
                ][..],
                ConfigFile::Node => &["udp_receive_buffer_kib", "udp_send_buffer_kib"][..],
                _ => &[][..],
            };
            named
                .contains(&setting)
                .then(|| prose_naming(file.default_text(), setting))
                .flatten()
        };
        for (file, ranges) in files {
            for (setting, low, high) in ranges {
                let prose = prose_above(file.default_text(), setting)
                    .or_else(|| without_line(file, setting))
                    .unwrap_or_else(|| panic!("{}: {setting} has no prose", file.name()));
                assert!(
                    prose.contains(&low.to_string()),
                    "{}: the prose for {setting} never says its lowest value {low}\n{prose}",
                    file.name()
                );
                assert!(
                    prose.contains(&high.to_string()),
                    "{}: the prose for {setting} never says its highest value {high}\n{prose}",
                    file.name()
                );
            }
        }
    }

    /// The `#:` paragraph right above a setting, or `None` when the setting is not there. The
    /// blank lines under the paragraph are skipped, and the paragraph ends at the first blank line
    /// above it, so a paragraph of a setting with no line of its own, such as
    /// `forwarder_retries`, is not read as the prose of the setting below it. A paragraph of one
    /// setting is one run of `#:` lines, `#:` alone between its parts. Review found the prose of
    /// `latency_alpha` holding the ranges of the two paragraphs above it.
    fn prose_above(text: &str, setting: &str) -> Option<String> {
        let lines: Vec<&str> = text.lines().collect();
        let at = lines
            .iter()
            .position(|line| is_setting(line) && line.starts_with(&format!("# {setting} =")))?;
        let mut block: Vec<&str> = lines[..at]
            .iter()
            .rev()
            .skip_while(|above| above.trim().is_empty())
            .take_while(|above| above.starts_with("#:"))
            .copied()
            .collect();
        block.reverse();
        Some(block.join(" "))
    }

    /// The `#:` paragraph that names `setting` with an example, as `setting = `, or `None`.
    fn prose_naming(text: &str, setting: &str) -> Option<String> {
        let lines: Vec<&str> = text.lines().collect();
        let at = lines
            .iter()
            .position(|line| line.starts_with("#:") && line.contains(&format!("{setting} = ")))?;
        let start = lines[..at]
            .iter()
            .rposition(|line| !line.starts_with("#:"))
            .map_or(0, |line| line + 1);
        let end = lines[at..]
            .iter()
            .position(|line| !line.starts_with("#:"))
            .map_or(lines.len(), |line| at + line);
        Some(lines[start..end].join(" "))
    }

    /// Uncommented, it is valid TOML. This is what catches a default value with
    /// a typo in it, which the inert test above cannot see.
    #[test]
    fn every_default_parses_when_uncommented() {
        for file in ConfigFile::ALL {
            let text = uncomment(file.default_text());
            let parsed: toml::Table = toml::from_str(&text)
                .unwrap_or_else(|e| panic!("{} uncommented: {e}\n{text}", file.name()));
            assert_eq!(
                !parsed.is_empty(),
                file.names_its_settings(),
                "{} disagrees with itself about whether it has settings",
                file.name()
            );
        }
    }

    /// Every fold is closed. An editor that folds on these markers shows the
    /// rest of the file inside the last section when one is left open.
    #[test]
    fn every_section_is_closed() {
        for file in ConfigFile::ALL {
            let text = file.default_text();
            let opened = text.matches("{{{").count();
            let closed = text.matches("}}}").count();
            assert_eq!(
                opened,
                closed,
                "{}: {opened} open, {closed} closed",
                file.name()
            );
            assert!(opened > 0, "{} has no sections", file.name());
        }
    }

    /// `node.toml`'s prose states the one count the code enforces.
    ///
    /// The range test above works on a setting that holds a number, and `allow_recursion` holds
    /// a list. The cap is still a number somebody plans against, so a cap changed in the code
    /// and left alone here fails the build. The sentence is matched rather than the bare number.
    #[test]
    fn the_node_prose_states_its_limit() {
        let text = ConfigFile::Node.default_text();
        let said = format!("Up to {} entries", crate::node::MAX_ALLOW_RECURSION);
        assert!(text.contains(&said), "node.toml never says \"{said}\"");
    }

    /// `blocking.toml`'s prose states the two counts the code enforces, each beside the thing
    /// it counts.
    ///
    /// The range test above works on settings, and this file has none. The numbers are still
    /// numbers somebody reads and plans against, so a limit changed in the code and left
    /// alone here fails the build. The sentence is matched rather than the bare number:
    /// looking for `64` anywhere passed a file that had swapped the two limits.
    #[test]
    fn the_blocking_prose_states_its_limits() {
        let text = ConfigFile::Blocking.default_text();
        let sources = format!("carries {} sources", crate::blocking::MAX_SOURCES);
        let entries = format!("holds {} entries", crate::blocking::MAX_ENTRIES);
        for said in [&sources, &entries] {
            assert!(
                text.contains(said.as_str()),
                "blocking.toml never says \"{said}\""
            );
        }
    }

    /// The examples in `blocking.toml` are examples this build accepts.
    ///
    /// A file whose prose shows a source that would be refused teaches somebody to write a
    /// revision the server will not take. The examples are indented inside `#:` prose, so
    /// they are gathered and parsed here.
    #[test]
    fn every_example_in_blocking_is_one_this_build_accepts() {
        let mut text = String::new();
        for line in ConfigFile::Blocking.default_text().lines() {
            if let Some(rest) = line.strip_prefix("#:     ") {
                text.push_str(rest);
                text.push('\n');
            }
        }
        assert!(text.contains("[[source]]"), "no example was gathered");

        let raw: crate::raw::Blocking =
            toml::from_str(&text).unwrap_or_else(|error| panic!("{error}\n{text}"));
        let checked = crate::Blocking::validate(raw, Path::new("blocking.toml"))
            .unwrap_or_else(|error| panic!("{error}\n{text}"));
        assert!(!checked.sources().is_empty(), "the examples name no source");
    }

    /// `clients.toml`'s prose states the two counts the code enforces.
    ///
    /// The same reason as `blocking.toml`: this file has no settings, so the range test above
    /// finds nothing, and both numbers are still numbers somebody plans against. The sentence
    /// is matched rather than the bare number, so a file that swapped the two limits fails.
    #[test]
    fn the_clients_prose_states_its_limits() {
        let text = ConfigFile::Clients.default_text();
        let clients = format!("carries {} clients", crate::clients::MAX_CLIENTS);
        let selectors = format!("carries {} selectors", crate::clients::MAX_SELECTORS);
        for said in [&clients, &selectors] {
            assert!(
                text.contains(said.as_str()),
                "clients.toml never says \"{said}\""
            );
        }
    }

    /// The examples in `clients.toml` are examples this build accepts.
    ///
    /// Together, rather than one at a time, because the file refuses two clients that collide
    /// and the prose shows three clients side by side. A set of examples that would be refused
    /// as one file teaches somebody to write a revision the server will not take.
    ///
    /// The gathered lines are the ones indented five spaces inside the prose. The numbered list
    /// of the precedence and the list of refusals are indented three, so they stay out of this.
    #[test]
    fn every_example_in_clients_is_one_this_build_accepts() {
        let mut text = String::new();
        for line in ConfigFile::Clients.default_text().lines() {
            if let Some(rest) = line.strip_prefix("#:     ") {
                text.push_str(rest);
                text.push('\n');
            }
        }
        assert!(text.contains("[[client]]"), "no example was gathered");

        let raw: crate::raw::Clients =
            toml::from_str(&text).unwrap_or_else(|error| panic!("{error}\n{text}"));
        let checked = crate::clients::validate(raw, Path::new("clients.toml"))
            .unwrap_or_else(|error| panic!("{error}\n{text}"));
        assert_eq!(
            checked.clients().declared(),
            3,
            "the prose shows three clients, and one selector each kind"
        );
    }

    /// Two files cannot share a name, or the second would overwrite the first.
    #[test]
    fn the_names_are_distinct() {
        let mut names: Vec<&str> = ConfigFile::ALL.iter().map(|f| f.name()).collect();
        let before = names.len();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), before);
    }
}
