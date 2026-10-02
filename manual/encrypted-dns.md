# Encrypted DNS

The server answers DNS over TLS (DoT) on port 853, which is what Android calls Private DNS. A
phone set to use it gets its answers through an encrypted connection, at home and away from it.
You give the server a certificate and the addresses to listen on, and you choose which clients it
resolves names for. Nobody on the path between the phone and the server can then read the names
the phone asks for, or answer in the server's place. The server itself still sees each name, and so
does the upstream it asks.

This page sets it up end to end: three settings and a choice of clients, a certificate from certbot,
the forward on your router, and a phone. Each setting has its row in "DNS over TLS" in
[configuration.md](configuration.md).

## What you need

- A host name that resolves to your home address from outside, such as `dns.example.net`. A phone
  checks that the certificate names the host name it was given, so an address alone does not work.
- A certificate for that name, and its private key, as two PEM files. certbot makes both, and the
  next part shows how.
- Port 853 over TCP forwarded from your router to the machine that runs the server.

## The settings

All four go in `node.toml`, because a certificate names one machine. The first three turn DoT on.
The fourth is the choice of clients, and its default holds your own networks alone. The example
opens it to everybody, which a phone away from home needs. "What a stranger gets" below says what
that costs before you copy it.

```toml
tls_listen = ["192.168.1.2:853"]
tls_certificate_file = "/etc/letsencrypt/live/dns.example.net/fullchain.pem"
tls_private_key_file = "/etc/letsencrypt/live/dns.example.net/privkey.pem"
encrypted_allow_recursion = ["0.0.0.0/0", "::/0"]
```

`tls_listen` names an address of this machine, as `listen` does. Use the address your router
forwards to. A TLS address cannot use port 53, which carries plain DNS. If you leave the port out, it is 853.

The two files are read where they are. The server never copies the key, so a backup of the server
does not hold it. Each path must be absolute.

`encrypted_allow_recursion` says which clients over TLS the server resolves names for. A phone away from home arrives from an address that nobody knows in advance, so the list has
to hold everybody. That list does not touch plain DNS on port 53, which keeps reading
`allow_recursion`. "What a stranger gets" below says what the open list gives away.

Save the file. The server applies the change at once, and the address starts to answer. A file it
refuses changes nothing, and the refusal names the setting.

## A certificate from certbot

certbot gets a certificate from Let's Encrypt. Any way that proves you own the name works. A DNS
challenge needs no open port, which suits a server that answers only on 853.

```bash
sudo certbot certonly --manual --preferred-challenges dns -d dns.example.net
```

certbot keeps the files under `/etc/letsencrypt/live/dns.example.net/`, readable by root alone. The
server runs as the `ariadne` account. Give that group read access to the key, and a way through the
four directories on the path to it:

```bash
cd /etc/letsencrypt
sudo chgrp ariadne live archive live/dns.example.net archive/dns.example.net
sudo chmod 0750 live archive live/dns.example.net archive/dns.example.net
sudo chgrp ariadne /etc/letsencrypt/archive/dns.example.net/privkey*.pem
sudo chmod 0640 /etc/letsencrypt/archive/dns.example.net/privkey*.pem
```

The files under `live/` are links into `archive/`, and the server judges the file a link points
to. Each file must belong to root or to `ariadne`. The key must give nothing to other users and no
write to its group, so `0640` passes. The certificate must give write to nobody but its owner.
A file that breaks a rule refuses the change, and [A certificate file the server will not take](troubleshooting.md#a-certificate-file-the-server-will-not-take)
lists every reason.

When certbot renews the certificate, it gives the new key the group and the group mode of the old
one. certbot does this from version 0.29.0 on. The server reads both files every hour, so a renewal serves within the hour, with nothing to
restart.

### In a container

Mount the directory that holds the files, read-only, at the same path, and let the container's user
read the key through its group. A host that runs only the container has no `ariadne` group. Make one
first with `sudo groupadd ariadne`, then run the four commands above.

```bash
docker run -d --name ariadne --restart unless-stopped \
  --network host --cap-add NET_BIND_SERVICE \
  --group-add "$(getent group ariadne | cut -d: -f3)" \
  -v /etc/letsencrypt:/etc/letsencrypt:ro -v ./data:/data ariadne:local
```

The container runs as uid 65532, so the owner rule passes through root, which owns the files. The
`--group-add` gives that user the group you granted above. Port 853 is below 1024, so it needs the
same right as port 53. The binary in the image carries it, and `--cap-add` keeps it allowed where a
setup drops the rest.

## The router

Forward TCP port 853 from the outside to the address in `tls_listen`. DoT uses TCP alone, so
there is no UDP rule to add.

Do not forward port 53. A forward of plain DNS turns the server into an open resolver. Anybody can
then use it to flood a third party with answers, because nothing proves where a UDP query came from.
`encrypted_allow_recursion` stays out of that, and only while port 53 stays closed to the outside.

## The phone

### Android

On Android, open Settings, then Network and internet, then Private DNS. The labels differ between
makers. If you do not find the entry, search Settings for "Private DNS". Choose "Private DNS
provider hostname", and type the host name, `dns.example.net`. Android asks the server on port 853
and checks the certificate. If either fails, Android shows an error under the setting.

### iPhone and iPad

iOS has no setting in its Settings app for DNS over TLS. It takes a configuration profile instead,
from iOS 14 on. Save
this as `ariadne-dot.mobileconfig`, with your host name in `ServerName`:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>PayloadContent</key>
  <array>
    <dict>
      <key>DNSSettings</key>
      <dict>
        <key>DNSProtocol</key>
        <string>TLS</string>
        <key>ServerName</key>
        <string>dns.example.net</string>
      </dict>
      <key>PayloadDisplayName</key>
      <string>Ariadne DNS over TLS</string>
      <key>PayloadIdentifier</key>
      <string>net.example.dns.ariadne.dot</string>
      <key>PayloadType</key>
      <string>com.apple.dnsSettings.managed</string>
      <key>PayloadUUID</key>
      <string>6F1A2B3C-4D5E-4F60-8A71-92B3C4D5E6F7</string>
      <key>PayloadVersion</key>
      <integer>1</integer>
    </dict>
  </array>
  <key>PayloadDisplayName</key>
  <string>Ariadne DNS</string>
  <key>PayloadIdentifier</key>
  <string>net.example.dns.ariadne</string>
  <key>PayloadType</key>
  <string>Configuration</string>
  <key>PayloadUUID</key>
  <string>0A1B2C3D-4E5F-4061-8273-94A5B6C7D8E9</string>
  <key>PayloadVersion</key>
  <integer>1</integer>
</dict>
</plist>
```

Send the file to the phone with AirDrop, or open it in Safari. Install it under Settings, then
General, then "VPN & Device Management". To stop, remove the profile on the same page.

The profile names no address, so iOS looks the host name up through its usual resolver first. The
name must therefore resolve to your home address from outside. A second profile installed beside
this one needs its own values in both places for `PayloadIdentifier` and for `PayloadUUID`. iOS
knows a profile by its `PayloadIdentifier`, so a second profile with the same one replaces this
one. `uuidgen` prints a new UUID.

The query log names the phone's queries with the transport `tls`. [query-log.md](query-log.md) says
how to read it back.

## Check it

Ask the server over TLS from a machine outside your network. Inside it, many routers do not send the
public address back in, so name the address of `tls_listen` after `@` there instead.
`+tls-ca` makes each tool check the certificate against the system's trusted authorities, and
`+tls-hostname` names the host name the certificate must hold. dig 9.18 and later speaks
DoT. The dig that macOS ships does not, and `kdig` from Knot does.

```bash
dig +tls-ca +tls-hostname=dns.example.net @dns.example.net example.com A
kdig +tls-ca +tls-hostname=dns.example.net @dns.example.net example.com A
```

`ariadne health` lists the certificate under `certificates`. Its `state` is one of four words. `ok` is a
certificate in order, and `expires_soon` expires inside 14 days. `reload_failed` says that the last
hourly read was refused, and `expired` is a certificate past its date. Where two hold, the worse one
shows: `expired`, then `reload_failed`, then `expires_soon`. The entry also
names the file and the time the certificate expires.

```bash
sudo ariadne health --json
```

Three metrics follow the transport. `dns_tls_certificate_expiry_seconds` is the Unix time at which
the certificate expires. `dns_tls_handshake_failures_total` counts the connections that did not finish
the handshake, by `reason`: `timeout`, `protocol` or `eof`. `dns_tcp_connections_open` counts the
open connections by `transport`, `tcp` or `tls`.

## What a stranger gets

With `encrypted_allow_recursion` open to everybody, anybody who finds the address and the name can
use the server as you do. That gives them three things:

- The resolver. They can ask any name, and the cache answers them as it answers you.
- Your blocking. A name you block is blocked for them too, and what the server answers for it
  tells them which lists you use.
- Your local zones. The server answers its own zones to every client, so a stranger can ask for the
  names of the machines on your network.

The rate limits apply to every client, so one stranger cannot make the server do much work. Nobody
can forge an address over TLS, because the TCP handshake proves the address first. So nobody can
make the server send its answers to a third party.

If the zones hold names you want to keep, keep the list closed. List the networks your phone uses
instead, such as the range of your mobile carrier. The phone then loses the server on any other
network.

## When it does not answer

- The phone says it cannot connect. Check the router forward first, from outside your network:
  `kdig +tls @dns.example.net example.com`. Then check that `tls_listen` names the address the router
  forwards to.
- The phone says the certificate is not valid. The host name on the phone must be a name the
  certificate holds. `ariadne health` shows whether the certificate expired.
- A query gets REFUSED. The client's address is outside `encrypted_allow_recursion`.
- The change was refused. The refusal names the setting or the file. [A certificate file the server
  will not take](troubleshooting.md#a-certificate-file-the-server-will-not-take) covers every
  refusal of the two files.
