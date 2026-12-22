---
title: Filters and native rules
description: Built-in service matchers, PortSentry history input and bounded native JSON rules.
sidebar_position: 2
category: Reference
audience: operator
last_verified: 2026-11-15
---

fail2zig ships compiled built-in service filters and supports bounded custom
JSON rules through `rule_files`. Built-in names accept hyphen/underscore aliases.
A service name does not establish equivalence with a fail2ban filter of the same name.

The examples below are matcher-oriented starting points. Verify your actual log
format and time contract with `fail2zig rule-test`; file jails need an explicit
`timestamp`.

The timestamp contract decides what the filter sees. With `syslog` or `iso8601`
the daemon strips the line's prefix and matches the message body; with `undated`
it matches the whole line. The `sshd` patterns are anchored at the start of the
body, so an `auth.log` line with its syslog prefix does not match under `undated`.
`rule-test --service <name>` defaults to `syslog` for every filter except
`portsentry`, `apache-*` and `nginx-*`, so an example line shown here without a
prefix needs `--timestamp undated`. That default looks the name up exactly:
`--service nginx_http_auth` gets `syslog`, so pass `--timestamp` with an
underscore alias.

Addresses that can never be enforced are never banned: `0.0.0.0/8`,
`127.0.0.0/8`, `::` and `::1`. The file examples use `undated` deliberately, so select a dated contract
when your input provides appropriate event timestamps. Validation does not prove
live source readiness. Keep default loopback ignores in all enforcing examples.

### Which address counts

On the supported formats below, a service filter takes the peer from the field
the producer writes for the connection. If the record lacks that field or leaves
its identity ambiguous, the failure does not count. A user name, request path
or email address can contain another address without making it the peer.
Apache reads the client field before the diagnostic. In nginx, the client field
follows the module message. Once that field is identified, a copy of its label
in the request path or referrer has no effect. In Dovecot login, Courier login
and MySQL denial records, user text can precede the peer. A repeated peer
marker in those fields prevents the failure from counting.

This rule assumes each input record is one complete event from the configured
producer and the log format includes its peer field. This matters for nginx
error files. Client-controlled text can introduce a newline, and the next
physical line can look like a separate nginx error. The file watcher cannot
establish the origin of that line. For enforcing jails, use a source that
preserves the boundary of each producer event. [nginx security advisory](https://nginx.org/en/security_advisories.html) · [nginx error-log framing](https://trac.nginx.org/nginx/ticket/512)

---

## SSH

### `sshd`

**What it matches:** Supported OpenSSH failure-message forms, including password,
invalid-user, PAM, protocol and authentication-limit messages. This is a format
contract, not qualification of every OpenSSH version or distribution.

The SSH matcher reads the connection address in the supported OpenSSH message.

**Log file:**

| Distribution                | Path                                                           |
| --------------------------- | -------------------------------------------------------------- |
| Debian, Ubuntu              | `/var/log/auth.log`                                            |
| RHEL, Fedora, CentOS, Rocky | `/var/log/secure`                                              |
| systemd journal             | `source = "journald"`; `auto` picks it when no configured `logpath` exists and `/usr/bin/journalctl` is present |

**Example matching lines** (taken from filter test suite):

```text
Failed password for root from 192.168.1.100 port 43210 ssh2
Failed password for invalid user admin from 10.0.0.1 port 22 ssh2
Invalid user testuser from 203.0.113.50 port 54321
Connection closed by authenticating user root 45.227.253.98 port 11111 [preauth]
Disconnected from authenticating user root 45.227.253.98 port 11111 [preauth]
error: PAM: Authentication failure for root from 1.2.3.4
Received disconnect from 192.0.2.10 port 22:11: Bye Bye [preauth]
Bad protocol version identification 'GET / HTTP/1.0' from 1.2.3.4 port 55678
maximum authentication attempts exceeded for root from 198.51.100.1 port 22 ssh2
```

**Recommended jail settings:**

```toml
[jails.sshd]
enabled  = true
filter   = "sshd"
source = "journald"
maxretry = 3      # SSH is high-value; tighten the threshold
```

fail2zig finds the standard SSH programs itself, so this jail does not set
`journal_executables`. If your jail already sets it, keep the line as it is.
Adding, removing or changing it on an existing installation makes the next start
fail with `RetryGenerationMismatch` until you restore the previous value. A
nonstandard SSH installation needs
[the explicit list](config.md#source-and-time-contracts).

When to tune: Lower `maxretry` to 2 on servers that see constant brute-force
volume.

---

## Web

For the address-first access logs below, use `timestamp = "undated"`.
fail2zig counts events when it reads them. The `common_log` time setting
expects a bracketed timestamp at the start of the record. It rejects these
logs because the peer comes first.

The access-log filters read the numeric peer from the first field. They
check the raw path up to the first `?` and ignore the query string, referrer
and user agent. For example, a 404 for `/blog/wp-login.php?next=home` counts.
A 404 for `/help?next=/wp-login.php` does not.

### WordPress

fail2zig has no WordPress filter. WordPress answers a failed login with
status 200 and writes no log line for it, so no filter can count login
failures on a live site. fail2zig counts the requests that the web server
itself rejects:

| Web server setup | Filter that counts it |
|---|---|
| nginx denies `/xmlrpc.php` and answers 403 | [`nginx-botsearch`](#nginx-botsearch) |
| nginx rate limits `/wp-login.php` with a per-client `limit_req` zone | [`nginx-limit-req`](#nginx-limit-req) |
| nginx basic authentication in front of `/wp-login.php` | [`nginx-http-auth`](#nginx-http-auth) |
| Apache Basic or Digest authentication in front of `/wp-login.php` | [`apache-auth`](#apache-auth) |

[`apache-badbots`](#apache-badbots) counts 404 only, so a 403 from Apache
for a denied `/xmlrpc.php` does not count. Jetpack and the WordPress mobile
apps use `/xmlrpc.php`; allow their addresses in the web server before
denying it.

### `nginx-http-auth`

**What it matches:** nginx basic authentication failures from the nginx error log.
An unknown user or a password mismatch counts. A request without credentials
can be the first step of a successful login, so it does not count.

The peer is the numeric `client:` field that nginx appends to the error message.
The peer is the first `client:` field after the password filename's closing
quote. Request, host and referrer text after that field is never read for an
address. A filename that itself contains `", client: ` belongs to a file the
operator named, and its first such field is taken as the peer. When truncation
could hide the end of a user name, filename or address, the failure does not
count. [nginx basic authentication](https://nginx.org/en/docs/http/ngx_http_auth_basic_module.html#auth_basic_user_file)

**Log file:** `/var/log/nginx/error.log`

**Example matching lines:**

```text
2026/12/18 04:06:10 [error] 3186893#3186893: *4 user "other" was not found in "/etc/nginx/htpasswd", client: 192.0.2.85, server: local.invalid, request: "GET /basic/index.html HTTP/1.1", host: "local.invalid"
2011/11/04 14:01:22 [error] 26969#0: *6 user "alice": password mismatch, client: 198.51.100.32, server: site.example, request: "GET /guides/index.html HTTP/1.1", host: "site.example", referrer: "http://site.example/report/chapter-1.html"
```

**File jail example.** Enforcing from this file requires [trusted event boundaries](#which-address-counts).

```toml
[jails.nginx-http-auth]
enabled  = true
filter   = "nginx-http-auth"
source = "file"
timestamp = "undated"
logpath  = ["/var/log/nginx/error.log"]
maxretry = 5
```

---

### `nginx-limit-req`

**What it matches:** nginx rejections for exceeding a request rate or a
concurrent connection limit. Delays and dry runs do not count.

Use a log that contains only per-client limit events for enforcement. The
filter accepts all zone names. With a [server-wide limit](https://nginx.org/en/docs/http/ngx_http_limit_req_module.html#limit_req),
one client can exhaust the budget and another client's first request can
trigger the rejection.

The peer is the numeric `client:` field following the rate-limit message and zone.

**Log file:** `/var/log/nginx/error.log`

**Example matching lines:**

```text
2015/06/13 04:20:00 [error] 120315#0: *32086 limiting requests, excess: 1.000 by zone "mylimit", client: 192.0.2.41, server: example.org, request: "GET / HTTP/1.0", host: "example.org"
```

**File jail example.** Enforcing from this file requires [trusted event boundaries](#which-address-counts).

```toml
[jails.nginx-limit-req]
enabled  = true
filter   = "nginx-limit-req"
source = "file"
timestamp = "undated"
logpath  = ["/var/log/nginx/error.log"]
maxretry = 10     # rate-limit bursts are common; tune to your traffic baseline
findtime = 60
```

When to tune: If legitimate users behind NAT trigger rate limits,
increase `maxretry` or add their shared egress IP to `ignoreip`. Reduce
`findtime` to 60 seconds if you want to catch rapid bursts rather than
sustained traffic.

---

### `nginx-botsearch`

**What it matches:** Requests with status 403 or 404 for paths containing
`/wp-login`, `/xmlrpc`, `/phpmyadmin`, `/.env` or `/.git`. The fragment must
end the path or be followed by `/` or `.`. A partial name such as `/.envoy`
does not count or hide a later `/.env` in the same path.

**Log file:** `/var/log/nginx/access.log`

**Example matching lines:**

```text
1.2.3.4 - - [21/Apr/2026:12:00:00 +0000] "GET /wp-login.php HTTP/1.1" 404 162
203.0.113.50 - - [21/Apr/2026:12:00:00 +0000] "POST /wordpress/wp-login.php HTTP/1.1" 404 500
1.2.3.4 - - [21/Apr/2026] "POST /xmlrpc.php HTTP/1.1" 404 162
9.9.9.9 - - [21/Apr/2026] "GET /phpmyadmin/ HTTP/1.1" 404 0
5.6.7.8 - - [21/Apr/2026] "GET /.env HTTP/1.1" 404 0
1.2.3.4 - - [21/Apr/2026] "GET /.git/config HTTP/1.1" 404 0
```

**Recommended jail settings:**

```toml
[jails.nginx-botsearch]
enabled  = true
filter   = "nginx-botsearch"
source = "file"
timestamp = "undated"
logpath  = ["/var/log/nginx/access.log"]
maxretry = 2      # even one probe is suspicious; two is a pattern
findtime = 3600   # wide window — bots may space probes out
```

---

### `apache-auth`

**What it matches:** Apache httpd Basic authentication failures (AH01617),
Basic unknown-user errors (AH01618) and Digest password mismatches (AH01792
and AH01794). The filter also accepts the older messages without IDs. Apache
writes the peer in the bracketed `[client address:port]` field. Older Apache
logs use `[client address]`. With `mod_remoteip`, the address Apache writes
depends on its trusted-proxy configuration. [Apache ErrorLogFormat](https://httpd.apache.org/docs/2.4/mod/core.html#errorlogformat) · [mod_remoteip](https://httpd.apache.org/docs/2.4/mod/mod_remoteip.html)

**Log file:** `/var/log/apache2/error.log` (Debian/Ubuntu); `/var/log/httpd/error_log` (RHEL)

**Example matching lines:**

```text
[client 192.0.2.10:54321] AH01618: user alice not found: /private
[client 192.0.2.10:54321] AH01617: user alice: authentication failure for "/private": Password Mismatch
[client 192.0.2.10:54321] AH01792: user alice: password mismatch: /private
```

These examples use Apache's published 2.4 messages and start at the client
field. [Apache error catalog](https://cwiki.apache.org/confluence/spaces/HTTPD/pages/115522360/ListOfErrors)

**Recommended jail settings:**

```toml
[jails.apache-auth]
enabled  = true
filter   = "apache-auth"
source = "file"
timestamp = "undated"
logpath  = [
    "/var/log/apache2/error.log",
    "/var/log/httpd/error_log",
]
maxretry = 5
```

---

### `apache-badbots`

**What it matches:** Requests with status 404 for paths containing
`/wp-login` or `/xmlrpc`. The same path boundaries as
[`nginx-botsearch`](#nginx-botsearch) apply. Both common and combined logs
work when the first field is the peer address. Existing jails keep the name
`apache-badbots`. Crawler names no longer count toward a ban.

**Log file:** `/var/log/apache2/access.log` (Debian/Ubuntu); `/var/log/httpd/access_log` (RHEL)

**Example matching lines:**

```text
192.0.2.85 - - [18/Dec/2026:04:07:00 +0000] "GET /blog/wp-login.php HTTP/1.1" 404 162 "-" "browser"
2001:db8::85 - - [18/Dec/2026:04:07:00 +0000] "GET /xmlrpc.php HTTP/1.1" 404 162
```

**Recommended jail settings:**

```toml
[jails.apache-badbots]
enabled  = true
filter   = "apache-badbots"
source = "file"
timestamp = "undated"
logpath  = [
    "/var/log/apache2/access.log",
    "/var/log/httpd/access_log",
]
maxretry = 2
```

---

### `apache-overflows`

**What it matches:** Apache error-log diagnostics for invalid URIs, oversized
request lines (414) and errors reading request headers. The peer comes from
Apache's bracketed client field before the diagnostic.

Apache 2.4.72 logs the request-line limit (`AH00565`) and header-size limit
(`AH00561`) at `info`. The default [`LogLevel warn`](https://httpd.apache.org/docs/2.4/mod/core.html#loglevel)
omits both. Check which messages your server emits and whether legitimate
clients exceed those limits before enabling bans.

**Log file:** `/var/log/apache2/error.log` (Debian/Ubuntu); `/var/log/httpd/error_log` (RHEL)

**Example matching lines:**

```text
[Fri Feb 13 13:54:00.615892 2015] [core:info] [pid 7227:tid 140524568680192] [client 2001:db8::1:54944] AH00560: Request header exceeds LimitRequestFieldSize after merging: If
[Fri Dec 18 04:23:10.663852 2026] [core:info] [pid 3190257:tid 3190257] [client 192.0.2.85:51331] AH00565: request failed: client's request-line exceeds LimitRequestLine (longer than 8190)
```

Apache's default 2.4 format appends the port to an IPv6 address. In the first example the peer
is `2001:db8::1` and the port is `54944`. [Producer log excerpt](https://issues.apache.org/jira/browse/SVN-4557)

**Recommended jail settings:**

```toml
[jails.apache-overflows]
enabled  = true
filter   = "apache-overflows"
source = "file"
timestamp = "undated"
logpath  = [
    "/var/log/apache2/error.log",
    "/var/log/httpd/error_log",
]
maxretry = 2
```

---

## Mail

These jails read a log file. Debian 12 and later do not install a syslog daemon
by default, so `/var/log/mail.log` exists only after you install one, such as
`rsyslog`.

### `postfix`

**What it matches:** Two kinds of record from Postfix `smtpd` and `postscreen`:

- **Refused recipients.** A `RCPT` or `VRFY` command refused with a permanent
  (5xx) reply, whether or not the message already has a queue ID. A relay
  attempt also counts when Postfix refuses it with its default
  `454 4.7.1 ... Relay access denied`.
- **Failed logins.** A `SASL ... authentication failed` warning. It does not
  count when the reason shows that no password was checked:
  `Invalid authentication mechanism`, `no mechanism available` or
  `generic failure`.

The peer is the address inside `hostname[address]` in the SMTP client field,
which can also include a port after the closing bracket. In a postscreen
record the field is `[address]:port`.

Temporary (4xx) refusals do not count, because the reply asks the client to try
again. They include greylisting, failed lookups and the `450 4.3.2` that
[postscreen](https://www.postfix.org/POSTSCREEN_README.html) gives a good server on
its first visit when deep protocol tests are on. With
`reject_unknown_client_hostname`, Postfix also replies 450 by default to a client
whose reverse DNS does not match. To count those refusals, set
[`unknown_client_reject_code`](https://www.postfix.org/postconf.5.html#unknown_client_reject_code)
to 550 in Postfix.

A dropped connection does not count by itself, since clients also disconnect
without `QUIT` after a successful login.

`Connection lost to authentication server` counts as a failed login. Postfix
logs it when Dovecot takes more than ten seconds to answer, which happens to
clients that keep sending wrong passwords. It logs the same text when Dovecot
stops, so an outage can count against a client with the right password.

**Log file:** `/var/log/mail.log` (Debian/Ubuntu); `/var/log/maillog` (RHEL)

**Example matching lines:**

```text
2026-12-22T01:36:58.625161+00:00 mail postfix/submission/smtpd[176]: warning: unknown[192.0.2.14]: SASL PLAIN authentication failed: (reason unavailable), sasl_username=reader
2026-12-22T01:36:58.625358+00:00 mail postfix/smtpd[157]: B49ECFE: reject: RCPT from unknown[192.0.2.6]: 550 5.1.1 <a1@example.test>: Recipient address rejected: User unknown in local recipient table; from=<sender@example.net> to=<a1@example.test> proto=ESMTP helo=<client.example.net>
```

**Recommended jail settings:**

```toml
[jails.postfix]
enabled  = true
filter   = "postfix"
source = "file"
timestamp = "undated"
logpath  = [
    "/var/log/mail.log",
    "/var/log/maillog",
]
maxretry = 5
findtime = 600
```

When to tune: Mail servers legitimately see high reject rates from misconfigured
senders. Consider raising `maxretry` to 10 if you're seeing legitimate MTA IPs
getting banned. Add well-known transactional mail provider IP ranges to
`ignoreip` if needed.

---

### `dovecot`

**What it matches:** Failed logins on Dovecot IMAP, POP3, ManageSieve and
submission. Dovecot writes one record when the connection ends, `Login aborted`
in 2.4 and `Disconnected` or `Aborted login` in 2.3. It counts when the reason
is `auth failed`, or when a Dovecot proxy reports that the destination refused
the login. A connection counts once however many passwords it tried.

Disconnects without a login attempt, canceled logins and TLS errors do not
count. Neither does a wrong password followed by a successful login on the same
connection.

With PAM and `auth_verbose = yes`, Dovecot 2.3 also logs a
`pam_authenticate() failed` record for each attempt. That record counts in
addition to the one above.

The address comes from one of two places:

- Login records use the comma-separated `rip=` field.
- PAM worker records use the address after the user name in `pam(user,address)` or
  `pam(user,address,<session>)`.

The login log format must emit a nonempty `rip` from Dovecot's `remote_ip` for each
event used for enforcement. Dovecot omits empty elements. If a custom
layout omits the real address and prints unescaped user text in its place,
the resulting line can be indistinguishable from one with a genuine peer.
That layout is unqualified. [Dovecot login log format](https://doc.dovecot.org/latest/core/summaries/settings.html#login_log_format_elements)

**Log file:** `/var/log/mail.log` (Dovecot typically writes to the same log as Postfix)

**Example matching lines:**

```text
2026-12-22T01:36:58.711514+00:00 mail dovecot: imap-login: Login aborted: Logged out (auth failed, 1 attempts in 4 secs) (auth_failed): user=<reader>, method=PLAIN, rip=192.0.2.29, lip=192.0.2.1, session=<KJItFy9jK6bAAAId>
Sep 05 13:49:47 imap-login: Info: Disconnected (auth failed, 1 attempts in 6 secs): user=<reader@example.org>, method=PLAIN, rip=192.0.2.21, lip=192.0.2.21, secured
```

**Recommended jail settings:**

```toml
[jails.dovecot]
enabled  = true
filter   = "dovecot"
source = "file"
timestamp = "undated"
logpath  = ["/var/log/mail.log"]
maxretry = 5
```

---

### `courier`

**What it matches:** Courier IMAP and POP3 `LOGIN FAILED` records and SMTP
535 authentication failures. IMAP and POP3 use the bracketed `ip=[address]`
field. A `LOGIN FAILED` record can put the address first or precede it with
`user=NAME, ` or `method=TOKEN, `. The matcher also accepts
`imaplogin: FAILED` with the same peer field. SMTP uses the comma-delimited
`relay=` field immediately after `error,`.

**Log file:** Courier writes to syslog; path depends on your syslog configuration.
Common paths: `/var/log/mail.log`, `/var/log/courier/errors`.

**Example matching lines:**

```text
Nov 20 00:16:24 mail.example imapd: LOGIN FAILED, ip=[::ffff:192.0.2.21]
Mar 12 16:20:46 mail.example pop3d-ssl: LOGIN FAILED, user=reader, ip=[::ffff:198.51.100.22]
```

**Recommended jail settings:**

```toml
[jails.courier]
enabled  = true
filter   = "courier"
source = "file"
timestamp = "undated"
logpath  = ["/var/log/mail.log"]
maxretry = 5
```

Courier can log IPv4 addresses in IPv6 notation (`::ffff:192.0.2.21`). fail2zig
canonicalizes these to their IPv4 form at the parse boundary, so they will be
tracked and banned as IPv4 addresses and will match IPv4 CIDR entries in `ignoreip`.

---

## DNS

### `named-refused`

**What it matches:** Queries that BIND (named) refuses. The records are
`query … denied`, `query (cache) … denied` and `query failed (REFUSED)`. The
address immediately before `#port` in the initial `client` field is the peer. A
hexadecimal client-object identifier can precede it. Denied zone transfers and
denied dynamic updates do not count.

**Before you enforce:** Keep this jail log-only on a server that the internet can
reach. Anyone can forge the source address of a UDP query, and BIND's record does
not say whether the query used UDP or TCP. With `enforce = true` and the limits
below, ten forged packets in a minute can ban an address that never contacted
your server, on every port. Use BIND's
[`rate-limit`](https://bind9.readthedocs.io/en/stable/reference.html#response-rate-limiting)
option there instead, and enforce only on a network that blocks forged source
addresses.

Real resolvers are refused too. This happens when a domain still points to your
server but the server no longer hosts it. A ban would also stop those resolvers
from looking up the zones that you do host.

**Log file:** A file that BIND writes itself. On Debian 13, BIND logs to the
systemd journal by default, and this filter cannot read the journal. To make BIND
write the file:

1. Create a directory that BIND can write to. This command is for Debian, where
   BIND runs as `bind`:

   ```bash
   sudo install -d -o bind -g bind -m 0755 /var/log/named
   ```

2. Add this block to the BIND configuration. If the configuration already has a
   `logging` block, add the channel and the category to that block, because BIND
   accepts only one.

   ```text
   logging {
       channel refused_queries {
           file "/var/log/named/default" versions 3 size 30m;
           print-time yes;
           print-category yes;
           print-severity yes;
       };
       category security { refused_queries; default_syslog; };
   };
   ```

3. Check the configuration and load it:

   ```bash
   sudo named-checkconf && sudo systemctl reload named
   ```

Send only the `security` category to this file. With `querylog yes`, BIND adds a
`query failed (REFUSED)` record in the `query-errors` category, so a file that
holds both categories counts most refusals twice.

A server with `recursion no` writes no `security` record when it refuses a name
outside its zones. To count those refusals, set `querylog yes` and send
`query-errors` to the file instead of `security`.

**Example matching lines:**

```text
Dec 19 11:59:46 dns1 in.named[9654]: client 192.0.2.41#53: query (cache) denied
Apr 25 14:51:38 dns2 named[184617]: client @0x7f20082400b8 198.51.100.41#50112 (host.example.net): query (cache) 'host.example.net/AAAA/IN' denied (allow-query-cache did not match)
```

**Recommended jail settings:**

```toml
[jails.named-refused]
enabled  = true
filter   = "named-refused"
source = "file"
timestamp = "undated"
logpath  = ["/var/log/named/default"]
maxretry = 10
findtime = 60
enforce  = false  # log-only: a UDP source address can be forged
```

Keep `timestamp = "undated"` for a file that BIND writes. The `iso8601` setting
rejects those lines, even when BIND uses `print-time iso8601`.

When to tune: Run `sudo fail2zig history --jail named-refused` to see which clients
reach the limit. One lookup can count twice, because many clients ask for the
IPv4 and the IPv6 address of a name in separate queries.

---

## FTP

### `vsftpd`

**What it matches:** Native vsftpd login failures. The peer is the quoted address
that follows `FAIL LOGIN: Client`. A free-text `Authentication failed for … from …`
message lacks that peer field and does not count.

**Log file:** `/var/log/vsftpd.log`

Two vsftpd settings leave failed logins out of this file:

- `xferlog_std_format=YES` writes only the transfer log, which has no login
  records. Add `dual_log_enable=YES` to write both logs. The configuration that
  Red Hat packages sets `xferlog_std_format=YES`.
- `userlist_enable=YES` refuses listed names before the password. By default
  those refusals are not logged.

**Example matching lines:**

```text
Mon Jun 20 05:26:11 2016 [pid 6759] [administrator] FAIL LOGIN: Client "::ffff:192.0.2.25"
```

**Recommended jail settings:**

```toml
[jails.vsftpd]
enabled  = true
filter   = "vsftpd"
source = "file"
timestamp = "undated"
logpath  = ["/var/log/vsftpd.log"]
maxretry = 5
```

---

### `proftpd`

**What it matches:** Three kinds of record, over FTP and over SFTP through
`mod_sftp`:

- **Unknown users.** `no such user`.
- **Failed logins.** `USER <name> (Login failed): <reason>`, when the reason is a
  wrong password, an unknown user or an account the server does not admit:
  expired, disabled, listed in `ftpusers`, or denied by a `<Limit>` rule. A user
  name that is too long and `Max authentication service attempts reached` also
  count.
- **Denied root logins.** `SECURITY VIOLATION: Root login attempted`.

The peer is the bracketed address in ProFTPD's session prefix,
`server (remote-name[address])`. A diagnostic with only a trailing
`from <IP>` does not establish the session peer.

ProFTPD writes `(Login failed)` for other reasons too. These do not count:

- **SSH keys.** `mod_sftp` logs one failure for every key that the account does
  not list. An SSH client offers its keys one after another, so a person with
  several keys can fail a few times and then log in. A client that offers only
  wrong keys never counts.
- **Server faults,** such as `Unavailable authentication service`. ProFTPD could
  not check the login.
- **A correct password that is not enough,** such as
  `New authentication token required` or `Invalid shell`.

With the optional `mod_sftp_pam` module, a wrong password sent through
keyboard-interactive login is logged as `PAM authentication error`. This filter
does not read that record.

**Log file:** `/var/log/proftpd/proftpd.log` or `/var/log/auth.log` depending on
ProFTPD's `SystemLog` directive.

**Example matching lines:**

```text
ftp.example (192.0.2.31[192.0.2.31]) - no such user 'reader'
Nov 12 13:21:01 host.example proftpd[19260] ftp.example (198.51.100.32[198.51.100.32]): USER guest: no such user found from 198.51.100.32 [198.51.100.32] to 192.0.2.1:21
2026-12-22 02:30:37,928 host.example proftpd[305] ftp.example (192.0.2.33[192.0.2.33]): USER reader (Login failed): Incorrect password
```

**Recommended jail settings:**

```toml
[jails.proftpd]
enabled  = true
filter   = "proftpd"
source = "file"
timestamp = "undated"
logpath  = ["/var/log/proftpd/proftpd.log"]
maxretry = 5
```

---

## Database

### `mysqld-auth`

**What it matches:** Local MySQL and MariaDB authentication denials. The peer is
the quoted numeric host in `'user'@'host'`. Outbound replication diagnostics
can quote another server's login error and do not count. A host name or an
address following only `from '` does not identify a numeric login peer.

**Log file:** `/var/log/mysql/error.log` (Debian/Ubuntu);
`/var/log/mysqld.log` (RHEL); MariaDB: `/var/log/mariadb/mariadb.log`

**Server settings:** With default settings, a failed login can be missing from the
log or can lack the client's address. Set these options in the `[mysqld]` section
of the server configuration, then restart the server.

| Server | Setting | Reason |
| --- | --- | --- |
| MySQL | `log_error_verbosity = 3` | The default value, 2, leaves out failed logins. |
| MariaDB on Debian | `log_error = /var/log/mysql/error.log` | MariaDB logs to the systemd journal there, and this filter cannot read the journal. |
| Both | `skip_name_resolve = ON` | The server otherwise logs a client's host name when it finds one. A record without the address does not count. |

Debian's MariaDB package does not create the log directory. Create it before you
restart the server:

```bash
sudo install -d -o mysql -g adm -m 2750 /var/log/mysql
```

Before you set `skip_name_resolve`, check your accounts. An account that is granted
to a host name, such as `'app'@'web.example.com'`, can no longer log in.

If the server logs to a syslog file, set `timestamp` to the format of that file,
such as `iso8601`. The `undated` setting below is for the server's own error log.

**Example matching lines:**

```text
2026-12-22  4:55:11 9 [Warning] Access denied for user 'reader'@'192.0.2.51' (using password: NO)
2013-12-17T15:38:22.008027Z 11 [Note] Access denied for user 'reader'@'192.0.2.51' (using password: NO)
2026-02-25T14:32:13.747552Z 125 [Note] [MY-010926] [Server] Access denied for user 'router'@'198.51.100.51' (using password: YES)
```

**Recommended jail settings:**

```toml
[jails.mysqld-auth]
enabled  = true
filter   = "mysqld-auth"
source = "file"
timestamp = "undated"
logpath  = [
    "/var/log/mysql/error.log",
    "/var/log/mysqld.log",
    "/var/log/mariadb/mariadb.log",
]
maxretry = 5
```

When to tune: MySQL access-denied messages are also emitted for
application-level credential errors (misconfigured app connecting with wrong
password). A health check that connects without a login, such as
`mysqladmin ping`, also counts. Confirm the IPs being banned are not your own
application servers or load balancers before setting a tight `maxretry`.

---

## Scan detection

### `portsentry`

**What it matches:** Supported PortSentry v2.0.7 history records. The whole-record
matcher extracts the typed bracketed source address and preserves original event
time. Ignored, pre-threshold and sensor-blocked records are excluded: a record
matches only when it ends with `ignored: [false] triggered: [true] noblock:
[true] blocked: [false]`.

**Log source:** The PortSentry history file, conventionally `/var/log/portsentry.log`,
with `source = "file"` and `timestamp = "iso8601"`. Syslog, stdout and journal
envelopes are outside this integration.

**Qualified deployment:** PortSentry v2.0.7 on Debian 13 with IPv4/IPv6 nftables
bans, expiry and restored connectivity, in `--connect` mode and in
`--stealth -m pcap -i <interface>` mode (TCP SYN, FIN, NULL and XMAS scans, and UDP). Legacy 1.2 and other 2.x versions stay unqualified. Automatic bans
cover the source across host ports and protocols.

Follow the [PortSentry setup guide](../guides/portsentry.md) for the sensor settings,
enforcing jail and validation sequence. Sensor response actions must be disabled.
PortSentry recreates its history file at every start; choose the jail's
`on_truncation` policy deliberately.

---

## Meta

### Repeat offenders

The strike ladder applies across jails. It replaced the `recidive` filter.
`rule-test --service recidive` reports the replacement and exits with status 1.
The loader warns and ignores jails selecting the former internal source.

## Summary table

| Filter             | Category | Typical log path                           |
| ------------------ | -------- | ------------------------------------------ |
| `sshd`             | SSH      | `/var/log/auth.log`, `/var/log/secure`     |
| `nginx-http-auth`  | Web      | `/var/log/nginx/error.log`                 |
| `nginx-limit-req`  | Web      | `/var/log/nginx/error.log`                 |
| `nginx-botsearch`  | Web      | `/var/log/nginx/access.log`                |
| `apache-auth`      | Web      | `/var/log/apache2/error.log`               |
| `apache-badbots`   | Web      | `/var/log/apache2/access.log`              |
| `apache-overflows` | Web      | `/var/log/apache2/error.log`               |
| `postfix`          | Mail     | `/var/log/mail.log`                        |
| `dovecot`          | Mail     | `/var/log/mail.log`                        |
| `courier`          | Mail     | `/var/log/mail.log`                        |
| `named-refused`    | DNS      | `/var/log/named/default`                   |
| `vsftpd`           | FTP      | `/var/log/vsftpd.log`                      |
| `proftpd`          | FTP      | `/var/log/proftpd/proftpd.log`             |
| `mysqld-auth`      | Database | `/var/log/mysql/error.log`                 |
| `portsentry`       | Scan detection | `/var/log/portsentry.log` (v2.0.7 history) |

## Custom native rules

A log the built-in filters do not cover can be matched with a custom rule file: a
bounded JSON description of a failing record, as a typed template or as structured
JSON, with predicates, exclusions and correlation. Rules are not regular
expressions, and fail2ban filters are not imported.

```json
{
  "id": "app-denied",
  "source": "application",
  "format": "template",
  "template": "Denied login for {user:word} from {peer:ip} port {port:uint}",
  "subject": "peer",
  "conditions": [{ "field": "port", "number": 2201 }],
  "exclude": [{ "field": "user", "text": "probe" }]
}
```

The [custom rule file reference](custom-rules.md) gives the complete format, its
limits, the file ownership requirements, a jail that uses a rule and how to test
one with `rule-test`. The [parser architecture](../architecture/parser-engine.md)
explains the boundary.
