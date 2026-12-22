#!/usr/bin/env ruby
# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (c) 2026 fail2zig maintainers
# Does:  Proves each built-in service filter attributes a failure only to the producer's own peer field and refuses ambiguous records.
# Holds: Each record requires a successful offline rule-test and one sample with the expected outcome and peer.

require_relative "../proof"

# Why: Entries keep their source file's order, so a note's "line N" names the Nth entry of its filter.
FILTERS = {
  "apache-auth" => [
    [:note, "Apache 2.0.50 error-log records, usernames and addresses anonymized: https://svn-haxx.apache.org/users/archive-2005-09/1094.shtml"],
    [:match, "192.0.2.11", "[error] [client 192.0.2.11] user alice: authentication failure for \"/repos/repos1\": Password Mismatch"],
    [:match, "192.0.2.11", "[error] [client 192.0.2.11] user test not found: /repos/repos1"],
    [:note, "Lead-supplied 2.4 forms; Apache documents the message IDs at https://cwiki.apache.org/confluence/spaces/HTTPD/pages/115522360/ListOfErrors"],
    [:match, "192.0.2.10", "[client 192.0.2.10:54321] AH01618: user alice not found: /private"],
    [:match, "192.0.2.10", "[client 192.0.2.10:54321] AH01617: user alice: authentication failure for \"/private\": Password Mismatch"],
    [:note, "Synthetic controls. The URI contains another address; the second record has no client field."],
    [:match, "192.0.2.12", "[auth_basic:error] [client 192.0.2.12:54321] AH01618: user alice not found: /peers/198.51.100.12"],
    [:miss, nil, "[auth_basic:error] AH01618: user alice not found: /audit/%5Bclient%20198.51.100.12%5D"],
    [:match, "192.0.2.13", "[client 192.0.2.13:4031] AH01618: user alice not found: /audit, referer: [client 203.0.113.13:443]"],
    [:match, "192.0.2.14", "[client 192.0.2.14:4032] AH01617: user alice: authentication failure for \"/private\": Password Mismatch, referer: [client 203.0.113.14:443]"],
    [:note, "Does:  Preserves the apache-auth input from the maintainer's 2 December 2026 review."],
    [:match, "192.0.2.1", "[auth_basic:error] [pid 1] [client 192.0.2.1:1234] AH01617: user admin: authentication failure for \"/private\": Password Mismatch, referer: [client "],
    [:match, "192.0.2.1", "[auth_basic:error] [pid 1] [client 192.0.2.1:1234] AH01617: user admin: authentication failure for \"/private/[client x\": Password Mismatch"],
    [:note, "Does:  Renders both Digest password mismatches from the Apache error catalog cited above."],
    [:match, "192.0.2.10", "[auth_digest:error] [pid 2776] [client 192.0.2.10:54321] AH01792: user alice: password mismatch: /private"],
    [:match, "192.0.2.10", "[auth_digest:error] [pid 2776] [client 192.0.2.10:54321] AH01794: user alice: password mismatch: /private"],
    [:note, "Why: The maintainer's review pairs the Basic identifier with Digest wording as a refusal control."],
    [:miss, nil, "[client 192.0.2.10:54321] AH01617: user alice: password mismatch: /private"],
  ],
  "apache-overflows" => [
    [:note, "Apache 2.2.21 OPTIONS record: https://lists.apache.org/thread/kx48w9t93vf44nbfrrk5jommmdv8k2n2"],
    [:note, "Apache 2.4 oversized-header record, Philip Martin's 13 February 2015 comment: https://issues.apache.org/jira/browse/SVN-4557"],
    [:match, "192.0.2.20", "[error] [client 192.0.2.20] Invalid URI in request OPTIONS * HTTP/1.0"],
    [:match, "2001:db8::1", "[Fri Feb 13 13:54:00.615892 2015] [core:info] [pid 7227:tid 140524568680192] [client 2001:db8::1:54944] AH00560: Request header exceeds LimitRequestFieldSize after merging: If"],
    [:note, "Lead-supplied AH00126 form with an illustrative request target: https://cwiki.apache.org/confluence/spaces/HTTPD/pages/115522360/ListOfErrors"],
    [:match, "192.0.2.10", "[client 192.0.2.10:54321] AH00126: Invalid URI in request GET /docs/% HTTP/1.1"],
    [:note, "Synthetic controls. The request contains another address; the second record has no client field."],
    [:match, "192.0.2.21", "[core:error] [client 192.0.2.21:54321] AH00126: Invalid URI in request GET /peers/198.51.100.21/% HTTP/1.1"],
    [:miss, nil, "[core:error] AH00126: Invalid URI in request GET /audit/%5Bclient%20198.51.100.21%5D/% HTTP/1.1"],
    [:match, "192.0.2.22", "[client 192.0.2.22:4031] AH00126: Invalid URI in request OPTIONS * HTTP/1.0, referer: [client 203.0.113.22:443]"],
    [:match, "192.0.2.23", "[client 192.0.2.23:4032] AH00567: request failed: error reading the headers, referer: [client 203.0.113.23:443]"],
    [:note, "Supplemental Apache 2.4 forms rendered from the error catalog: https://cwiki.apache.org/confluence/spaces/HTTPD/pages/115522360/ListOfErrors"],
    [:match, "192.0.2.24", "[client 192.0.2.24:44321] AH00561: Request header exceeds LimitRequestFieldSize: Host"],
    [:match, "192.0.2.24", "[client 192.0.2.24:44321] AH00562: Request header exceeds LimitRequestFieldSize after folding: X-Test"],
    [:match, "192.0.2.24", "[client 192.0.2.24:44321] AH00563: Number of request headers exceeds LimitRequestFields"],
    [:match, "192.0.2.24", "[client 192.0.2.24:44321] AH00564: Request header field is missing ':' separator: example"],
    [:match, "192.0.2.24", "[client 192.0.2.24:44321] AH00565: request failed: URI too long (longer than 8190)"],
    [:note, "Apache 2.4.72 on Debian 13 with core logging at info and the default request-line limit."],
    [:match, "192.0.2.85", "[Fri Dec 18 04:23:10.663852 2026] [core:info] [pid 3190257:tid 3190257] [client 192.0.2.85:51331] AH00565: request failed: client's request-line exceeds LimitRequestLine (longer than 8190)"],
    [:match, "2001:db8::85", "[Fri Dec 18 04:23:10.688688 2026] [core:info] [pid 3190257:tid 3190257] [client 2001:db8::85:51395] AH00565: request failed: client's request-line exceeds LimitRequestLine (longer than 8190)"],
    [:match, "192.0.2.24", "[client 192.0.2.24:44321] AH00566: request failed: invalid characters in URI"],
    [:match, "192.0.2.24", "[client 192.0.2.24:44321] AH00567: request failed: error reading the headers"],
    [:note, "Does:  Preserves the apache-overflows input from the maintainer's 2 December 2026 review."],
    [:match, "192.0.2.1", "[core:error] [pid 1] [client 192.0.2.1:1234] AH00126: Invalid URI in request GET /[client 203.0.113.9:1] HTTP/1.1"],
  ],
  "courier" => [
    [:note, "IMAP failure: https://sourceforge.net/p/courier/mailman/message/7635608/"],
    [:note, "POP3 failure: https://sourceforge.net/p/courier/mailman/courier-imap/thread/1111947626.4246f96a8cc37%40secure.mail.sokodo.net/?page=3"],
    [:note, "The first two records use example hosts, users and addresses. The following records are synthetic."],
    [:match, "192.0.2.21", "Nov 20 00:16:24 mail.example imapd: LOGIN FAILED, ip=[::ffff:192.0.2.21]"],
    [:match, "198.51.100.22", "Mar 12 16:20:46 mail.example pop3d-ssl: LOGIN FAILED, user=reader, ip=[::ffff:198.51.100.22]"],
    [:miss, nil, "Nov 20 00:16:24 mail.example imapd: LOGIN FAILED, ip=[::ffff:192.0.2.21], ip=[::ffff:203.0.113.41]"],
    [:miss, nil, "Mar 12 16:20:46 mail.example pop3d-ssl: LOGOUT, ip=[::ffff:198.51.100.22], user=reader ip=[::ffff:203.0.113.42]"],
    [:miss, nil, "imapd: LOGOUT, user=reader ip=[203.0.113.43], ip=[192.0.2.43]"],
    [:miss, nil, "pop3d-ssl: LOGOUT, user=reader ip=[203.0.113.44], ip=[198.51.100.44]"],
    [:note, "Does:  Preserves the anonymized Courier-IMAP 4.16.0 PLAIN failure from https://sourceforge.net/p/courier/mailman/message/33501000/"],
    [:match, "192.0.2.131", "imapd: LOGIN FAILED, method=PLAIN, ip=[::ffff:192.0.2.131]"],
  ],
  "dovecot" => [
    [:note, "Genuine line 4: https://dovecot.org/list/dovecot/2017-September/109259.html (13:49:47, Dovecot 2.2.27 on Debian 9.1)."],
    [:note, "Genuine line 5: https://dovecot.org/list/dovecot/2017-September/109259.html (13:26:06, same installation)."],
    [:note, "Mail wrapping removed. User names and both IP fields anonymized; the two IPs in each published record are equal. Lines 6 and 7 are synthetic."],
    [:match, "192.0.2.21", "Sep 05 13:49:47 imap-login: Info: Disconnected (auth failed, 1 attempts in 6 secs): user=<reader@example.org>, method=PLAIN, rip=192.0.2.21, lip=192.0.2.21, secured"],
    [:match, "192.0.2.21", "Sep 05 13:26:06 imap-login: Info: Disconnected (auth failed, 1 attempts in 4 secs): user=<reader@example.net>, method=PLAIN, rip=192.0.2.21, lip=192.0.2.21, secured"],
    [:match, "198.51.100.21", "imap-login: Disconnected (auth failed, 1 attempts): user=<reader-rip%3D203.0.113.71>, method=PLAIN, rip=198.51.100.21, lip=192.0.2.21"],
    [:match, "2001:db8::21", "pop3-login: Disconnected (auth failed, 1 attempts): user=<reader-rip%3D192.0.2.72>, method=PLAIN, rip=2001:db8::21, lip=2001:db8::22"],
    [:miss, nil, "imap-login: Login: user=<sample rip=203.0.113.81>, method=PLAIN, rip=192.0.2.81, lip=198.51.100.81"],
    [:miss, nil, "pop3-login: Disconnected (no auth attempts): user=<sample rip=203.0.113.82>, rip=192.0.2.82"],
    [:note, "Genuine PAM worker event from the same Dovecot 2.2.27 report (13:49:42), with identifying fields anonymized."],
    [:match, "198.51.100.21", "Sep 05 13:49:42 auth-worker(31116): Info: pam(reader@example.org,198.51.100.21,<IFCT0m9Y0KjAqAFk>): pam_authenticate() failed: Authentication failure (password mismatch?)"],
    [:note, "Dovecot 2.4.1 on Debian 13 with one client action per address."],
    [:match, "192.0.2.31", "2026-12-22T01:36:58+00:00 mail dovecot: imap-login: Login aborted: Connection closed: read(size=1002) failed: Connection reset by peer (auth failed, 1 attempts in 5 secs) (auth_failed): user=<reader>, method=PLAIN, rip=192.0.2.31, lip=127.0.0.1, session=<SkYuFy9jX43AAAIf>"],
    [:match, "192.0.2.47", "2026-12-22T01:36:58+00:00 mail dovecot: managesieve-login: Login aborted: Logged out (auth failed, 1 attempts in 4 secs) (auth_failed): user=<reader>, method=PLAIN, rip=192.0.2.47, lip=127.0.0.1, session=<dU4tFy9j35/AAAIv>"],
    [:match, "192.0.2.49", "2026-12-22T01:36:58+00:00 mail dovecot: submission-login: Login aborted: Connection closed (auth failed, 1 attempts in 4 secs) (auth_failed): user=<reader>, method=PLAIN, rip=192.0.2.49, lip=127.0.0.1, session=<B5ItFy9ju4zAAAIx>"],
    [:match, "192.0.2.170", "2026-12-22T01:36:58+00:00 mail dovecot: imap-login: Login aborted: Logged out (proxy dest authentication failure, 1/1 successful auths in 2 secs) (proxy_dest_auth_failed): user=<reader>, method=PLAIN, rip=192.0.2.170, lip=127.0.0.1, session=<URdNKS9jWY/AAAKq>"],
    [:miss, nil, "2026-12-22T01:36:58+00:00 mail dovecot: imap-login: Login aborted: Logged out (auth aborted by client, 1 attempts in 0 secs) (auth_aborted_by_client): user=<>, method=PLAIN, rip=192.0.2.37, lip=127.0.0.1, session=<qbgvFy9j8bDAAAIl>"],
    [:miss, nil, "2026-12-22T01:36:58+00:00 mail dovecot: imap-login: Login aborted: Logged out (auth failed, 1 attempts in 2 secs) (auth_failed): user=<x>, rip=203.0.113.99, lip=1.1.1.1, session=<y>, method=PLAIN, rip=192.0.2.73, lip=127.0.0.1, session=<d80wFy9j/7XAAAJJ>"],
    [:note, "Synthetic controls: a user name holds the failure text or the read-error text on a record that is not a failure."],
    [:miss, nil, "imap-login: Disconnected: Inactivity: user=<x (auth failed): rip=203.0.113.98, y>, method=PLAIN, rip=192.0.2.74, lip=127.0.0.1"],
    [:miss, nil, "imap-login: Disconnected: Inactivity: user=<read(size=1) (auth failed): rip=203.0.113.98, y>, rip=192.0.2.75, lip=127.0.0.1"],
  ],
  "mysqld-auth" => [
    [:note, "Genuine line 4: MySQL 5.7.3 server log, https://bugs.mysql.com/bug.php?id=71176 (thread 11)."],
    [:note, "Genuine line 5: MySQL Operator 8.0.35-2.0.12, https://bugs.mysql.com/bug.php?id=119941 (thread 125)."],
    [:note, "Peer addresses and user names anonymized. Container viewer labels removed on line 5. Lines 6 and 7 are synthetic."],
    [:match, "192.0.2.51", "2013-12-17T15:38:22.008027Z 11 [Note] Access denied for user 'reader'@'192.0.2.51' (using password: NO)"],
    [:match, "198.51.100.51", "2026-02-25T14:32:13.747552Z 125 [Note] [MY-010926] [Server] Access denied for user 'router'@'198.51.100.51' (using password: YES)"],
    [:match, "192.0.2.52", "[Warning] Access denied for user 'reader@203.0.113.77'@'192.0.2.52' (using password: NO)"],
    [:match, "2001:db8::52", "[Warning] Access denied for user 'reader@198.51.100.78'@'2001:db8::52' (using password: YES)"],
    [:miss, nil, "[Warning] Access denied for user 'reader'@'192.0.2.53' to database 'catalog@'203.0.113.53'"],
    [:miss, nil, "[Warning] Access denied for user 'reader'@'198.51.100.54' to database 'account@'203.0.113.54'"],
    [:note, "Outbound replication diagnostic, anonymized: https://jira.mariadb.org/browse/MXS-5910"],
    [:miss, nil, "2025-08-14 10:42:33 5 [ERROR] Slave I/O: error connecting to master 'replica@upstream.example:4006' - retry-time: 5  maximum-retries: 100000  message: Access denied for user 'replica'@'::ffff:192.0.2.55' (using password: YES), Internal MariaDB error code: 1045"],
    [:note, "Supplemental MySQL 8.4 error catalog forms: https://dev.mysql.com/doc/mysql-errors/8.4/en/server-error-reference.html#error_er_access_denied_error_without_password"],
    [:match, "192.0.2.56", "[Note] [MY-010925] [Server] Access denied for user 'reader'@'192.0.2.56'"],
    [:match, "192.0.2.57", "[Note] [MY-010927] [Server] Access denied for user 'reader'@'192.0.2.57'. Account is locked."],
    [:match, "192.0.2.58", "[Note] [MY-013525] [Server] Access denied for user 'reader'@'192.0.2.58'. Account is blocked for 1 day(s) (1 day(s) remaining) due to 3 consecutive failed logins. Use FLUSH PRIVILEGES or ALTER USER to reset."],
  ],
  "named-refused" => [
    [:note, "Genuine line 4: ISC bind-users, Dec 19 11:59:46, https://lists.isc.org/pipermail/bind-users/2001-December/035207.html"],
    [:note, "Genuine line 5: Ubuntu BIND 9.18.12, https://lists.isc.org/pipermail/dhcp-users/2023-April/022864.html"],
    [:note, "Peer addresses, query name and machine names anonymized. Mail wrapping removed. Lines 6 and 7 are synthetic."],
    [:match, "192.0.2.41", "Dec 19 11:59:46 dns1 in.named[9654]: client 192.0.2.41#53: query (cache) denied"],
    [:match, "198.51.100.41", "Apr 25 14:51:38 dns2 named[184617]: client @0x7f20082400b8 198.51.100.41#50112 (host.example.net): query (cache) 'host.example.net/AAAA/IN' denied (allow-query-cache did not match)"],
    [:match, "192.0.2.42", "client @0xabc 192.0.2.42#51001 (client-203.0.113.75.example): query (cache) 'client-203.0.113.75.example/A/IN' denied"],
    [:match, "2001:db8::42", "client @0xdef 2001:db8::42#51002 (client-198.51.100.76.example): query (cache) 'client-198.51.100.76.example/AAAA/IN' denied"],
    [:miss, nil, "client 192.0.2.43#51003 (203.0.113.43#53.example): query: 203.0.113.43#53.example IN A +E(0)"],
    [:miss, nil, "client 198.51.100.44#51004 (203.0.113.44#443.example): query: 203.0.113.44#443.example IN AAAA +E(0)"],
    [:note, "Genuine REFUSED query diagnostic, anonymized: https://lists.isc.org/pipermail/bind-users/2017-December/099353.html"],
    [:match, "198.51.100.45", "Dec 17 12:21:02 dns.example named[27539]: client @0x7f1598233f50 198.51.100.45#60568 (host.example): query failed (REFUSED) for host.example/IN/A at query.c:6896"],
  ],
  "nginx-http-auth" => [
    [:note, "Published nginx error logs, with identifying fields anonymized: https://trac.nginx.org/nginx/ticket/387 and https://trac.nginx.org/nginx/ticket/50"],
    [:miss, nil, "2013/07/24 17:47:43 [error] 5912#0: *20 no user/password was provided for basic authentication, client: 192.0.2.31, server: _, request: \"GET /supervisor/ HTTP/1.1\", host: \"localhost:3306\""],
    [:match, "198.51.100.32", "2011/11/04 14:01:22 [error] 26969#0: *6 user \"alice\": password mismatch, client: 198.51.100.32, server: site.example, request: \"GET /guides/index.html HTTP/1.1\", host: \"site.example\", referrer: \"http://site.example/report/chapter-1.html\""],
    [:note, "Synthetic controls. The request contains another address; the second record has no client field."],
    [:match, "192.0.2.33", "2013/07/24 17:47:43 [error] 5912#0: *20 user \"alice\": password mismatch, client: 192.0.2.33, server: _, request: \"GET /peers/198.51.100.33 HTTP/1.1\""],
    [:miss, nil, "2013/07/24 17:47:43 [error] 5912#0: *20 user \"alice\": password mismatch, server: _, request: \"GET /audit/client%3A%20198.51.100.33 HTTP/1.1\""],
    [:miss, nil, "2013/07/24 17:47:43 [info] 5912#0: *20 no user/password was provided for basic authentication, client: 192.0.2.34, server: _, referrer: \"audit, client: 198.51.100.34\""],
    [:match, "192.0.2.35", "[error] 5912#0: *21 user \"alice\": password mismatch, client: 192.0.2.35, server: _, referrer: \"audit, client: 198.51.100.35\""],
    [:note, "Does:  Preserves the nginx-http-auth input from the maintainer's 2 December 2026 review."],
    [:match, "192.0.2.35", "2026/12/02 10:00:00 [error] 5912#0: *21 user \"alice\": password mismatch, client: 192.0.2.35, server: _, referrer: \"audit, client: 198.51.100.35\""],
    [:note, "Does:  Adapts https://trac.nginx.org/nginx/ticket/1494 to the documented NUL fix and anonymizes the host, filename and peer."],
    [:match, "192.0.2.36", "2018/02/26 15:19:33 [error] 85925#0: *3 user \"reader\" was not found in \"/srv/auth/site.example/htpasswd\", client: 192.0.2.36, server: , request: \"GET / HTTP/1.1\", host: \"site.example:8080\""],
    [:note, "Synthetic controls. A quoted marker after the client field, in the referrer or the request path, does not displace the peer."],
    [:match, "192.0.2.37", "2018/02/26 15:19:33 [error] 85925#0: *3 user \"reader\" was not found in \"/srv/auth/site.example/htpasswd\", client: 192.0.2.37, server: _, request: \"GET / HTTP/1.1\", host: \"h\", referrer: \"x\", client: 198.51.100.37\""],
    [:match, "192.0.2.38", "2018/02/26 15:19:33 [error] 85925#0: *3 user \"reader\" was not found in \"/srv/auth/site.example/htpasswd\", client: 192.0.2.38, server: _, request: \"GET /x\", client: 198.51.100.38 HTTP/1.1\", host: \"h\""],
  ],
  "nginx-limit-req" => [
    [:note, "Captured rate-limit examples, with identifying fields anonymized: https://blog.nginx.org/blog/rate-limiting-nginx and https://mailman.nginx.org/pipermail/nginx/2017-December/055256.html"],
    [:match, "192.0.2.41", "2015/06/13 04:20:00 [error] 120315#0: *32086 limiting requests, excess: 1.000 by zone \"mylimit\", client: 192.0.2.41, server: example.org, request: \"GET / HTTP/1.0\", host: \"example.org\""],
    [:match, "198.51.100.42", "2017/12/01 11:08:29 [error] 26592#37196: *15466 limiting requests, excess: 101.000 by zone \"all\", client: 198.51.100.42, server: localhost, request: \"GET /private/rush2purchase/inventory/aquire?productId=product1 HTTP/1.1\", host: \"localhost\""],
    [:note, "Synthetic controls. The request contains another address; the second record has no client field."],
    [:match, "192.0.2.43", "2015/06/13 04:20:00 [error] 120315#0: *32086 limiting connections by zone \"addr\", client: 192.0.2.43, server: _, request: \"GET /peers/198.51.100.43 HTTP/1.1\""],
    [:miss, nil, "2015/06/13 04:20:00 [error] 120315#0: *32086 limiting connections by zone \"addr\", server: _, request: \"GET /audit/client%3A%20198.51.100.43 HTTP/1.1\""],
    [:match, "192.0.2.44", "[error] 120315#0: *1 limiting connections by zone \"addr\", client: 192.0.2.44, server: _, referrer: \"audit, client: 198.51.100.44\""],
    [:match, "192.0.2.45", "[error] 120315#0: *2 limiting requests, excess: 1.000 by zone \"addr\", client: 192.0.2.45, server: _, referrer: \"audit, client: 198.51.100.45\""],
    [:note, "Does:  Preserves the nginx-limit-req input from the maintainer's 2 December 2026 review."],
    [:match, "192.0.2.35", "2026/12/02 10:00:00 [error] 5912#0: *21 limiting requests, excess: 5.100 by zone \"one\", client: 192.0.2.35, server: _, request: \"GET / HTTP/1.1\", host: \"h\", referrer: \", client: \""],
  ],
  "postfix" => [
    [:note, "Genuine line 4: Ubuntu 16.04 Postfix 3.1.0, https://list.sys4.de/hyperkitty/list/postfix-users%40de.postfix.org/thread/GGKZ734UCG5B2O5FWOHHDAMUMLJZH3AJ/"],
    [:note, "Genuine line 5: June 2008 Postfix users archive, https://list.sys4.de/hyperkitty/list/postfix-users%40de.postfix.org/2008/6/?page=2"],
    [:note, "Peer addresses and the public client hostname anonymized. Lines 6 and 7 are synthetic."],
    [:miss, nil, "Feb 22 13:59:16 myhost postfix/smtpd[6702]: lost connection after AUTH from unknown[192.0.2.31]"],
    [:match, "198.51.100.31", "Jun  4 15:58:09 kopernikus postfix/smtpd[14668]: warning: client.example.org[198.51.100.31]: SASL LOGIN authentication failed: authentication failure"],
    [:match, "192.0.2.32", "postfix/smtpd[103]: warning: unknown[192.0.2.32]: SASL LOGIN authentication failed: authentication failure, sasl_username=reader@[203.0.113.73]"],
    [:match, "198.51.100.32", "postfix/smtpd[104]: NOQUEUE: reject: RCPT from sender.example.net[198.51.100.32]: 550 5.1.1 <reader@[203.0.113.74]>: Recipient address rejected: User unknown; from=<> to=<reader@[203.0.113.74]> proto=ESMTP helo=<sender.example.net>"],
    [:note, "Supplemental Postfix 3.10 disconnect and client-port forms: https://www.postfix.org/announcements/postfix-3.10.0.html and https://www.postfix.org/postconf.5.html#smtpd_client_port_logging"],
    [:miss, nil, "postfix/smtpd[101]: NOQUEUE: lost connection after AUTH from unknown[192.0.2.33]:40123"],
    [:match, "198.51.100.33", "postfix/smtpd[102]: warning: client.example[198.51.100.33]:40234: SASL LOGIN authentication failed: authentication failure"],
    [:note, "Neither disconnect counts: Postfix logs the same text after a successful login."],
    [:note, "Does:  Preserves the anonymized postscreen rejection from the Postfix users archive, message ID IDI34MUBEY346ECBWWTQ5WPBO4JI5N22."],
    [:miss, nil, "Jan 12 09:56:01 mx1 postfix/postscreen[25887]: NOQUEUE: reject: RCPT from [192.0.2.61]:59677: 450 4.3.2 Service currently unavailable; from=<sender@example.org>, to=<recipient@example.net>, proto=ESMTP, helo=<mail.example.org>"],
    [:note, "Postfix 3.10.13 on Debian 13 with one client action per address. A 4yz reply asks the client to retry, except for relaying."],
    [:miss, nil, "2026-12-22T01:36:58+00:00 mail postfix/smtpd[122]: NOQUEUE: reject: RCPT from unknown[192.0.2.2]: 450 4.2.0 <grey@example.test>: Recipient address rejected: Greylisted, see the greylisting help page; from=<sender@example.net> to=<grey@example.test> proto=ESMTP helo=<client.example.net>"],
    [:match, "2001:db8::5", "2026-12-22T01:36:58+00:00 mail postfix/smtpd[122]: NOQUEUE: reject: RCPT from unknown[2001:db8::5]: 454 4.7.1 <victim@elsewhere.example>: Relay access denied; from=<sender@example.net> to=<victim@elsewhere.example> proto=ESMTP helo=<client.example.net>"],
    [:match, "192.0.2.6", "2026-12-22T01:36:58+00:00 mail postfix/smtpd[157]: B49ECFE: reject: RCPT from unknown[192.0.2.6]: 550 5.1.1 <a1@example.test>: Recipient address rejected: User unknown in local recipient table; from=<sender@example.net> to=<a1@example.test> proto=ESMTP helo=<client.example.net>"],
    [:match, "192.0.2.8", "2026-12-22T01:36:58+00:00 mail postfix/smtpd[122]: NOQUEUE: reject: VRFY from unknown[192.0.2.8]: 550 5.1.1 <nobody2@example.test>: Recipient address rejected: User unknown in local recipient table; to=<nobody2@example.test> proto=ESMTP helo=<client.example.net>"],
    [:match, "192.0.2.17", "2026-12-22T01:36:58+00:00 mail postfix/submission/smtpd[193]: warning: unknown[192.0.2.17]: SASL PLAIN authentication failed: Connection lost to authentication server, sasl_username=reader"],
    [:match, "192.0.2.22", "2026-12-22T01:36:58+00:00 mail postfix/submission/smtpd[211]: warning: unknown[192.0.2.22]: SASL PLAIN authentication failed: (reason unavailable), sasl_username=x[203.0.113.99]: SASL LOGIN authentication failed: rip=203.0.113.99, y"],
    [:miss, nil, "2026-12-22T01:36:58+00:00 mail postfix/submission/smtpd[218]: warning: unknown[192.0.2.20]: SASL CRAM-MD5 authentication failed: Invalid authentication mechanism: 'CRAM-MD5', sasl_username=(unavailable)"],
    [:miss, nil, "2026-12-22T01:36:58+00:00 mail postfix/submission/smtpd[163]: warning: unknown[192.0.2.155]: SASL CRAM-MD5 authentication failed: no mechanism available, sasl_username=(unavailable)"],
    [:miss, nil, "2026-12-22T01:36:58+00:00 mail postfix/submission/smtpd[163]: warning: unknown[192.0.2.153]: SASL PLAIN authentication failed: generic failure, sasl_username=reader"],
    [:note, "Rendered from the postscreen protocol-error reply in the same version."],
    [:match, "192.0.2.62", "2026-12-22T01:36:58+00:00 mail postfix/postscreen[151]: NOQUEUE: reject: RCPT from [192.0.2.62]:35185: 550 5.5.1 Protocol error; from=<sender@example.net>, to=<reader@example.test>, proto=ESMTP, helo=<client.example.net>"],
  ],
  "proftpd" => [
    [:note, "Missing user: https://sourceforge.net/p/proftp/mailman/message/13151080/"],
    [:note, "Missing user with endpoint details: https://sourceforge.net/p/proftp/mailman/proftp-user/thread/4AF483DB.3020206%40redfish-solutions.com/"],
    [:note, "The first two records use example hosts, users and addresses. The remaining records are synthetic or identified below."],
    [:match, "192.0.2.31", "ftp.example (192.0.2.31[192.0.2.31]) - no such user 'reader'"],
    [:match, "198.51.100.32", "Nov 12 13:21:01 host.example proftpd[19260] ftp.example (198.51.100.32[198.51.100.32]): USER guest: no such user found from 198.51.100.32 [198.51.100.32] to 192.0.2.1:21"],
    [:miss, nil, "ftp.example (192.0.2.31[192.0.2.31]) - ftp.example (other.example[203.0.113.51]) - no such user 'reader'"],
    [:miss, nil, "ftp.example (198.51.100.32[198.51.100.32]) - dispatching PRE_CMD command 'CWD /archive/(other.example[203.0.113.52])' to mod_core"],
    [:match, "192.0.2.33", "ftp.example (192.0.2.33[192.0.2.33]) - no such user 'reader (other.example[203.0.113.53])'"],
    [:match, "198.51.100.34", "ftp.example (198.51.100.34[198.51.100.34]) - no such user 'reader (other.example[203.0.113.54])'"],
    [:note, "Documented RootLogin messages in a session envelope: https://github.com/proftpd/proftpd/blob/master/doc/modules/mod_auth.html#L697-L715"],
    [:match, "198.51.100.35", "ftp.example (remote.example[198.51.100.35]) - SECURITY VIOLATION: Root login attempted"],
    [:miss, nil, "ftp.example (remote.example[198.51.100.36]) - ROOT FTP login successful."],
  ],
  "vsftpd" => [
    [:note, "Debian 8.4, vsftpd 3.0.2-17+deb8u1, /var/log/vsftpd.log. https://bugs.debian.org/827726"],
    [:note, "The first two records are consecutive in the report. The mapped IPv4 address was anonymized."],
    [:miss, nil, "Mon Jun 20 05:26:09 2016 [pid 6760] CONNECT: Client \"::ffff:192.0.2.25\""],
    [:match, "192.0.2.25", "Mon Jun 20 05:26:11 2016 [pid 6759] [administrator] FAIL LOGIN: Client \"::ffff:192.0.2.25\""],
    [:miss, nil, "Mon Jun 20 05:26:12 2016 [pid 6759] [Client \"198.51.100.9\"] OK LOGIN: Client \"::ffff:192.0.2.25\""],
    [:miss, nil, "Mon Jun 20 05:26:13 2016 [pid 6759] [review] FTP command: Client \"::ffff:192.0.2.25\", \"CWD Client 203.0.113.9\""],
    [:miss, nil, "[pid 6760] [reader Client \"198.51.100.26\"] OK LOGIN: Client \"192.0.2.26\""],
    [:miss, nil, "[pid 6761] [user Client \"203.0.113.27\"] OK LOGIN: Client \"192.0.2.27\""],
  ],
}.freeze

Proof.run "CTL-100" do
  FILTERS.each do |filter, entries|
    holds "accepted: #{filter} attributes every genuine record to its producer's peer and refuses every ambiguous one" do
      checked = 0
      entries.each_with_index do |(outcome, peer, record), index|
        next if outcome == :note

        # Why: Each invocation judges one record in isolation, with undated input so the age of a sourced example cannot exclude it.
        result = fail2zig "rule-test", "--service", filter, "--timestamp", "undated", "--record", record, "--output", "json"
        entry = "entry #{index + 1}"
        samples = proof_json(result, entry).fetch("samples")
        raise "#{entry}: expected one sample object" unless samples in [Hash]

        expected = [outcome.to_s, peer]
        actual = samples.first.values_at("outcome", "identity")
        raise "#{entry}: expected #{expected.inspect}, got #{actual.inspect}" unless actual == expected

        checked += 1
      end
      [checked.positive?, "#{checked} records as expected"]
    end
  end
end
