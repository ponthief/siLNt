# fail2ban for LNbits

Bans addresses that probe the instance for paths that are not ours, read from
LNbits' own request log:

```
2026-11-15 02:46:39.24 | INFO | 43.157.105.119:0 - "GET /api/.env HTTP/1.1" 404
```

## Install

```bash
sudo cp filter.d/lnbits-probe.conf /etc/fail2ban/filter.d/
sudo cp jail.d/lnbits.local        /etc/fail2ban/jail.d/
sudo nano /etc/fail2ban/jail.d/lnbits.local     # set logpath to <data folder>/logs/lnbits.log

# Does it match the real log? (the number of matches should be your probe count)
sudo fail2ban-regex /path/to/data/logs/lnbits.log lnbits-probe

sudo fail2ban-client reload
sudo fail2ban-client status lnbits-probe
```

`fail2ban-regex` is the first thing to run, and its **"matched"** line is the
one that matters: a filter that matches nothing leaves a jail that looks
perfectly healthy.

## IPv6

Scanners arrive over IPv6 too, and the log line carries the address and then
the proxy's port with a colon between, so an IPv6 client reads
`2a09:bac5:79:299b::425:4d:0`: the address is `2a09:bac5:79:299b::425:4d` and the
`:0` is the port. The filter anchors on that `:port - "` and bans the address
without it. `tests/test_fail2ban_filter.py` runs the reported address, compressed
and full forms and an IPv4-mapped one.

The ban itself is the jail's action, and it must be one that handles IPv6.
fail2ban 0.10 and later does this with the stock `iptables-multiport` (it calls
`ip6tables` for an IPv6 address) or `nftables-multiport`; fail2ban older than
0.10, or an `*-proto4` / IPv4-only action, bans nothing for IPv6 and says
nothing. **This was not run against a real fail2ban in the sandbox**, so check
it once on the host:

```bash
fail2ban-client --version                       # 0.10 or later
sudo fail2ban-client set lnbits-probe banip 2001:db8::1
sudo ip6tables -S | grep f2b-lnbits-probe       # (or: sudo nft list ruleset | grep -A3 f2b)
sudo fail2ban-client set lnbits-probe unbanip 2001:db8::1
```

If the rule is not there, the IPv6 half is unprotected: the host may need
`ip6tables` installed, or an explicit `banaction = nftables-multiport`.
Docker's `DOCKER-USER` chain needs the `ip6tables` equivalent as well.

## What it bans, and what it deliberately does not

It matches a request for a **path** nobody legitimate asks for (dotfiles such
as `/.env` and `/.git/`, GraphQL, PHP admin panels, backup and archive names,
directory traversal, and two endpoints of other products that were asked of
this instance), answered 400–405. Three consecutive hits in an hour is a day's
ban, doubling on each repeat up to four weeks.

Two patterns were added on 2026-12-04, after an address made three anonymous
accounts and was banned for none of it (its requests were 401s on core paths,
which none of the above is): a request with **`usr=<32 hex>` in the URL** that is
refused (neither client sends one), and **`POST /api/v1/account`** at any status
(core's account creation; a 200 is the account having been made). The second only
appears in this log if Caddy forwarded it, so it is the second line of defence:
the first is the 404 in `CADDY-notes.md` in the app repo.

It is **not** "ban anything that 404s". A 404 is ordinary here: the clients ask
about a coin the scan has not found yet and are answered 404 by design, and a
stale cached client calls routes that have moved. A volume rule would ban those
users and leave the scanners alone. `tests/test_fail2ban_filter.py` takes every
route this extension declares and checks none of them can match, so a pattern
that would ban a real user fails the build instead of the user.

To add a pattern, add a line to `failregex` and a sample to the test.

## Things that will bite

- **The jail must read a file.** Debian and Ubuntu default every jail to the
  systemd journal, which ignores `logpath` entirely; the jail starts, reports
  healthy and reads nothing. `backend = auto` in the jail is what prevents that.
- **The log must contain real client addresses.** Behind Caddy that needs
  uvicorn to trust the proxy's forwarded address (`--proxy-headers` and
  `--forwarded-allow-ips`, or LNbits' equivalent). Check the log: if every line
  says `127.0.0.1`, LNbits is seeing the proxy, and the first scanner would ban
  your reverse proxy. `ignoreip` in the jail is the safety net for exactly that,
  and it also means nothing is banned until the address is fixed.
- **Docker.** If Caddy runs in a container, the host firewall's `INPUT` chain
  never sees its traffic. Use `banaction = iptables-multiport` with
  `chain = DOCKER-USER`, or ban in Caddy instead.
- **The ban closes the proxy's ports** (`http,https`), which is where the
  scanner arrives. LNbits itself listens on loopback.
- `bantime.increment` needs fail2ban 0.11 or later; older versions ignore it
  and ban for `bantime` each time.
- Unban a mistake with `fail2ban-client set lnbits-probe unbanip <address>`.

## Not covered

Caddy answers some of these probes itself and never forwards them, so they are
in Caddy's access log and not here; the same filter fits it once its log is in
the format above, which it is not by default. Failed logins are not matched
either: that needs a log line this instance does not currently write.
