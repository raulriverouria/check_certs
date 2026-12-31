# check_certs.py · SSL/TLS certificate and SSH server checker

[Versión en español](README.md)

A Python 3 script (standard library only, no external dependencies) that:

1. Reads a JSON configuration file (`-c`) with a list of sites and the server
   type of each one (`web`, `smtp`, `imap` or `ssh`).
2. Connects to each server, retrieves its SSL/TLS certificate and computes the
   days left until it expires. For SSH servers it checks that only public key
   authentication is accepted.
3. Generates a self-contained, responsive HTML report.
4. Sends a notification (by running a command you configure) for every site in
   critical state.
5. Reports whether Chrome will stop trusting the certificate (`web` sites only) and whether the
   server follows the NSA and NIST post-quantum recommendations.
6. Flags [certificate problems](#certificate-problems) that the date does not show: wrong name,
   invalid chain or a CA expiring earlier.

> **Language:** the script's console output, HTML report, notification messages
> and source comments are in Spanish. This document quotes those strings as they
> appear.

Use it from the command line, which produces an [HTML report](#html-report), or from a
[web interface](#interactive-web-interface-docker) to check one server on the spot.

## Usage

```bash
python3 check_certs.py -c config.json [-o OUTPUT.html] [-t TIMEOUT] [--no-checks] [-q]
```

| Option | Description |
|---|---|
| `-c`, `--config` | **Required.** JSON configuration file. |
| `-o`, `--output` | HTML output file. Overrides the `output` field of the config (which may then be omitted). A relative path is relative to the current directory. |
| `-t`, `--timeout` | Connection timeout in seconds, per port and shared among its IP addresses (default 10, or the config's `timeout` field). |
| `--no-checks` | Skip the Chrome and PQC analysis. The SSH authentication check still runs. |
| `-q`, `--quiet` | Suppress the per-site console detail. |

## Configuration file

The `config.json` in the repository is a demo using real public servers on the
Internet, of all four types; their results change over time. Replace them with
your own and point `notify.command` to your notification script.

```json
{
    "output": "./salida.html",
    "timeout": 10,
    "parallel": 4,
    "notify": {
        "days": 7,
        "command": "/usr/local/bin/notify.sh",
        "paramMessage": "-m",
        "paramColor": "-c",
        "colorKO": "#ff0000",
        "colorOK": "#00ff00",
        "errors": false,
        "summary": false
    },
    "checks": {
        "notifyChrome": true
    },
    "sites": [
        { "site": "www.google.com", "type": "web" },
        { "site": "www.akamai.com", "type": "web" },
        { "site": "smtp.gmail.com", "type": "smtp" },
        { "site": "imap.mail.yahoo.com", "type": "imap" },
        { "site": "github.com", "type": "ssh" },
        { "site": "vs-ssh.visualstudio.com", "type": "ssh", "port": 22, "user": "admin" }
    ]
}
```

| Field | Required | Description |
|---|---|---|
| `output` | Yes, unless `-o` is used | Path of the HTML report written on each run. |
| `timeout` | No | Connection timeout in seconds, per port (default 10, greater than 0). |
| `parallel` | No (default 4) | Servers checked at the same time; `1` checks them one by one. Those sharing an IP address are never checked in parallel. |
| `notify.days` | No (default 7) | Days threshold for the critical state and notifications. |
| `notify.command` | No | Command run for each site in critical state. Without it nothing is notified. |
| `notify.paramColor` / `notify.colorKO` | No | Command option and value for the critical color. |
| `notify.paramMessage` | No | Command option that receives the alert message. |
| `notify.colorOK` | No | Color of the OK state, used by the summary. |
| `notify.errors` | No (default `false`) | Also notifies sites that **could not be checked** (`ERROR`, or SSH with unknown authentication). |
| `notify.summary` | No (default `false`) | Sends a [run summary](#run-summary) at the end. |
| `checks.enabled` | No (default `true`) | Enables the Chrome and PQC analysis. |
| `checks.mail` | No (default `true`) | Also analyzes `smtp` and `imap` sites. |
| `checks.notifyChrome` | No (default `false`) | Also notifies `web` sites affected by the Chrome change (on every run). |
| `checks.notifyUrgent` | No (default `false`) | Also notifies what has to be [removed immediately](#pqc-recommendations-nsa-and-nist): DSA and obsolete Diffie-Hellman groups (on every run). |
| `checks.chromeDate` | No (default `2027-03-15`) | Date of the Chrome change, as YYYY-MM-DD. |
| `checks.caFile` | No (default: system roots) | PEM file with the roots of your **private CAs**. They are added to the system roots, and the Chrome change does not apply to those not already among them. |
| `checks.sshUser` | No (default `certcheck`) | User for `ssh` sites without `user`. |
| `sites[].site` | Yes | Server host name. |
| `sites[].type` | Yes | `web`, `smtp`, `imap` or `ssh` (case insensitive). |
| `sites[].port` | No | Server port. Without it the [usual ones for each type](#server-types-and-ports) are used (22 for `ssh`). |
| `sites[].user` | No | `ssh` only: user used to ask for the authentication methods. |

## Server types and ports

Ports are tried in order and the first one that answers is used:

| Type | Ports and connection mode |
|---|---|
| `web` | 443 · direct TLS |
| `smtp` | 465 · direct TLS (SMTPS) → 587 · STARTTLS → 25 · STARTTLS |
| `imap` | 993 · direct TLS (IMAPS) → 143 · STARTTLS |
| `ssh` | 22, or the `port` field |

The expiry date (`notAfter`) is read from the certificate presented during the
TLS handshake. It does not depend on the chain or host name being valid, so it
also works with self-signed or expired certificates, and with servers that only
accept TLS 1.0/1.1.

### Other ports

With `port`, **only that port** is checked. The mode follows from the number: for
`smtp`, 465 is direct TLS and 587 and 25 are STARTTLS; for `imap`, 993 is direct
TLS and 143 is STARTTLS. On any other mail port direct TLS is tried and then
STARTTLS, and `web` is always direct TLS.

It also lets you watch several ports of one server, with one entry per port:

```json
{ "site": "www.example.com", "type": "web", "port": 8443 },
{ "site": "mail.example.com", "type": "smtp", "port": 465 },
{ "site": "mail.example.com", "type": "smtp", "port": 587 }
```

Sites with `port` appear in messages as `server:port`.

## Certificate problems

When the analysis is enabled, the report, console and web page show under the
site name:

- that the certificate is **not valid for the configured name** (checked against
  the SAN, as browsers do);
- that **the chain cannot be validated**, with the reason (self-signed, missing
  intermediate, unknown CA…);
- that a CA in the chain **expires before** the certificate, within the warning
  period.

These are informative: they change neither the status nor the notifications. If
you use a private CA that is not installed on the machine, set `checks.caFile`.

## Status colors

With *D* = `notify.days`:

| Days left | Status | Color |
|---|---|---|
| ≤ D (or expired) | `CRÍTICO` (critical) | Red |
| ≤ D × 3 | `AVISO` (warning) | Orange |
| > D × 3 | `OK` | Green |

Servers that cannot be reached are shown as `ERROR` (gray). SSH servers do not
expire; their status comes from the authentication check.

## Chrome change (ECDSA P-256 CAs)

According to [Google's announcement](https://blog.google/security/keeping-https-connections-safe-in-chrome/),
from March 15, 2027 Chrome *intends* to stop trusting CA keys using ECDSA P-256.
The script inspects the keys of **every CA in the validated chain**
(intermediates and root):

| Report | Meaning |
|---|---|
| `AFECTADO` | There is a P-256 CA. You need a certificate from another hierarchy; renewing with the same one is not enough. |
| `OK` | Chain validated up to the root, with no P-256 CA. |
| `SIN COMPROBAR` | The full chain could not be validated. |

The change **does not affect locally installed private CAs**, only those chaining
to the Chrome Root Store. Treated as private: the roots installed in
`/usr/local/share/ca-certificates` (Debian) or `/etc/pki/ca-trust/source/anchors`
(RHEL), and those in `checks.caFile` that are not already system roots.

Chrome is only used for the web: nothing is checked or shown for `smtp`, `imap`
and `ssh`, and a report with no `web` sites has no «Chrome» column.

A P-256 key in the server certificate itself (not in a CA) does not break trust:
it is shown as a warning. The chain is built with the roots of the machine that
runs the script; Chrome could pick a different path.

## PQC recommendations (NSA and NIST)

Three sources are combined:

- The NSA advisory *Immediate Actions to Push Toward Post-Quantum* (PP-26-4956,
  December 2026). It is aimed at US National Security Systems, so it is a very
  demanding bar.
- The [joint statement of December 30, 2026](https://www.cisa.gov/news-events/news/usg-follow-joint-statement-post-quantum-cryptography)
  on what to migrate first, also addressed to the private sector: DSA, obsolete
  Diffie-Hellman groups and pairings immediately; prime field curves other than
  P-384 and P-521 quickly.
- The [NIST transition timelines](https://csrc.nist.gov/projects/crypto-transitions/timelines):
  P-256 and Ed25519 are deprecated and **disallowed from 2028-01-01**; RSA key
  exchange as used in TLS 1.2 (PKCS#1 v1.5) and DSA are no longer allowed.

**Severity rule:** it is a *failure* not to offer post-quantum cryptography, not
to choose it, or to accept something broken or insufficient. It is a *warning* to
**also** offer sound classical algorithms, because the client makes the choice.
This is more lenient than the advisory, which asks National Security Systems to
remove weaker curves and non-PQC defaults.

**Automatic change on 2028-01-01:** from that day the warnings about P-256 and
Ed25519 (certificate keys, the `secp256r1` group and, on SSH,
`ecdh-sha2-nistp256` and host keys) become **failures**. Hybrids with ML-KEM
remain valid.

| TLS check | ✗ failure | ! warning |
|---|---|---|
| TLS 1.3 | Not available | — |
| TLS 1.0 / 1.1 | Accepted | — |
| PQC key exchange | No ML-KEM | Hybrid without ML-KEM-1024 (e.g. only X25519MLKEM768) |
| PQC preference | Supports ML-KEM but picks a classical group for a client that prefers PQC | — |
| Classical groups | `secp256r1`, from 2028 | Also accepts x25519, secp256r1, x448 or ffdhe2048 |
| RSA key exchange (TLS 1.2) | Accepted | — |
| DSA (TLS 1.2) | DHE-DSS accepted (urgent) | — |
| DHE group (TLS 1.2) | Below 2048 bits, or IKE groups 22 to 24 from RFC 5114 (urgent) | — |
| P-384 | — | P-384 not supported |
| Chosen cipher | Negotiates something other than AES-256-GCM | — |
| Broken ciphers | Accepts NULL, export, RC4, DES, 3DES or anonymous | — |
| Ciphers | Accepts only broken ciphers, no AES-256-GCM | Also accepts other ciphers |
| Keys (server, intermediates, root) | RSA below 2048, DSA or unknown curve; P-256 and Ed25519 from 2028 | Sound but not CNSA: RSA 2048 to 3071, Ed448, ML-DSA-44/65, SLH-DSA. Deprecated: P-256, Ed25519 |
| NIST validity | — | P-256 or Ed25519 certificate expiring in 2028 or later |
| Chain signatures | MD5, SHA-1 or DSA | SHA-256 |
| PQC authentication | — | Certificate does not use ML-DSA-87 |

Chrome's own recommendations (the X25519MLKEM768 hybrid and moving away from
P-256) are reported too for `web` sites; they are a different criterion from CNSA 2.0.

The report column shows **n FALLO(S)** (failures), **INCOMPLETO** (no failures
but something unchecked), **n AVISO(S)** (warnings) or **CUMPLE** (compliant).
These results change neither the status, the notifications nor the exit code.

**Cannot be verified from outside** and needs a manual review: inventory of
non-TLS cryptography (IPsec, Wi-Fi, code signing, identities), software and
firmware updates, re-signing, removal of old trust anchors, certificate owners,
mitigation plan, isolation and traffic detection. Pairing-based cryptography and
IPsec DH groups cannot be seen through TLS or SSH. Classical groups and P-384 are
only probed over TLS 1.3. For TLS 1.2 DHE parameters the size and IKE groups 22
to 24 are checked, not whether the prime is safe. RFC 10024 conformance is not
checked beyond which groups are negotiated.

**Extra connections:** the analysis opens around 18 to 28 connections per site,
several of them meant to be rejected. If you use fail2ban or connection limits,
allowlist the machine running the script or set `checks.mail: false`. Only the
port where the certificate was obtained is analyzed (for mail, usually 465 and
993; not 25 or 587).

## SSH servers

```json
{ "site": "host.example.org", "type": "ssh" },
{ "site": "host.example.org", "type": "ssh", "port": 2222, "user": "admin" }
```

The status is decided by authentication, which should be public key only.

| Advertised methods | Status |
|---|---|
| `publickey` only | `OK` |
| `password` or `keyboard-interactive`, or access without authentication | `CRÍTICO` + notification on every run |
| Others (`gssapi-*`, `hostbased`) or could not be determined | `AVISO` |
| Cannot connect | `ERROR` |

The system `ssh` client is used (`ssh -F /dev/null`, without reading your
configuration, keys or agent) asking for the `none` method: the server answers
with the list of methods and no password is ever tried. This check also runs with
`--no-checks` or `checks.enabled: false`.

**Limits:** the result applies to the user asked about and to the source IP.
`Match User` / `Match Address` rules may allow passwords for other users or
origins without this being visible. `keyboard-interactive` is assumed to ask for
a password, although it could be a second factor.

**fail2ban:** each run opens 2 connections per SSH site and, with a nonexistent
user, leaves "Invalid user" lines in the log, which the `sshd` jail counts.
Allowlist the machine running the script, or set a real user in `user` /
`checks.sshUser`.

**Algorithms** (read from `KEXINIT`, same severity rule):

| Check | ✗ failure | ! warning |
|---|---|---|
| PQC key exchange | No `mlkem*` or `sntrup*` | No ML-KEM-1024, or only `sntrup*` (not a NIST standard) |
| Classical key exchange | `ecdh-sha2-nistp256`, from 2028 | Also offered |
| Obsolete | SHA-1 or group1 kex, CBC/3DES/arcfour ciphers, MD5 MAC, `ssh-rsa`/`ssh-dss` keys, `none` cipher or MAC | — |
| Terrapin (CVE-2023-48795) | `chacha20-poly1305`, or CBC with an `-etm` MAC, without "strict kex" | — |
| MAC | No SHA-2 MAC and no authenticated cipher | Also offers HMAC-SHA1 or UMAC-64 |
| Ciphers | No AES-256-GCM | Also offers others |
| Host key | — | No ML-DSA-87 |
| Elliptic host key | Ed25519 or P-256, from 2028 | Ed25519 or P-256 |

RSA host key sizes are not measured.

## HTML report

Report generated from the repository's `config.json`:

```bash
python3 check_certs.py -c config.json     # writes ./salida.html
```

<a href="imgs/servers-config.png"><img src="imgs/servers-config.png" width="800"
alt="HTML report for six servers: summary chips, status table and two expanded analyses"></a>

Counters at the top; below, one row per server, critical ones first. Two «Ver
análisis» (see analysis) panels are expanded: an SSH server in **CRÍTICO**
(critical) state because it accepts passwords, and a `web` site with the Chrome
and PQC detail. For mail and SSH the «Chrome» column shows «—», since it is not
checked.

- Self-contained page (embedded CSS and script, no external resources).
  On narrow screens the table turns into one card per site.
- Follows the system light/dark theme, with a manual switch in the footer.
- Header with the last check date and the thresholds; summary chips.
- Table with site, port/mode, type, expiry date, days left, status, Chrome (`web` sites only) and
  PQC (NSA/NIST). The detail panel «Ver análisis» can also be opened and closed by
  clicking the PQC badge, and closed with the × shown below it.
- Order: critical first, then warning, then OK, errors last. Within each group,
  the ones expiring first.
- Dates are shown in local time with the UTC offset.

The report is written atomically (readers never see it half written), keeping the
owner and permissions of the file it replaces.

## Notifications

Each site in critical state runs:

```
<command> '<paramColor>' '<colorKO>' '<paramMessage>' '<message>'
```

Example messages:

- `ALERTA: el certificado SSL/TLS de mail.example.com (imap) caduca en 6 día(s)`
- `ALERTA: el certificado SSL/TLS de X (web) caduca hoy`
- `ALERTA: el certificado SSL/TLS de X (web) está caducado desde hace 4 día(s)`
- `ALERTA: el servidor SSH X:22 permite contraseña (publickey, password)`
- `ALERTA: no se puede comprobar X (web): puerto 443 (tls): …` (only with `notify.errors`)
- `ALERTA: X:22 (ssh) usa criptografía que hay que retirar ya. Clave de host obsoleta: …` (only with `checks.notifyUrgent`)

Arguments are quoted with `shlex.quote`. If the command fails, a warning goes to
stderr and the script exits with code 1. Each message is sent once per run, and
the command has 60 seconds to finish.

### Alerting about sites that cannot be checked

By default, a server that is down or unreachable only shows as `ERROR` in the
report. To be alerted as well, enable it in the config:

```json
"notify": { "errors": true }
```

(along with the other `notify` fields). The alert is sent on every run while the
site cannot be checked, including transient failures.

### Run summary

With `"summary": true` in `notify`, a last message is **always** sent once the
report has been written: if it stops arriving, the check is no longer running.

- `check_certs: comprobados 20 sitio(s): 19 ok, 1 aviso, 0 crítico(s), 0 error(es)`

It uses `colorOK`, or `colorKO` if there is any critical or error.

## Console output

```
[OK     ] www.example.com (web, puerto 443/tls): caduca en 89 día(s)
[CRÍTICO] mail.example.com (imap, puerto 993/tls): caduca en 6 día(s)
[OK     ] ssh.example.com:22 (ssh): solo clave pública
[ERROR  ] noexiste.example.com (web): puerto 443 (tls): [Errno 8] nodename...
[NOTIF  ] ALERTA: el certificado SSL/TLS de mail.example.com (imap) caduca en 6 día(s)
Informe: ./salida.html
```

When the analysis is enabled, each line also summarizes the Chrome (`web` only) and PQC
results. With `-q` only the final summary is shown (notifications are still sent).

## Exit code

| Code | Meaning |
|---|---|
| 0 | Success (including critical states notified correctly). |
| 1 | Configuration error or a failed notification command. |

## Automation (cron)

```cron
# Every day at 09:00
0 9 * * * /usr/local/bin/python3 /path/to/check_certs.py -c /path/to/config.json >> /path/to/check_certs.log 2>&1
```

## Requirements

- **Full analysis: Python 3.10 or later**, with any OpenSSL: TLS 1.3 probes use
  the script's own ClientHello. From 3.10 to 3.12 the chain is read through an
  internal method of `ssl`. With older Python the Chrome column shows
  `SIN COMPROBAR`.
- With Python older than 3.15 or OpenSSL older than 3.5, the certificate and
  expiry of a server that accepts *only* ML-KEM-1024 cannot be read (shown as
  `ERROR`).
- On macOS cron, note that `/usr/bin/python3` may be 3.9.
- On Linux, roots are taken from `/etc/ssl/certs/ca-certificates.crt` or
  `/etc/pki/tls/certs/ca-bundle.crt`.
- Python 3.7+ for expiry checks (standard library only).
- For `ssh` sites, the OpenSSH client (`ssh`) in the `PATH`.
- Network access to the HTTPS/SMTP/IMAP/SSH ports of the configured sites.

## Files

| File | Description |
|---|---|
| `check_certs.py` | Main script. |
| `config.json` | Demo configuration: public sites, thresholds and notifications. |
| `server.py`, `web/` | Web interface. |
| `tests/` | Tests, against local servers only: `python3 -m unittest discover -s tests` (need `openssl`). |
| `imgs/` | Screenshots for this documentation. |
| `salida.html` | Generated report (name given by `output`, ignored by git). |
| `README.md`, `CHANGELOG.md` | Documentation and history in Spanish. |
| `README-EN.md`, `CHANGELOG-EN.md` | The same in English. |
| `LICENSE` | MIT license. |

## Interactive web interface (Docker)

`server.py` serves a page that asks for a server and its type (`web`, `smtp`, `imap`, `ssh`) and runs the same
checks as `check_certs.py` on the fly, showing the result on the page. Meant for intranets: **it has no
authentication**.

Type the server, choose the type and press **Comprobar** (check); the port is optional; for `ssh` you can also set the user.
The result shows the number of failures, warnings and passes, the post-quantum summary, the expiry date and the
detailed analysis. Chrome only appears for `web` sites:

<table>
<tr>
<td width="50%" valign="top"><a href="imgs/www-google-com.png"><img src="imgs/www-google-com.png" alt="Result for a web site, with the Chrome box and findings" width="100%"></a><br><sub><code>web</code> type: includes the «Chrome» box and its findings. The Chrome failure counts under «Fallos graves» (serious failures) but not under «PQC (NSA/NIST)».</sub></td>
<td width="50%" valign="top"><a href="imgs/smtp-gmail-com.png"><img src="imgs/smtp-gmail-com.png" alt="Result for an SMTP server, with no Chrome checks" width="100%"></a><br><sub><code>smtp</code> type: same TLS and PQC analysis, nothing about Chrome.</sub></td>
</tr>
</table>

All URLs live under `/certs/` (`/` redirects there and anything else returns 404), so it can be published behind
a reverse proxy that forwards that path without stripping it
(see [how to publish it safely](#publishing-it-on-the-internet-behind-a-reverse-proxy)).

```bash
docker compose up -d --build     # http://server:8080/ (redirects to /certs/)
```

While a server is being checked, the **Parar** (stop) button also stops the scan on the server.

The settings (warning days, timeout, `checks` block) are at the top of `server.py`; after changing them, run
`docker compose up -d --build`. Without Docker: `python3 server.py` (`PORT`, `MAX_SCANS` variables).

### Publishing it on the Internet behind a reverse proxy

> [!CAUTION]
> **NEVER expose this page to the Internet without strong authentication in front of it.** It has no
> authentication of its own and connects to **whatever it is asked to**:
>
> - It accepts private IPs and internal names (`127.0.0.1`, `10.x`, `192.168.x`…) and any port:
>   a stranger could **map your internal network** from the inside.
> - Scans of third parties leave **from your IP**: abuse complaints will reach you.
> - A few requests are enough to take it out of service (`MAX_SCANS` is 4).
>
> Put an identity provider with **MFA or passkeys** in front. Basic authentication (user and password) is not
> enough. If it does not need to be public, a VPN is even safer. Protect **everything, including
> `/certs/api/`**: protecting only the page is useless, because the API can be called directly.

Also make sure the proxy cannot be bypassed: in `docker-compose.yml`, publish the port on loopback only
(as shipped, `"8080:8080"`, it listens on every interface):

```yaml
    ports:
      - "127.0.0.1:8080:8080"
```

The examples assume the proxy runs on the same machine as the container. Change `certs.example.com`, the
certificate paths and your identity provider's details; the provider is what enforces MFA or passkeys.

#### NGINX

Authentication is delegated with `auth_request` to a separate (SSO) service. The validation and login
addresses are **examples**: use the ones in your provider's documentation, which may also require other
headers or routes.

```nginx
# Rate limit (optional); goes outside «server», in the http context
limit_req_zone $binary_remote_addr zone=certs:1m rate=10r/m;

server {
    listen 80;
    server_name certs.example.com;
    return 301 https://$host$request_uri;
}

server {
    listen 443 ssl;
    server_name certs.example.com;
    ssl_certificate     /etc/ssl/certs.example.com/fullchain.pem;
    ssl_certificate_key /etc/ssl/certs.example.com/privkey.pem;

    # Authentication for the WHOLE site, API included
    auth_request /_auth;
    error_page 401 = @login;

    location = /_auth {
        internal;
        proxy_pass http://127.0.0.1:9000/validate;    # your provider
        proxy_pass_request_body off;
        proxy_set_header Content-Length "";
        proxy_set_header X-Original-URL $scheme://$host$request_uri;
    }
    location @login {
        return 302 https://auth.example.com/?rd=$scheme://$host$request_uri;
    }

    # A slow scan can exceed the default 60 s
    proxy_read_timeout 300s;

    location /certs/ {
        proxy_pass http://127.0.0.1:8080;    # no trailing «/»: keeps /certs/
    }
    location = /certs/api/scan {
        limit_req zone=certs burst=5 nodelay;
        proxy_pass http://127.0.0.1:8080;
    }
}
```

#### Apache

Uses OpenID Connect with [mod_auth_openidc](https://github.com/OpenIDC/mod_auth_openidc) (modules `ssl`,
`proxy`, `proxy_http` and `auth_openidc`; on Debian, `a2enmod`). `Require valid-user` lets in any user of
your provider: restrict it there or with `Require claim`.

```apache
<VirtualHost *:80>
    ServerName certs.example.com
    Redirect permanent / https://certs.example.com/
</VirtualHost>

<VirtualHost *:443>
    ServerName certs.example.com
    SSLEngine on
    SSLCertificateFile    /etc/ssl/certs.example.com/fullchain.pem
    SSLCertificateKeyFile /etc/ssl/certs.example.com/privkey.pem

    # Authentication for the WHOLE site, API included
    OIDCProviderMetadataURL https://auth.example.com/.well-known/openid-configuration
    OIDCClientID            certs
    OIDCClientSecret        CHANGE_ME
    OIDCCryptoPassphrase    CHANGE_ME_TOO
    OIDCRedirectURI         https://certs.example.com/oidc/callback

    <Location "/">
        AuthType openid-connect
        Require valid-user
    </Location>

    RedirectMatch permanent "^/certs$" "/certs/"
    # A slow scan can exceed the usual timeout
    ProxyTimeout 300
    ProxyPass        "/certs/" "http://127.0.0.1:8080/certs/"
    ProxyPassReverse "/certs/" "http://127.0.0.1:8080/certs/"
</VirtualHost>
```

When done, check **without being logged in** that neither the page nor the API answers:

```bash
curl -si https://certs.example.com/certs/ | head -1
curl -si -X POST https://certs.example.com/certs/api/scan -d '{"site":"example.com"}' | head -1
# both must give 302 (to the login) or 401, never 200
```

## License

[MIT](LICENSE)
