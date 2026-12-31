# CHANGELOG

[Versión en español](CHANGELOG.md)

History of changes to `check_certs.py`, grouped by version and by type (`Added`,
`Changed`, `Fixed`). Format inspired by
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [1.12.0] - 2026-12-31

Following the US joint statement of December 30, 2026 and the NIST transition
timelines.

### Added
- "Intercambio RSA" failure: servers accepting RSA key exchange over TLS 1.2,
  even with AES-256-GCM (these used to pass).
- "DSA" failure (DHE-DSS) and "Grupo DHE" failure: parameters below 2048 bits or
  IKE groups 22 to 24 from RFC 5114. DSA signatures in the chain fail too.
- "Vigencia NIST" warning: P-256 or Ed25519 certificate expiring in 2028 or later.
- "Clave de host elíptica" warning on SSH (Ed25519 and P-256).
- `checks.notifyUrgent` (off by default): notifies DSA and obsolete
  Diffie-Hellman groups.

### Changed
- P-256 and Ed25519 are no longer described as sound: they are reported as
  deprecated, and **from 2028-01-01 they automatically become failures**.
- The "Grupos clásicos" warning explains the status of each group.
- On SSH, offering only `sntrup*` is told apart from offering ML-KEM.
- The "PQC (NSA)" column is now "PQC (NSA/NIST)".

### Fixed
- SLH-DSA certificates were reported as insufficient.

## [1.11.0] - 2026-12-27

### Added
- «Cifrados rotos» (broken ciphers) failure: servers accepting NULL, export, RC4,
  DES, 3DES or anonymous suites, even if they also offer good ones.
- Terrapin (CVE-2023-48795) failure for SSH.
- Certificate warnings (informative): name mismatch, chain that cannot be
  validated and a CA expiring before the certificate.
- `notify.errors` (off by default): notifies sites that could not be checked.
- `notify.summary` (off by default): a summary at the end of each run.
- `sites[].port` for `web`, `smtp` and `imap` too, and a port field on the web page.
- `parallel` (default 4): several servers at once, except those sharing an IP address.
- Tests in `tests/`.

### Changed
- TLS 1.2 ciphers are probed with the script's own ClientHello: they no longer
  depend on the local OpenSSL or fail when the server requires a client certificate.
- The Chrome change is no longer applied to private CAs (locally installed ones and
  your own in `checks.caFile`).
- `checks.caFile` is always added to the system roots.
- The report is written atomically.
- `config.json` enables `checks.notifyChrome`.

### Fixed
- «Solo acepta AES-256-GCM» could be reported without having been verified.
- Servers accepting only TLS 1.0/1.1 showed as `ERROR`, with no expiry date.
- A TLS alert without a close used up the timeout; a `warning` level alert was
  taken as a rejection.
- No SNI is sent for IP addresses; the web page accepts bracketed IPv6.
- SSH: `none` cipher or MAC and `gss-*-sha1-*` key exchanges were not failures.
- Misspelled `sites` entries were silently ignored.
- `notify.days: null` and a zero or negative `timeout`.
- A hung notification command blocked the run (now limited to 60 s).
- The web page called the critical threshold «aviso» (warning).

## [1.10.0] - 2026-12-08

### Added
- «Parar» (stop) button on the web page: it also stops the running scan on the server.
- Screenshots of the report and the web page in the README.
- Reverse proxy examples (NGINX and Apache) and security warning.

### Changed
- `config.json` uses real public servers.

### Fixed
- The connection timeout applied to each IP address: an unresponsive port on a name
  with 5 IPs took 50 s. It is now the maximum per port.

## [1.9.2] - 2026-12-08

### Changed
- Chrome checks (chain, key and the missing-hybrid warning) are no longer run for
  `smtp`/`imap`: Chrome is only used for the web.
- The web page, report and console no longer show Chrome for `smtp`, `imap` and
  `ssh`; the report's card view also omits expiry and days left for `ssh`.

## [1.9.1] - 2026-12-05

### Added
- `README-EN.md` and `CHANGELOG-EN.md`, in English.
- MIT license (`LICENSE`).

### Changed
- `config.json` and the documentation examples use generic host names;
  `.gitignore` also excludes the generated report.

## [1.9.0] - 2026-12-05

### Changed
- The analysis works from Python 3.10 (previously 3.15): TLS 1.3 probes use a
  custom ClientHello that does not depend on the local OpenSSL, and the chain is
  also read on 3.10-3.12.

### Fixed
- On Linux the preferred trusted roots file was not found.

## [1.8.0] - 2026-12-05

### Added
- `ssh` sites (optional `port` field, 22 by default): check that only public key
  authentication is accepted (critical and notification if passwords are
  allowed) and analysis of post-quantum and obsolete algorithms.
- `sites[].user` and `checks.sshUser` fields.
- The «PQC (NSA)» badge expands and collapses «Ver análisis».
- With «Ver análisis» open, the row cells are aligned to the top.
- Close button (×) for the analysis in the «PQC (NSA)» column, below the badge;
  red on hover or focus.
- Sound non-CNSA keys (RSA 2048, ECDSA P-256, EdDSA) and SHA-256 signatures go
  from failure to warning; insufficient keys and MD5/SHA-1 signatures fail.
- In SSH, offering HMAC-SHA1 along with better options is a warning, not a
  failure.

### Changed
- Severity: also offering sound classical algorithms (groups, ciphers) goes from
  failure to warning. Not choosing PQC or AES-256-GCM for a client that prefers
  them is now a failure. «Grupos débiles» is renamed «Grupos clásicos».
- The «Caducidad» column is named «Estado» again.

## [1.7.0] - 2026-12-05

### Added
- Optional `-o`/`--output` option to override the config's HTML output file; when
  given, the `output` field is no longer required.

## [1.6.0] - 2026-12-05

### Added
- Detection of certificates affected by the Chrome change of March 15, 2027 (CA
  with an ECDSA P-256 key in the chain).
- Check of the NSA recommendations (PP-26-4956) verifiable from outside: TLS
  versions, PQC key exchange, weak groups, ciphers, chain keys and signatures.
- «Chrome» and «PQC (NSA)» columns with expandable detail, two summary chips and
  equivalent console data.
- Optional `checks` block in the config and `--no-checks` option.

### Changed
- The «Estado» column is renamed «Caducidad»; the report is wider and the card
  view starts below 820 px.

### Fixed
- The expiry check also offers the ML-KEM-1024 groups, so that it does not fail
  with servers accepting only CNSA 2.0.

## [1.5.1] - 2026-11-26

### Changed
- The footer switch no longer shows a text label: it has a **sun** icon on the
  left (light theme) and a **moon** on the right (dark theme), as inline SVG with
  `currentColor`; the active side is highlighted.

## [1.5.0] - 2026-11-26

### Added
- **Light/dark** switch in the report footer. By default the page follows the
  system theme (`prefers-color-scheme`) and reacts to its changes; choosing a
  different theme pins it, and choosing the system's current one resumes
  automatic tracking. Implemented with a checkbox, a minimal dependency-free
  script and CSS variables.

## [1.4.0] - 2026-11-26

### Changed
- The HTML report adapts to the browser's **light or dark** system theme through
  `color-scheme` and `@media (prefers-color-scheme: dark)`, with the whole
  palette in CSS variables.

## [1.3.0] - 2026-11-15

### Changed
- Within each color group, sites are sorted **by expiry date** (soonest first),
  then alphabetically. Errors stay at the end. Previously sorted by days left.

## [1.2.0] - 2026-11-15

### Changed
- All report dates are shown in the system's **local time** with the UTC offset.
  Previously UTC. Days left are still computed in UTC.

## [1.1.0] - 2026-11-15

### Added
- **ERROR** state (gray) for unreachable servers (DNS, timeout, failed TLS
  handshake) or unknown type, without blocking the report.
- Final console summary with counts per state.
- Exit code 1 when a notification command fails.

### Changed
- Visual and logical reorganization of the report after interface tests.

## [1.0.0] - 2026-11-15

First working version.

### Added
- Reading of the JSON configuration file (`-c`) with validation of required
  fields (`output`, `sites`) and reasonable defaults.
- Connection by server type, trying several ports: `web` 443; `smtp` 465, 587 and
  25 with STARTTLS; `imap` 993 and 143 with STARTTLS.
- Expiry date (`notAfter`) read from the certificate through the TLS handshake,
  without validating chain or host name.
- Self-contained, responsive HTML report with summary chips and a color-coded
  table sorted by urgency.
- Status colors based on `notify.days` (D): red ≤ D, orange ≤ D×3, green
  otherwise.
- Notifications through `notify.command`, quoted with `shlex.quote`, once per site
  and run.
- Optional `-t/--timeout` and `-q/--quiet` options.
