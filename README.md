# SecureWorx by MK (InterWorx)

**Author / Owner:** [Ar4bnet-MK](https://github.com/Ar4bnet-MK) (MK)  
**Version:** 0.2.2  
**Platform:** InterWorx 8 (NodeWorx)

[![Release](https://img.shields.io/github/v/release/Ar4bnet-MK/interworx-secureworx?style=flat-square)](https://github.com/Ar4bnet-MK/interworx-secureworx/releases)
[![License](https://img.shields.io/badge/license-Proprietary-blue?style=flat-square)](LICENSE)
[![Owner](https://img.shields.io/badge/owner-Ar4bnet--MK_only-0f766e?style=flat-square)](https://github.com/Ar4bnet-MK)
[![Website](https://img.shields.io/badge/addons-ar4bnet.com-111827?style=flat-square)](https://addons.ar4bnet.com)
[![CVE Watch](https://img.shields.io/badge/CVE_Watch-live--from--source-0f766e?style=flat-square)](https://github.com/Ar4bnet-MK/interworx-secureworx#screenshots)

Global security hub for InterWorx: one place to **install ModSecurity + Fail2Ban**, see security features **On / Off**, and run **CVE Watch** (live-from-source — OSV / wordpress.org / dnf updateinfo; no CVE DB mirrored on the server).

> Maintained **only** by **Ar4bnet-MK**. This project does **not** accept outside contributors or pull requests.

---

## System map

SecureWorx alone fetches ModSec **0.5.6** + Fail2Ban **0.4.5**. Both companions deploy the English MK blocked page. Whitelist is global `[DEFAULT] ignoreip`; staging is writable by `iworx` (Fail2Ban **0.4.5+**).


```mermaid
flowchart TB
  OP["Operator<br/><small>NodeWorx / root</small>"]
  SW["SecureWorx by MK<br/><small>hub · v0.2.2</small>"]
  MS["ModSecurity by MK<br/><small>WAF · v0.5.6</small>"]
  F2B["Fail2Ban by MK<br/><small>bans · v0.4.5</small>"]
  AP["Apache + ModSec"]
  CRS["OWASP CRS"]
  BR["apache-modsecurity<br/><small>bridge jail</small>"]
  APF["APF optional"]
  BL["MK blocked page<br/><small>403/406/429/503 EN</small>"]
  SVC["fail2ban service"]
  IPT["iptables / netfilter"]

  OP --> SW
  SW --> MS
  SW --> F2B
  MS --> AP
  MS --> CRS
  MS --> BR
  MS --> BL
  F2B --> SVC
  F2B --> BR
  F2B --> BL
  F2B --> APF
  AP --> BL
  BR --> SVC
  SVC --> IPT
  APF --> IPT
```

---

## Screenshots

### SecureWorx dashboard — score + CVE Watch snapshot
![SecureWorx dashboard](docs/assets/dashboard.png)

### CVE Watch — live-from-source + recommended host fixes
![CVE Watch](docs/assets/cve-watch.png)

### ModSecurity by MK (companion)
![ModSecurity by MK](docs/assets/modsecurity.png)

### Fail2Ban by MK (companion)
![Fail2Ban by MK](docs/assets/fail2ban.png)

---

## Features

- **Dashboard** — security score + feature On/Off checklist
- **Install Stack** — Fresh or Adopt for **both** ModSecurity and Fail2Ban
- **CVE Watch** — host package errata + SiteWorx app CVE match (Attack Inbox model; live OSV / wordpress.org / dnf updateinfo — **no CVE DB on disk**)
- Recommended **fixes** for server owners (`dnf update …`), not CVE IDs alone
- Detects APF, firewalld, ModSec integration, Fail2Ban service, bridge jail, SSH jail, whitelist
- Branded **by MK** end-to-end

---

## Roadmap

### Next: CrowdSec (in this panel)

CrowdSec will be the **next SecureWorx feature**, managed from the same hub:

**NodeWorx → Server → SecureWorx by MK**

Planned scope:

- Install / On-Off / status for CrowdSec agent + bouncer from the SecureWorx panel
- Coexist with **Fail2Ban by MK** (not a replacement) — one ban path where they would overlap
- Shared whitelist with existing SecureWorx / Fail2Ban ignoreip
- Dashboard score / feature checklist entry for CrowdSec

ModSecurity stays the WAF; Fail2Ban stays local log→ban; CrowdSec adds behavior + community signals under the same hub.

---

## Recommended install (SecureWorx only — downloads both)

You only need **this** repo. ModSecurity + Fail2Ban are **auto-downloaded** from GitHub Releases (Ar4bnet-MK).

```bash
git clone https://github.com/Ar4bnet-MK/interworx-secureworx.git
cd interworx-secureworx
./install.sh stack
```

Or from the release tarball:

```bash
curl -L -O https://github.com/Ar4bnet-MK/interworx-secureworx/releases/latest/download/interworx-secureworx-0.2.2.tar.gz
tar -xzf interworx-secureworx-0.2.2.tar.gz
cd interworx-secureworx-0.2.2
./install.sh stack
```

### Panel-only hub first

```bash
./install.sh plugin-only
# NodeWorx → SecureWorx by MK → Install Stack
# (Install Stack also auto-fetches companions if missing)
```

---

## Install from release tarball

```bash
curl -L -o interworx-secureworx.tar.gz \
  https://github.com/Ar4bnet-MK/interworx-secureworx/releases/latest/download/interworx-secureworx-0.2.2.tar.gz
tar -xzf interworx-secureworx.tar.gz
cd interworx-secureworx-0.2.2
./install.sh stack
```

Unpack ModSecurity and Fail2Ban packages under:

- `/root/iworx-modsecurity-release/`
- `/root/iworx-fail2ban-release/`

…or clone them as siblings before running `stack`.

---

## After install

1. Open **NodeWorx → Server → SecureWorx by MK**
2. Confirm score / On-Off list (SSH jail, bridge, APF, etc.)
3. Open **CVE Watch** and click Refresh (cron also runs every 4 hours)
4. Use links to ModSecurity by MK and Fail2Ban by MK

CLI: `swx-priv cve-refresh` or `php plugin/bin/swx-ctl cve`

Full steps: see [INSTALL.md](INSTALL.md).

---

## Related projects (same author)

| Repo | Role |
|------|------|
| [interworx-modsecurity](https://github.com/Ar4bnet-MK/interworx-modsecurity) | WAF (ModSecurity) |
| [interworx-fail2ban](https://github.com/Ar4bnet-MK/interworx-fail2ban) | Bans (Fail2Ban) |

---

## Ownership

Copyright © 2026 **Ar4bnet-MK (MK)**. All rights reserved.  
See [LICENSE](LICENSE). Outside contributions are not accepted.

---

## Branded blocked page

Installers deploy an MK security page at `/usr/share/iworx-mk-security/blocked.html` and configure Apache `ErrorDocument` for **403 / 406 / 429 / 503** (replacing the AlmaLinux default test page). Links: [InterWorx stack](https://addons.ar4bnet.com/platform/interworx) · [GitHub](https://github.com/Ar4bnet-MK).
