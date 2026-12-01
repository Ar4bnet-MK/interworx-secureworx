# SecureWorx by MK (InterWorx)

**Author / Owner:** [Ar4bnet-MK](https://github.com/Ar4bnet-MK) (MK)  
**Version:** 0.1.3  
**Platform:** InterWorx 8 (NodeWorx)

Global security hub for InterWorx: one place to **install ModSecurity + Fail2Ban**, and see security features **On / Off** (WAF, bans, firewall, bridge, SSH jail, and more).

> Maintained **only** by **Ar4bnet-MK**. This project does **not** accept outside contributors or pull requests.

---

## Features

- **Dashboard** — security score + feature On/Off checklist
- **Install Stack** — Fresh or Adopt for **both** ModSecurity and Fail2Ban
- Detects APF, firewalld, ModSec integration, Fail2Ban service, bridge jail, SSH jail, whitelist
- Branded **by MK** end-to-end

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
curl -L -O https://github.com/Ar4bnet-MK/interworx-secureworx/releases/latest/download/interworx-secureworx-0.1.3.tar.gz
tar -xzf interworx-secureworx-0.1.3.tar.gz
cd interworx-secureworx-0.1.3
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
  https://github.com/Ar4bnet-MK/interworx-secureworx/releases/latest/download/interworx-secureworx-0.1.3.tar.gz
tar -xzf interworx-secureworx.tar.gz
cd interworx-secureworx-0.1.3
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
3. Use links to ModSecurity by MK and Fail2Ban by MK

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
