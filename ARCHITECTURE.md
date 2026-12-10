# SecureWorx by MK — Architecture

**Sole owner / only contributor:** [Ar4bnet-MK](https://github.com/Ar4bnet-MK) (brand **MK**)  
**Latest:** v0.2.3 · Homepage: https://addons.ar4bnet.com/product/secureworx  

Outside contributors, co-authors, and pull requests are **not accepted**. Every commit and GitHub Release must be authored solely by **Ar4bnet-MK** (`info@ar4bnet.com`).

## Role

Global InterWorx security hub: install ModSecurity + Fail2Ban together, show host security features On/Off, score the stack, deploy MK blocked page, and **CVE Watch** (live-from-source — same model as Attack Inbox).

## Map (this product)

```
Operator → SecureWorx (hub) v0.2.3
              ├─► ModSecurity by MK v0.5.7 → Apache/ModSec + OWASP CRS
              │                              ├─► bridge jail apache-modsecurity
              │                              └─► MK blocked page (403/406/429/503)
              ├─► Fail2Ban by MK v0.4.5   → fail2ban → iptables
              │                              ├─► APF allow sync (optional)
              │                              └─► MK blocked page (same path)
              └─► CVE Watch (live sources)
                     ├─► Host: dnf/yum updateinfo (vendor errata)
                     └─► Sites: OSV API + wordpress.org stable-check
                                (+ small answer cache, 24h — NOT a CVE DB mirror)
```

## CVE Watch rules

- **Do not** download or mirror a full CVE database onto the server.
- Query **sources** on demand / every 4h cron (`swx-priv cve-refresh`).
- Persist only: last scan JSON + OSV/WP **answer** caches under `/var/lib/iworx-secureworx/cve/`.
- Soft impact on SecureWorx score when urgent host/site findings exist.

## Roadmap (next)

**CrowdSec integration inside SecureWorx** (NodeWorx → Server → SecureWorx by MK):

```
Operator → SecureWorx (hub)
              ├─► ModSecurity by MK     (WAF — keep)
              ├─► Fail2Ban by MK        (local bans — keep)
              ├─► CrowdSec              (NEXT — agent/bouncer On/Off, coexist)
              └─► CVE Watch             (live sources — shipped)
```

- UI lives in the **SecureWorx panel**, not a separate product page first.
- Coexist with Fail2Ban (shared whitelist; avoid double-ban on the same jail).
- Hub score/checklist gets a CrowdSec On/Off row.

## Comments

- **Strength:** One download path; companions auto-fetch from GitHub Releases; English MK blocked page on install; CVE Watch aligned with Attack Inbox.
- **Risk:** Companion pins must stay on `v0.5.7` / `v0.4.5`; catalog on addons.ar4bnet.com (.132) may lag release tags; CVE Watch needs outbound HTTPS to api.osv.dev / wordpress.org / repos.
- **SEO:** Repo topics + homepage set (interworx, security, modsecurity, fail2ban, …).
- **Next:** CrowdSec in SecureWorx panel.
- **Do not:** Merge outside PRs or publish with `Co-authored-by`.

## Related

- [interworx-modsecurity](https://github.com/Ar4bnet-MK/interworx-modsecurity) v0.5.7
- [interworx-fail2ban](https://github.com/Ar4bnet-MK/interworx-fail2ban) v0.4.5
- [attack-inbox](https://github.com/Ar4bnet-MK/attack-inbox) (Plesk — CVE pattern source)
