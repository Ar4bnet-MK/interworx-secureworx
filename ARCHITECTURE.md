# SecureWorx by MK — Architecture

**Sole owner / only contributor:** [Ar4bnet-MK](https://github.com/Ar4bnet-MK) (brand **MK**)  
**Latest:** v0.1.4 · Homepage: https://addons.ar4bnet.com/product/secureworx  

Outside contributors, co-authors, and pull requests are **not accepted**. Every commit and GitHub Release must be authored solely by **Ar4bnet-MK** (`info@ar4bnet.com`).

## Role

Global InterWorx security hub: install ModSecurity + Fail2Ban together, show host security features On/Off, score the stack, deploy MK blocked page.

## Map (this product)

```
Operator → SecureWorx (hub) v0.1.4
              ├─► ModSecurity by MK v0.5.4 → Apache/ModSec + OWASP CRS
              │                              ├─► bridge jail apache-modsecurity
              │                              └─► MK blocked page (403/406/429/503)
              └─► Fail2Ban by MK v0.4.5   → fail2ban → iptables
                                             ├─► APF allow sync (optional)
                                             └─► MK blocked page (same path)
```

## Comments

- **Strength:** One download path; companions auto-fetch from GitHub Releases; English MK blocked page on install.
- **Risk:** Companion pins must stay on `v0.5.4` / `v0.4.5`; catalog on addons.ar4bnet.com (.132) may lag release tags.
- **SEO:** Repo topics + homepage set (interworx, security, modsecurity, fail2ban, …).
- **Do not:** Merge outside PRs or publish with `Co-authored-by`.

## Related

- [interworx-modsecurity](https://github.com/Ar4bnet-MK/interworx-modsecurity) v0.5.4
- [interworx-fail2ban](https://github.com/Ar4bnet-MK/interworx-fail2ban) v0.4.5
