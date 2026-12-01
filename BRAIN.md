# SecureWorx by MK — Brain plan

**Sole owner / only contributor:** [Ar4bnet-MK](https://github.com/Ar4bnet-MK) (brand **MK**)  
Outside contributors, co-authors, and pull requests are **not accepted**. Every commit and GitHub Release must be authored solely by **Ar4bnet-MK**.

## Role

Global InterWorx security hub: install ModSecurity + Fail2Ban together, show host security features On/Off, score the stack.

## Map (this product)

```
Operator → SecureWorx (hub)
              ├─► ModSecurity by MK  → Apache/ModSec + OWASP CRS
              │                         └─► bridge jail apache-modsecurity
              └─► Fail2Ban by MK     → fail2ban service → iptables
                                        └─► APF allow sync (optional)
```

## Comments

- **Strength:** One download path. Companions auto-fetch from Ar4bnet-MK GitHub Releases when only SecureWorx is installed.
- **Risk:** Companion version pins must match published tags (`v0.5.4` / `v0.4.4`).
- **Do not:** Merge outside PRs or publish releases with `Co-authored-by` trailers (creates @cursoragent on Contributors).

## Related

- [interworx-modsecurity](https://github.com/Ar4bnet-MK/interworx-modsecurity)
- [interworx-fail2ban](https://github.com/Ar4bnet-MK/interworx-fail2ban)
