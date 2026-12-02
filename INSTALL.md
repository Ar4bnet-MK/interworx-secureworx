# Install — SecureWorx by MK

**Owner:** Ar4bnet-MK (MK)  
**Requires:** root on InterWorx 8; companion packages for full stack

## What SecureWorx does

1. Installs the **SecureWorx** hub plugin (dashboard + Install Stack UI)  
2. With `stack` / Install Stack: installs & configures **ModSecurity by MK** + **Fail2Ban by MK**  
3. Shows security features On/Off (WAF, bans, APF, firewalld, bridge, SSH jail, …)

## 1. Get SecureWorx only

```bash
cd /root
git clone https://github.com/Ar4bnet-MK/interworx-secureworx.git
cd interworx-secureworx
```

You do **not** need to clone ModSecurity or Fail2Ban.  
`./install.sh stack` and **Install Stack** in the panel **auto-download** them from GitHub Releases into `/var/lib/iworx-secureworx/cache/`.

(Optional: if those repos are already cloned under `/root/`, they are used instead of downloading.)

## 2. Install hub + stack

```bash
chmod +x install.sh
./install.sh stack
```

Modes:

| Mode | Effect |
|------|--------|
| `plugin-only` | Hub only |
| `stack` / `fresh` | Hub + Fresh setup both companions |
| `adopt` | Hub + Adopt/integrate both companions |

## 3. Panel path

**NodeWorx → Server → SecureWorx by MK**

- **Dashboard** — score and On/Off list  
- **CVE Watch** — live OSV / wordpress.org / dnf updateinfo (no CVE DB on disk); cron every 4h  

- **Install Stack** — Fresh / Adopt both plugins  

Unpack companions first if the Install Stack checkbox/detail says package missing.

## 4. One-liner stack (after clones)

```bash
bash /root/interworx-secureworx/install.sh stack
```

## Ownership

Sole maintainer: **Ar4bnet-MK**. No third-party contributions.
