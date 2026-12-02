<?php
class Plugin_Secureworx_Paths
{
    const PLUGIN_DIR = '/usr/local/interworx/plugins/secureworx';
    const STATE_DIR = '/var/lib/iworx-secureworx/state';
    const STAGING_DIR = '/var/lib/iworx-secureworx/staging';
    const CACHE_DIR = '/var/lib/iworx-secureworx/cache';
    const CVE_DIR = '/var/lib/iworx-secureworx/cve';
    const CVE_LAST = '/var/lib/iworx-secureworx/cve/cve_last.json';
    const STATE_FILE = '/var/lib/iworx-secureworx/state/plugin.json';
    const PRIV = '/usr/local/interworx/plugins/secureworx/bin/swx-priv';
    const SUDOERS = '/etc/sudoers.d/iworx-secureworx';

    const MODSEC_PLUGIN = '/usr/local/interworx/plugins/modsecurity';
    const F2B_PLUGIN = '/usr/local/interworx/plugins/fail2ban';
    const MODSEC_BRIDGE = '/etc/fail2ban/jail.d/50-iworx-modsecurity.local';
    const F2B_WHITELIST = '/etc/fail2ban/jail.d/99-iworx-whitelist.local';

    /** Bundled/fetched companion package versions (GitHub Releases by Ar4bnet-MK). */
    const MODSEC_RELEASE = '0.5.4';
    const F2B_RELEASE = '0.4.5';
}
