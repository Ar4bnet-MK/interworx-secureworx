<?php
/**
 * Aggregate security feature On/Off checklist for SecureWorx dashboard.
 */
require_once __DIR__ . '/Paths.php';
require_once __DIR__ . '/State.php';
require_once __DIR__ . '/CveWatch.php';

class Plugin_Secureworx_Status
{
    /**
     * @return array{features:array,score:array,warnings:string[],links:array,state:array,cve:array}
     */
    public static function collect()
    {
        $features = array();
        $cve = Plugin_Secureworx_CveWatch::dashboardSlice();

        $modsecPresent = is_file(Plugin_Secureworx_Paths::MODSEC_PLUGIN . '/plugin.ini');
        $f2bPresent = is_file(Plugin_Secureworx_Paths::F2B_PLUGIN . '/plugin.ini');

        $modsecState = self::readJson('/var/lib/iworx-modsecurity/state/plugin.json');
        $f2bState = self::readJson('/var/lib/iworx-fail2ban/state/plugin.json');

        $modsecOn = !empty($modsecState['apache_integration']);
        $f2bOn = !empty($f2bState['fail2ban_integration']);
        $bridgeFile = is_file(Plugin_Secureworx_Paths::MODSEC_BRIDGE);
        $whitelistFile = is_file(Plugin_Secureworx_Paths::F2B_WHITELIST);

        $modsecModule = self::modsecModuleOk();
        $f2bRunning = self::serviceActive('fail2ban');
        $f2bPkg = self::rpmInstalled('fail2ban');
        $modsecPkg = self::rpmInstalled('mod_security');
        $crsPkg = self::rpmInstalled('mod_security_crs');
        $apf = self::serviceActive('apf') || self::apfBinaryPresent();
        $firewalld = self::serviceActive('firewalld');
        $sshdJail = self::jailEnabledHint('sshd');
        $httpdOk = self::httpdSyntaxOk();
        $bridgeJail = $bridgeFile && self::jailEnabledHint('apache-modsecurity');

        $features[] = self::feat('secureworx', 'SecureWorx by MK', true, 'Installed', true);
        $features[] = self::feat('modsec_plugin', 'ModSecurity plugin', $modsecPresent,
            $modsecPresent ? 'Installed' : 'Not installed', true);
        $features[] = self::feat('modsec_pkg', 'mod_security package', $modsecPkg,
            $modsecPkg ? 'Installed' : 'Missing', true);
        $features[] = self::feat('crs_pkg', 'OWASP CRS package', $crsPkg,
            $crsPkg ? 'Installed' : 'Missing', false);
        $features[] = self::feat('modsec_module', 'ModSecurity Apache module', $modsecModule,
            $modsecModule ? 'Loaded/available' : 'Not loaded', true);
        $features[] = self::feat('modsec_integration', 'ModSecurity integration', $modsecOn,
            $modsecOn ? 'On' : 'Off — run ModSecurity Setup', true);
        $features[] = self::feat('f2b_plugin', 'Fail2Ban plugin', $f2bPresent,
            $f2bPresent ? 'Installed' : 'Not installed', true);
        $features[] = self::feat('f2b_pkg', 'Fail2Ban package', $f2bPkg,
            $f2bPkg ? 'Installed' : 'Missing', true);
        $features[] = self::feat('f2b_service', 'Fail2Ban service', $f2bRunning,
            $f2bRunning ? 'Running' : 'Stopped / missing', true);
        $features[] = self::feat('f2b_integration', 'Fail2Ban integration', $f2bOn,
            $f2bOn ? 'On' : 'Off — run Fail2Ban Setup', true);
        $features[] = self::feat('bridge', 'ModSec → Fail2Ban bridge', $bridgeJail || ($bridgeFile && $f2bOn),
            $bridgeFile ? ($bridgeJail ? 'On (jail enabled)' : 'Config present') : 'Off', true);
        $features[] = self::feat('whitelist', 'Server IP Fail2Ban whitelist', $whitelistFile,
            $whitelistFile ? 'Present' : 'Missing — run Fail2Ban Setup', true);
        $features[] = self::feat('sshd_jail', 'SSH (sshd) jail', $sshdJail,
            $sshdJail ? 'On' : 'Off / unknown', false);
        $features[] = self::feat('apf', 'InterWorx APF firewall', $apf,
            $apf ? 'Active / present' : 'Not active', false);
        $features[] = self::feat('firewalld', 'firewalld', !$firewalld,
            $firewalld ? 'Active (often off with APF)' : 'Off (typical with APF)', false);
        $features[] = self::feat('httpd_syntax', 'Apache configtest', $httpdOk,
            $httpdOk ? 'OK' : 'FAIL / unknown', true);

        $cveUrgent = (int)$cve['summary']['urgent'];
        $cveFresh = !empty($cve['available']) && ($cve['age_hours'] === null || $cve['age_hours'] <= 12);
        $features[] = self::feat(
            'cve_watch',
            'CVE Watch (live intel)',
            $cveFresh && $cveUrgent === 0,
            !$cve['available']
                ? 'Not scanned yet'
                : ($cveUrgent > 0
                    ? ($cveUrgent . ' urgent host/site finding(s)')
                    : ('Clean · last scan '
                        . ($cve['age_hours'] !== null ? $cve['age_hours'] . 'h ago' : 'ok'))),
            false
        );

        $required = 0;
        $requiredOk = 0;
        foreach ($features as $f) {
            if (!empty($f['required'])) {
                $required++;
                if (!empty($f['on'])) {
                    $requiredOk++;
                }
            }
        }

        $warnings = array();
        if (!$modsecPresent || !$f2bPresent) {
            $warnings[] = 'Install Stack to deploy both ModSecurity and Fail2Ban.';
        }
        if ($modsecPresent && !$modsecOn) {
            $warnings[] = 'ModSecurity plugin is present but integration is Off.';
        }
        if ($f2bPresent && !$f2bOn) {
            $warnings[] = 'Fail2Ban plugin is present but integration is Off.';
        }
        if ($apf && $firewalld) {
            $warnings[] = 'Both APF and firewalld are active — pick one host firewall owner.';
        }
        if ($modsecOn && $f2bOn && !$bridgeFile) {
            $warnings[] = 'Both plugins integrated but ModSec→Fail2Ban bridge jail file is missing.';
        }
        $hostHi = (int)$cve['summary']['host_high'];
        $siteHi = (int)$cve['summary']['site_high'];
        if (!empty($cve['available']) && ($hostHi > 0 || $siteHi > 0)) {
            $warnings[] = 'CVE Watch: '
                . $siteHi . ' site critical/high · '
                . $hostHi . ' host critical/important (vendor updateinfo). Open CVE Watch.';
        }
        if (!empty($cve['available']) && $cve['age_hours'] !== null && $cve['age_hours'] > 12) {
            $warnings[] = 'CVE Watch data is older than 12h — cron refresh may be stalled.';
        }

        $scorePct = $required > 0 ? (int)round(($requiredOk / $required) * 100) : 0;
        // Soft penalty: site findings weigh more; host errata capped (large Alma kernels lists)
        if (($hostHi > 0 || $siteHi > 0) && $scorePct > 40) {
            $units = $siteHi + ($hostHi > 0 ? min(5, 1 + (int)floor($hostHi / 100)) : 0);
            $scorePct = max(40, $scorePct - min(25, 5 * $units));
        }
        $grade = 'Critical';
        if ($scorePct >= 90) {
            $grade = 'Strong';
        } elseif ($scorePct >= 70) {
            $grade = 'Good';
        } elseif ($scorePct >= 40) {
            $grade = 'Partial';
        }

        return array(
            'features' => $features,
            'score' => array(
                'required_ok' => $requiredOk,
                'required_total' => $required,
                'percent' => $scorePct,
                'grade' => $grade,
            ),
            'warnings' => $warnings,
            'links' => array(
                'modsecurity' => $modsecPresent ? '/nodeworx/modsecurity' : null,
                'modsecurity_setup' => $modsecPresent ? '/nodeworx/modsecurity/setup' : null,
                'fail2ban' => $f2bPresent ? '/nodeworx/fail2ban' : null,
                'fail2ban_setup' => $f2bPresent ? '/nodeworx/fail2ban/setup' : null,
                'cve' => '/nodeworx/secureworx/cve',
            ),
            'state' => Plugin_Secureworx_State::load(),
            'cve' => $cve,
            'plugin_version' => '0.2.3',
        );
    }

    private static function feat($id, $label, $on, $detail, $required)
    {
        return array(
            'id' => $id,
            'label' => $label,
            'on' => (bool)$on,
            'detail' => $detail,
            'required' => (bool)$required,
        );
    }

    private static function readJson($path)
    {
        if (!is_readable($path)) {
            return array();
        }
        $d = json_decode((string)@file_get_contents($path), true);
        return is_array($d) ? $d : array();
    }

    private static function rpmInstalled($name)
    {
        $out = array();
        @exec('rpm -q ' . escapeshellarg($name) . ' 2>/dev/null', $out);
        return isset($out[0]) && strpos($out[0], 'not installed') === false;
    }

    private static function serviceActive($name)
    {
        $out = array();
        @exec('systemctl is-active ' . escapeshellarg($name) . ' 2>/dev/null', $out);
        return isset($out[0]) && trim($out[0]) === 'active';
    }

    private static function apfBinaryPresent()
    {
        return is_executable('/usr/local/sbin/apf') || is_executable('/etc/apf/apf');
    }

    private static function modsecModuleOk()
    {
        if (is_file('/usr/lib64/httpd/modules/mod_security2.so')
            || is_file('/usr/lib/httpd/modules/mod_security2.so')) {
            return true;
        }
        $conf = '/etc/httpd/conf.modules.d/10-mod_security.conf';
        if (is_readable($conf) && preg_match('/^\s*LoadModule\s+security2_module\b/mi', (string)@file_get_contents($conf))) {
            return true;
        }
        return false;
    }

    private static function httpdSyntaxOk()
    {
        if (!is_executable('/usr/sbin/apachectl')) {
            return false;
        }
        // Non-root may fail; treat readable conf + module as soft ok when configtest unavailable
        $out = array();
        $code = 0;
        @exec('/usr/sbin/apachectl -t 2>&1', $out, $code);
        if ($code === 0) {
            return true;
        }
        $raw = implode("\n", $out);
        if (stripos($raw, 'Permission denied') !== false || stripos($raw, 'not allowed') !== false) {
            return self::modsecModuleOk() || is_dir('/etc/httpd');
        }
        return false;
    }

    /**
     * Prefer live fail2ban jail list; fall back to jail.d/*.conf + *.local.
     */
    private static function jailEnabledHint($jail)
    {
        $jail = (string)$jail;
        // Live status (most accurate) — works for iworx via sudo f2b-priv
        $live = self::liveJailNames();
        if (!empty($live)) {
            return in_array($jail, $live, true);
        }

        $files = array_merge(
            glob('/etc/fail2ban/jail.d/*.conf') ?: array(),
            glob('/etc/fail2ban/jail.d/*.local') ?: array()
        );
        if (is_readable('/etc/fail2ban/jail.local')) {
            $files[] = '/etc/fail2ban/jail.local';
        }
        foreach ($files as $f) {
            $c = (string)@file_get_contents($f);
            if (preg_match('/\[' . preg_quote($jail, '/') . '\][^\[]*enabled\s*=\s*true/is', $c)) {
                return true;
            }
        }
        return false;
    }

    /**
     * @return string[]
     */
    private static function liveJailNames()
    {
        static $cache = null;
        if ($cache !== null) {
            return $cache;
        }
        $cache = array();
        $raw = '';
        $priv = '/usr/local/interworx/plugins/fail2ban/bin/f2b-priv';
        if (is_executable($priv)) {
            $out = array();
            $code = 0;
            @exec('sudo -n ' . escapeshellarg($priv) . ' jails 2>/dev/null', $out, $code);
            if ($code === 0) {
                $raw = trim(implode(',', $out));
            }
        }
        if ($raw === '' && is_executable('/usr/bin/fail2ban-client')) {
            $out = array();
            $code = 0;
            @exec('/usr/bin/fail2ban-client status 2>/dev/null', $out, $code);
            foreach ($out as $line) {
                if (stripos($line, 'Jail list:') !== false) {
                    $parts = explode(':', $line, 2);
                    $raw = isset($parts[1]) ? $parts[1] : '';
                    break;
                }
            }
        }
        if ($raw === '') {
            return $cache;
        }
        $raw = str_replace(' ', '', $raw);
        $parts = preg_split('/,+/', $raw) ?: array();
        $cache = array_values(array_filter($parts, function ($j) {
            return $j !== '' && strcasecmp($j, 'Jail') !== 0 && strcasecmp($j, 'list') !== 0;
        }));
        return $cache;
    }
}
