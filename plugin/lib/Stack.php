<?php
/**
 * Install ModSecurity + Fail2Ban together (maximum security stack).
 * Branded by MK — SecureWorx.
 */
require_once __DIR__ . '/Paths.php';
require_once __DIR__ . '/State.php';
require_once __DIR__ . '/RootExec.php';
require_once __DIR__ . '/Status.php';

class Plugin_Secureworx_Stack
{
    /**
     * @return array{modsec:?string,fail2ban:?string,detail:string,ready:bool}
     */
    public static function packageAvailability()
    {
        $mod = self::locateModsecPackage();
        $f2b = self::locateFail2banPackage();

        $modPresent = is_file(Plugin_Secureworx_Paths::MODSEC_PLUGIN . '/plugin.ini');
        $f2bPresent = is_file(Plugin_Secureworx_Paths::F2B_PLUGIN . '/plugin.ini');

        $ready = ($modPresent || $mod) && ($f2bPresent || $f2b);
        $parts = array();
        $parts[] = $modPresent ? 'ModSecurity plugin on disk' : ($mod ? ('ModSec pkg: ' . $mod) : 'ModSecurity will auto-download from GitHub');
        $parts[] = $f2bPresent ? 'Fail2Ban plugin on disk' : ($f2b ? ('Fail2Ban pkg: ' . $f2b) : 'Fail2Ban will auto-download from GitHub');

        // SecureWorx-only installs are always "ready" — missing packages are fetched from GitHub Releases.
        return array(
            'modsec' => $modPresent ? Plugin_Secureworx_Paths::MODSEC_PLUGIN : $mod,
            'fail2ban' => $f2bPresent ? Plugin_Secureworx_Paths::F2B_PLUGIN : $f2b,
            'modsec_present' => $modPresent,
            'fail2ban_present' => $f2bPresent,
            'modsec_package' => $mod,
            'fail2ban_package' => $f2b,
            'detail' => implode(' · ', $parts),
            'ready' => true,
            'will_fetch' => (!$modPresent && !$mod) || (!$f2bPresent && !$f2b),
        );
    }

    /**
     * Download companion plugins from Ar4bnet-MK GitHub Releases if not already present.
     *
     * @return array{ok:bool,message:string,modsec:?string,fail2ban:?string}
     */
    public static function ensureCompanionsFetched()
    {
        $mod = self::locateModsecPackage();
        $f2b = self::locateFail2banPackage();
        $modPresent = is_file(Plugin_Secureworx_Paths::MODSEC_PLUGIN . '/plugin.ini');
        $f2bPresent = is_file(Plugin_Secureworx_Paths::F2B_PLUGIN . '/plugin.ini');

        if (($modPresent || $mod) && ($f2bPresent || $f2b)) {
            return array(
                'ok' => true,
                'message' => 'companions already available',
                'modsec' => $modPresent ? Plugin_Secureworx_Paths::MODSEC_PLUGIN : $mod,
                'fail2ban' => $f2bPresent ? Plugin_Secureworx_Paths::F2B_PLUGIN : $f2b,
            );
        }

        if (!is_dir(Plugin_Secureworx_Paths::STAGING_DIR)) {
            @mkdir(Plugin_Secureworx_Paths::STAGING_DIR, 0755, true);
        }
        @file_put_contents(
            Plugin_Secureworx_Paths::STAGING_DIR . '/companion-versions.txt',
            'MODSEC_RELEASE=' . Plugin_Secureworx_Paths::MODSEC_RELEASE . "\n"
            . 'F2B_RELEASE=' . Plugin_Secureworx_Paths::F2B_RELEASE . "\n"
        );

        $r = Plugin_Secureworx_RootExec::run('fetch-companions');
        $mod = self::locateModsecPackage();
        $f2b = self::locateFail2banPackage();
        $ok = ($mod || $modPresent) && ($f2b || $f2bPresent);
        return array(
            'ok' => $ok || !empty($r['ok']),
            'message' => !empty($r['ok'])
                ? ($r['raw'] ?: 'fetched companions from GitHub')
                : ('fetch failed: ' . ($r['raw'] ?: $r['error'] ?? 'unknown')),
            'modsec' => $mod,
            'fail2ban' => $f2b,
        );
    }

    private static function locateModsecPackage()
    {
        $ver = Plugin_Secureworx_Paths::MODSEC_RELEASE;
        return self::findPackage('modsecurity', array(
            Plugin_Secureworx_Paths::CACHE_DIR . '/interworx-modsecurity-' . $ver,
            '/root/interworx-modsecurity',
            '/root/iworx-modsecurity-release/interworx-modsecurity-' . $ver,
            '/root/iworx-modsecurity-release/interworx-modsecurity-0.5.6',
        ), '/root/iworx-modsecurity-release/interworx-modsecurity-*');
    }

    private static function locateFail2banPackage()
    {
        $ver = Plugin_Secureworx_Paths::F2B_RELEASE;
        return self::findPackage('fail2ban', array(
            Plugin_Secureworx_Paths::CACHE_DIR . '/interworx-fail2ban-' . $ver,
            '/root/interworx-fail2ban',
            '/root/iworx-fail2ban-release/interworx-fail2ban-' . $ver,
            '/root/iworx-fail2ban-release/interworx-fail2ban-0.4.5',
        ), '/root/iworx-fail2ban-release/interworx-fail2ban-*');
    }

    /**
     * @param string $mode fresh|adopt
     * @return array
     */
    public static function installBoth($mode = 'fresh')
    {
        $mode = ($mode === 'adopt') ? 'adopt' : 'fresh';
        $steps = array();
        $ok = true;
        // Never graceful-reload Apache mid NodeWorx web request.
        putenv('IWORX_DEFER_APACHE_RELOAD=1');
        putenv('IWORX_SWX_STACK=1');

        $add = function ($name, $stepOk, $message) use (&$steps, &$ok) {
            $steps[] = array('step' => $name, 'ok' => (bool)$stepOk, 'message' => (string)$message);
            if (!$stepOk) {
                $ok = false;
            }
        };

        // dirs
        foreach (array(Plugin_Secureworx_Paths::STATE_DIR, Plugin_Secureworx_Paths::STAGING_DIR, Plugin_Secureworx_Paths::CACHE_DIR) as $d) {
            if (!is_dir($d)) {
                @mkdir($d, 0755, true);
            }
        }
        Plugin_Secureworx_RootExec::run('apply-setup');
        $add('ensure_dirs', is_dir(Plugin_Secureworx_Paths::STATE_DIR), 'dirs ready');

        if (!$ok) {
            return self::finish($ok, $mode, $steps);
        }

        // Auto-download ModSecurity + Fail2Ban from GitHub if not present (SecureWorx-only install).
        $fetched = self::ensureCompanionsFetched();
        $add('fetch_companions', !empty($fetched['ok']), isset($fetched['message']) ? $fetched['message'] : 'fetch');
        if (!$ok) {
            return self::finish($ok, $mode, $steps);
        }

        $avail = self::packageAvailability();

        // deploy missing plugin trees
        if (!empty($avail['modsec_present']) && !empty($avail['fail2ban_present'])) {
            $add('deploy_plugin_files', true, 'both plugins already present');
        } else {
            $lines = array();
            if (empty($avail['modsec_present'])) {
                $pkg = !empty($avail['modsec_package']) ? $avail['modsec_package'] : (isset($fetched['modsec']) ? $fetched['modsec'] : null);
                if ($pkg) {
                    $lines[] = 'modsec=' . $pkg;
                }
            }
            if (empty($avail['fail2ban_present'])) {
                $pkg = !empty($avail['fail2ban_package']) ? $avail['fail2ban_package'] : (isset($fetched['fail2ban']) ? $fetched['fail2ban'] : null);
                if ($pkg) {
                    $lines[] = 'fail2ban=' . $pkg;
                }
            }
            if (!$lines) {
                $add('deploy_plugin_files', false, 'companion packages still missing after fetch');
                return self::finish(false, $mode, $steps);
            }
            @file_put_contents(Plugin_Secureworx_Paths::STAGING_DIR . '/stack-packages.txt', implode("\n", $lines) . "\n");
            @file_put_contents(Plugin_Secureworx_Paths::STAGING_DIR . '/stack-mode.txt', $mode . "\n");
            $r = Plugin_Secureworx_RootExec::run('install-stack-plugins');
            $present = is_file(Plugin_Secureworx_Paths::MODSEC_PLUGIN . '/plugin.ini')
                && is_file(Plugin_Secureworx_Paths::F2B_PLUGIN . '/plugin.ini');
            $add(
                'deploy_plugin_files',
                !empty($r['ok']) || $present,
                !empty($r['ok']) ? ($r['raw'] ?: 'plugins deployed') : ($r['raw'] ?: 'deploy failed')
            );
        }

        if (!$ok) {
            return self::finish($ok, $mode, $steps);
        }

        // Best-effort enable (never fail stack — plugins may already be on)
        $msgs = array();
        if (is_executable('/home/interworx/bin/nodeworx.pex') && php_sapi_name() === 'cli') {
            foreach (array('modsecurity', 'fail2ban', 'secureworx') as $name) {
                $out = array();
                $code = 0;
                @exec(
                    '/home/interworx/bin/nodeworx.pex -u -n -c Plugins -a edit --plugin_name '
                    . escapeshellarg($name) . ' --status 1 2>&1',
                    $out,
                    $code
                );
                $msgs[] = $name . '=' . ($code === 0 ? 'on' : 'note');
            }
        } else {
            $msgs[] = 'skipped in panel (plugins already loadable)';
        }
        $add('enable_plugins', true, implode(', ', $msgs));

        // ModSecurity via CLI subprocess (avoids InterWorx ErrorHandler + class conflicts)
        $mod = self::runCtlSetup(
            Plugin_Secureworx_Paths::MODSEC_PLUGIN . '/bin/modsec-ctl',
            $mode
        );
        $add('setup_modsecurity', !empty($mod['ok']), isset($mod['message']) ? $mod['message'] : 'modsec setup');
        foreach (isset($mod['steps']) ? $mod['steps'] : array() as $s) {
            $steps[] = array(
                'step' => 'modsec:' . (isset($s['step']) ? $s['step'] : '?'),
                'ok' => !empty($s['ok']),
                'message' => isset($s['message']) ? $s['message'] : '',
            );
        }
        if (empty($mod['ok'])) {
            return self::finish(false, $mode, $steps);
        }

        // Fail2Ban via CLI
        $f2b = self::runCtlSetup(
            Plugin_Secureworx_Paths::F2B_PLUGIN . '/bin/f2b-ctl',
            $mode
        );
        $add('setup_fail2ban', !empty($f2b['ok']), isset($f2b['message']) ? $f2b['message'] : 'fail2ban setup');
        foreach (isset($f2b['steps']) ? $f2b['steps'] : array() as $s) {
            $steps[] = array(
                'step' => 'f2b:' . (isset($s['step']) ? $s['step'] : '?'),
                'ok' => !empty($s['ok']),
                'message' => isset($s['message']) ? $s['message'] : '',
            );
        }
        if (empty($f2b['ok'])) {
            return self::finish(false, $mode, $steps);
        }

        // One deferred Apache reload at the end (avoid mid-request graceful from ModSec setup).
        $reload = self::safeApacheGraceful();
        $add('apache_reload', true, $reload);

        $s = Plugin_Secureworx_State::load();
        $s['stack_installed_at'] = gmdate('c');
        $s['notes'] = "Stack installed via SecureWorx by MK ($mode).";
        $s['version'] = '0.1.0';
        $saved = Plugin_Secureworx_State::save($s);
        $add('record_state', $saved, $saved ? 'SecureWorx state saved' : 'state save failed');

        return self::finish($ok, $mode, $steps);
    }

    /**
     * @param bool   $ok
     * @param string $mode
     * @param array  $steps
     * @return array
     */
    private static function finish($ok, $mode, array $steps)
    {
        putenv('IWORX_DEFER_APACHE_RELOAD');
        putenv('IWORX_SWX_STACK');
        return array(
            'ok' => $ok,
            'mode' => $mode,
            'message' => $ok
                ? "SecureWorx stack complete ($mode): ModSecurity + Fail2Ban."
                : 'SecureWorx stack install failed — see steps.',
            'steps' => $steps,
            'status' => Plugin_Secureworx_Status::collect(),
        );
    }

    /**
     * Run plugin ctl setup in a separate PHP process.
     *
     * @param string $ctl
     * @param string $mode
     * @return array
     */
    private static function runCtlSetup($ctl, $mode)
    {
        if (!is_file($ctl)) {
            return array('ok' => false, 'message' => "missing $ctl", 'steps' => array());
        }
        @chmod($ctl, 0755);
        $php = self::phpCliBinary();
        $cmd = 'IWORX_DEFER_APACHE_RELOAD=1 IWORX_SWX_STACK=1 '
            . escapeshellarg($php) . ' '
            . escapeshellarg($ctl) . ' setup ' . escapeshellarg($mode) . ' 2>&1';
        $out = array();
        $code = 0;
        @exec($cmd, $out, $code);
        $raw = implode("\n", $out);
        $json = json_decode($raw, true);
        if (!is_array($json)) {
            // Sometimes pretty JSON is mixed with notices — try last {...}
            if (preg_match('/\{.*\}\s*$/s', $raw, $m)) {
                $json = json_decode($m[0], true);
            }
        }
        if (!is_array($json)) {
            return array(
                'ok' => false,
                'message' => 'setup ctl returned non-JSON (php=' . $php . '): ' . substr($raw, 0, 400),
                'steps' => array(),
            );
        }
        if (!isset($json['ok'])) {
            $json['ok'] = ($code === 0);
        }
        return $json;
    }

    /**
     * Resolve a real PHP CLI binary (never php-fpm / php-cgi from the panel SAPI).
     *
     * @return string
     */
    private static function phpCliBinary()
    {
        $candidates = array(
            '/usr/bin/php',
            '/bin/php',
            '/usr/local/bin/php',
        );
        // Prefer matching major.minor CLI if available (e.g. php82)
        if (defined('PHP_MAJOR_VERSION') && defined('PHP_MINOR_VERSION')) {
            $ver = PHP_MAJOR_VERSION . PHP_MINOR_VERSION;
            array_unshift($candidates, '/usr/bin/php' . $ver);
        }
        foreach ($candidates as $bin) {
            if (is_executable($bin) && self::isCliPhp($bin)) {
                return $bin;
            }
        }
        // PHP_BINARY is often php-fpm under NodeWorx — only use if clearly CLI.
        if (defined('PHP_BINARY') && PHP_BINARY && is_executable(PHP_BINARY) && self::isCliPhp(PHP_BINARY)) {
            return PHP_BINARY;
        }
        return '/usr/bin/php';
    }

    /**
     * @param string $bin
     * @return bool
     */
    private static function isCliPhp($bin)
    {
        $base = strtolower(basename($bin));
        if (strpos($base, 'fpm') !== false || strpos($base, 'cgi') !== false) {
            return false;
        }
        $out = array();
        $code = 0;
        @exec(escapeshellarg($bin) . ' -v 2>&1', $out, $code);
        $raw = implode(' ', $out);
        return ($code === 0 && stripos($raw, '(cli)') !== false);
    }

    private static function findPackage($kind, array $preferred, $globPat)
    {
        foreach ($preferred as $p) {
            if (self::validPkg($p, $kind)) {
                return $p;
            }
        }
        $found = glob($globPat) ?: array();
        rsort($found);
        foreach ($found as $p) {
            if (self::validPkg($p, $kind)) {
                return $p;
            }
        }
        return null;
    }

    private static function validPkg($dir, $kind)
    {
        if (!is_dir($dir . '/plugin') || !is_file($dir . '/plugin/plugin.ini')) {
            return false;
        }
        if ($kind === 'modsecurity') {
            return is_file($dir . '/plugin/Plugin/Modsecurity.php');
        }
        if ($kind === 'fail2ban') {
            return is_file($dir . '/plugin/Plugin/Fail2ban.php');
        }
        return false;
    }

    /**
     * Best-effort graceful after stack (modsec-priv).
     *
     * @return string
     */
    private static function safeApacheGraceful()
    {
        $priv = '/usr/local/interworx/plugins/modsecurity/bin/modsec-priv';
        if (!is_executable($priv)) {
            return 'modsec-priv missing — reload apache manually if needed';
        }
        $out = array();
        $code = 0;
        @exec('sudo -n ' . escapeshellarg($priv) . ' graceful 2>&1', $out, $code);
        if ($code === 0) {
            return 'apache graceful ok';
        }
        if (function_exists('posix_geteuid') && posix_geteuid() === 0) {
            $out = array();
            $code = 0;
            @exec(escapeshellarg($priv) . ' graceful 2>&1', $out, $code);
            return ($code === 0) ? 'apache graceful ok' : ('reload note: ' . implode(' ', $out));
        }
        return 'reload deferred/note: ' . implode(' ', $out);
    }
}
