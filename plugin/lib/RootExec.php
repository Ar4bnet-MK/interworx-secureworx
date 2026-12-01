<?php
require_once __DIR__ . '/Paths.php';

class Plugin_Secureworx_RootExec
{
    public static function run($cmd)
    {
        $cmd = trim((string)$cmd);
        $allowed = array('apply-setup', 'install-stack-plugins', 'fetch-companions', 'ping');
        if (!in_array($cmd, $allowed, true)) {
            return array('ok' => false, 'output' => array(), 'raw' => '', 'method' => 'deny', 'error' => 'command not allowed');
        }
        $priv = Plugin_Secureworx_Paths::PRIV;
        if (function_exists('posix_geteuid') && posix_geteuid() === 0 && is_executable($priv)) {
            $out = array();
            $code = 0;
            @exec(escapeshellarg($priv) . ' ' . escapeshellarg($cmd) . ' 2>&1', $out, $code);
            return array('ok' => ($code === 0), 'output' => $out, 'raw' => implode("\n", $out), 'method' => 'root-priv');
        }
        if (is_executable($priv)) {
            $out = array();
            $code = 0;
            @exec('sudo -n ' . escapeshellarg($priv) . ' ' . escapeshellarg($cmd) . ' 2>&1', $out, $code);
            $raw = implode("\n", $out);
            if (stripos($raw, 'a password is required') === false) {
                return array('ok' => ($code === 0), 'output' => $out, 'raw' => $raw, 'method' => 'sudo-priv');
            }
        }
        return array('ok' => false, 'output' => array(), 'raw' => '', 'method' => 'unavailable', 'error' => 'No privileged path');
    }
}
