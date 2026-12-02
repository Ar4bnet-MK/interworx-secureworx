<?php
/**
 * SecureWorx CVE Watch — read last live-from-source scan; trigger refresh via priv helper.
 * No full CVE database is stored on this server.
 */
require_once __DIR__ . '/Paths.php';
require_once __DIR__ . '/RootExec.php';

class Plugin_Secureworx_CveWatch
{
    /**
     * @return array
     */
    public static function loadLast()
    {
        $path = Plugin_Secureworx_Paths::CVE_LAST;
        if (!is_readable($path)) {
            return array(
                'ok' => false,
                'missing' => true,
                'summary' => array(
                    'host_cves' => 0,
                    'host_high' => 0,
                    'site_findings' => 0,
                    'site_high' => 0,
                    'urgent' => 0,
                ),
                'note' => 'No CVE scan yet — run Refresh CVE Watch',
                'ts' => null,
            );
        }
        $raw = (string)@file_get_contents($path);
        $data = json_decode($raw, true);
        if (!is_array($data)) {
            return array('ok' => false, 'error' => 'corrupt cve_last.json', 'summary' => array('urgent' => 0));
        }
        return $data;
    }

    /**
     * @param bool $force
     * @return array
     */
    public static function refresh($force = false)
    {
        $cmd = $force ? 'cve-refresh --force' : 'cve-refresh';
        // RootExec allows only fixed tokens; pass via dedicated methods
        return self::runPriv($force ? 'cve-refresh-force' : 'cve-refresh');
    }

    /**
     * @return array
     */
    public static function scanNow()
    {
        return self::runPriv('cve-scan');
    }

    /**
     * Compact dashboard/status payload.
     *
     * @return array
     */
    public static function dashboardSlice()
    {
        $last = self::loadLast();
        $summary = isset($last['summary']) && is_array($last['summary']) ? $last['summary'] : array();
        $host = isset($last['host']) && is_array($last['host']) ? $last['host'] : array();
        $site = isset($last['site']) && is_array($last['site']) ? $last['site'] : array();
        $siteSum = isset($site['summary']) && is_array($site['summary']) ? $site['summary'] : array();

        $urgent = (int)(isset($summary['urgent']) ? $summary['urgent'] : 0);
        $hostHi = (int)(isset($summary['host_high']) ? $summary['host_high'] : 0);
        $siteHi = (int)(isset($summary['site_high']) ? $summary['site_high'] : 0);
        $ageHours = null;
        if (!empty($last['ts'])) {
            $t = strtotime((string)$last['ts']);
            if ($t) {
                $ageHours = (int)floor((time() - $t) / 3600);
            }
        }

        return array(
            'available' => empty($last['missing']),
            'ok' => !empty($last['ok']),
            'ts' => isset($last['ts']) ? $last['ts'] : null,
            'age_hours' => $ageHours,
            'mode' => 'live-from-source',
            'summary' => array(
                'host_cves' => (int)(isset($summary['host_cves']) ? $summary['host_cves'] : 0),
                'host_high' => $hostHi,
                'site_findings' => (int)(isset($summary['site_findings']) ? $summary['site_findings'] : 0),
                'site_high' => $siteHi,
                'urgent' => $urgent,
                'site_domains' => (int)(isset($siteSum['domains']) ? $siteSum['domains'] : 0),
                'site_apps' => (int)(isset($siteSum['apps']) ? $siteSum['apps'] : 0),
            ),
            'host_detail' => isset($host['detail']) ? $host['detail'] : '',
            'site_note' => isset($site['note']) ? $site['note'] : '',
            'top_fixes' => array_slice(isset($host['fixes']) && is_array($host['fixes']) ? $host['fixes'] : array(), 0, 8),
            'top_host' => array_slice(isset($host['items']) && is_array($host['items']) ? $host['items'] : array(), 0, 8),
            'top_site' => array_slice(isset($site['findings']) && is_array($site['findings']) ? $site['findings'] : array(), 0, 12),
        );
    }

    /**
     * @param string $cmd
     * @return array
     */
    private static function runPriv($cmd)
    {
        $r = Plugin_Secureworx_RootExec::run($cmd);
        $json = null;
        if (!empty($r['raw'])) {
            $json = json_decode((string)$r['raw'], true);
        }
        if (!is_array($json) && !empty($r['output']) && is_array($r['output'])) {
            $json = json_decode(implode("\n", $r['output']), true);
        }
        return array(
            'ok' => !empty($r['ok']),
            'method' => isset($r['method']) ? $r['method'] : '',
            'error' => isset($r['error']) ? $r['error'] : null,
            'raw' => isset($r['raw']) ? $r['raw'] : '',
            'result' => is_array($json) ? $json : null,
            'last' => self::loadLast(),
        );
    }
}
