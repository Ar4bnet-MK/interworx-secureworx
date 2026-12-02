<?php
/** Route: /nodeworx/secureworx/cve — live-from-source CVE Watch */
class Ctrl_Nodeworx_SecureworxCve extends Ctrl_Nodeworx_Plugin
{
    public function indexAction()
    {
        $Plugin = $this->_getPlugin();
        $result = null;

        if (!empty($_POST['cve_op'])) {
            $csrfFail = Plugin_Secureworx_Csrf::rejectIfInvalid();
            if ($csrfFail) {
                $result = array('ok' => false, 'message' => $csrfFail['message']);
            } else {
                $op = (string)$_POST['cve_op'];
                if ($op === 'refresh') {
                    $result = $Plugin->refreshCveWatch(false);
                    $result['message'] = !empty($result['ok'])
                        ? 'CVE Watch refreshed from live sources (OSV / wordpress.org / dnf updateinfo).'
                        : 'CVE refresh failed — check outbound HTTPS and priv helper.';
                } elseif ($op === 'refresh_force') {
                    $result = $Plugin->refreshCveWatch(true);
                    $result['message'] = !empty($result['ok'])
                        ? 'Forced refresh complete (answer caches cleared).'
                        : 'Forced CVE refresh failed.';
                } elseif ($op === 'scan') {
                    $result = $Plugin->scanCveWatch();
                    $result['message'] = !empty($result['ok'])
                        ? 'CVE scan complete.'
                        : 'CVE scan failed.';
                } else {
                    $result = array('ok' => false, 'message' => 'Unknown operation');
                }
            }
        }

        $last = $Plugin->getCveWatch();
        $status = $Plugin->getStatus();

        $this->getView()->assign('title', 'SecureWorx by MK — CVE Watch');
        $this->getView()->assign('template', 'nw-cve');
        $this->getView()->assign('status', $status);
        $this->getView()->assign('cve', $last);
        $this->getView()->assign('cve_dash', isset($status['cve']) ? $status['cve'] : array());
        $this->getView()->assign('result', $result);
        $this->getView()->assign('csrf', $Plugin->csrfToken());
        $this->getView()->assign('plugin_version', $Plugin->getVersion());
        $this->getView()->assign('brand_author', 'MK');
        $this->getView()->assign('active_nav', 'cve');
    }
}
