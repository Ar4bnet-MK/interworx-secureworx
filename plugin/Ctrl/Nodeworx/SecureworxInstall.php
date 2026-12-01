<?php
/** Route: /nodeworx/secureworx/install — install ModSecurity + Fail2Ban */
class Ctrl_Nodeworx_SecureworxInstall extends Ctrl_Nodeworx_Plugin
{
    public function indexAction()
    {
        $Plugin = $this->_getPlugin();
        $result = null;

        if (isset($_POST['stack_mode'])) {
            $csrfFail = Plugin_Secureworx_Csrf::rejectIfInvalid();
            if ($csrfFail) {
                $result = array('ok' => false, 'message' => $csrfFail['message'], 'steps' => array());
            } else {
                $mode = ($_POST['stack_mode'] === 'adopt') ? 'adopt' : 'fresh';
                $result = $Plugin->installStack($mode);
            }
        }

        $this->getView()->assign('title', 'SecureWorx by MK — Install Stack');
        $this->getView()->assign('template', 'nw-install');
        $this->getView()->assign('availability', $Plugin->getPackageAvailability());
        $this->getView()->assign('status', $Plugin->getStatus());
        $this->getView()->assign('result', $result);
        $this->getView()->assign('csrf', $Plugin->csrfToken());
        $this->getView()->assign('plugin_version', $Plugin->getVersion());
        $this->getView()->assign('brand_author', 'MK');
        $this->getView()->assign('active_nav', 'install');
    }
}
