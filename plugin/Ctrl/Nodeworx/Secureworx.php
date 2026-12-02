<?php
/** Route: /nodeworx/secureworx — security features On/Off dashboard */
class Ctrl_Nodeworx_Secureworx extends Ctrl_Nodeworx_Plugin
{
    public function indexAction()
    {
        $Plugin = $this->_getPlugin();
        $status = $Plugin->getStatus();
        $this->getView()->assign('title', 'SecureWorx by MK');
        $this->getView()->assign('template', 'nw-dashboard');
        $this->getView()->assign('status', $status);
        $this->getView()->assign('plugin_version', $Plugin->getVersion());
        $this->getView()->assign('brand_author', 'MK');
        $this->getView()->assign('active_nav', 'dashboard');
        $this->getView()->assign('csrf', $Plugin->csrfToken());
    }
}
