<?php
/**
 * MK SecureWorx — InterWorx global security hub (branded by MK).
 *
 * @package    InterWorx
 * @subpackage Plugin
 */

require_once dirname(__DIR__) . '/lib/Paths.php';
require_once dirname(__DIR__) . '/lib/State.php';
require_once dirname(__DIR__) . '/lib/RootExec.php';
require_once dirname(__DIR__) . '/lib/Status.php';
require_once dirname(__DIR__) . '/lib/Stack.php';
require_once dirname(__DIR__) . '/lib/Csrf.php';
require_once dirname(__DIR__) . '/lib/CveWatch.php';

class Plugin_Secureworx extends Plugin
{
    const VERSION = '0.2.1';

    protected function _init()
    {
        Plugin_Secureworx_State::load();
    }

    public function updateNodeworxMenu(IWorxMenuManager $MenuMan)
    {
        $new_data = array(
            'text' => 'SecureWorx by MK',
            'url' => '/nodeworx/secureworx',
            'parent' => 'iw-menu-server',
            'class' => 'mdi-shield-check',
            'disabled_for_reseller' => '1',
        );
        $MenuMan->addMenuItemAfter('iw-menu-server-firewall', 'menu-secureworx', $new_data);
    }

    public function getVersion()
    {
        return self::VERSION;
    }

    public function getStatus()
    {
        return Plugin_Secureworx_Status::collect();
    }

    public function getPackageAvailability()
    {
        return Plugin_Secureworx_Stack::packageAvailability();
    }

    public function installStack($mode = 'fresh')
    {
        return Plugin_Secureworx_Stack::installBoth($mode);
    }

    public function csrfToken()
    {
        return Plugin_Secureworx_Csrf::token();
    }

    public function getCveWatch()
    {
        return Plugin_Secureworx_CveWatch::loadLast();
    }

    public function refreshCveWatch($force = false)
    {
        return Plugin_Secureworx_CveWatch::refresh($force);
    }

    public function scanCveWatch()
    {
        return Plugin_Secureworx_CveWatch::scanNow();
    }
}
