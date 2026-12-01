<?php
require_once __DIR__ . '/Paths.php';

class Plugin_Secureworx_State
{
    public static function defaults()
    {
        return array(
            'version' => '0.1.0',
            'stack_installed_at' => null,
            'notes' => 'Open Install Stack to deploy ModSecurity + Fail2Ban.',
        );
    }

    public static function load()
    {
        $file = Plugin_Secureworx_Paths::STATE_FILE;
        if (!is_readable($file)) {
            return self::defaults();
        }
        $data = json_decode((string)@file_get_contents($file), true);
        if (!is_array($data)) {
            return self::defaults();
        }
        return array_merge(self::defaults(), $data);
    }

    public static function save(array $state)
    {
        $dir = Plugin_Secureworx_Paths::STATE_DIR;
        if (!is_dir($dir)) {
            @mkdir($dir, 0755, true);
        }
        $json = json_encode($state, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);
        return (bool)@file_put_contents(Plugin_Secureworx_Paths::STATE_FILE, $json . "\n");
    }
}
