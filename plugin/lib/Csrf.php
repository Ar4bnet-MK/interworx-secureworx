<?php
class Plugin_Secureworx_Csrf
{
    const KEY = 'iworx_swx_csrf';

    public static function token()
    {
        if (session_status() !== PHP_SESSION_ACTIVE) {
            @session_start();
        }
        if (empty($_SESSION[self::KEY]) || !is_string($_SESSION[self::KEY])) {
            try {
                $_SESSION[self::KEY] = bin2hex(random_bytes(16));
            } catch (Exception $e) {
                $_SESSION[self::KEY] = sha1(uniqid((string)mt_rand(), true));
            }
        }
        return $_SESSION[self::KEY];
    }

    public static function check($posted)
    {
        $posted = (string)$posted;
        if ($posted === '') {
            return false;
        }
        return hash_equals(self::token(), $posted);
    }

    public static function rejectIfInvalid()
    {
        $t = isset($_POST['csrf']) ? $_POST['csrf'] : '';
        if (!self::check($t)) {
            return array('ok' => false, 'message' => 'Invalid security token — refresh and try again');
        }
        return null;
    }
}
