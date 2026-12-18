<?php

use Nanovision\SignedCache\SignedCache;

// Run in a disposable CLI process or Apache request with a synthetic 32-byte APP_KEY.
return static function (): void {
    $processKey = getenv('APP_KEY');
    if (!is_string($processKey) || strlen($processKey) !== 32) {
        throw new RuntimeException('Expected a 32-byte process key.');
    }

    $_SERVER['HTTP_HOST'] = 'example.test:8080';
    unset($_ENV['APP_KEY']);
    $cookies = SignedCache::add('probe');
    if (!$cookies) {
        throw new RuntimeException('Process key fallback failed.');
    }
    $_COOKIE[$cookies[0]['name']] = $cookies[0]['value'];
    $threadedApache = PHP_SAPI === 'apache2handler' && PHP_ZTS;
    $_ENV['APP_KEY'] = random_bytes(32);
    if (SignedCache::check('probe') !== !$threadedApache) {
        throw new RuntimeException('Incorrect key precedence.');
    }
    $cookies = SignedCache::add('probe');
    if (!$cookies) {
        throw new RuntimeException('Signing failed.');
    }
    $_COOKIE[$cookies[0]['name']] = $cookies[0]['value'];
    if (!SignedCache::check('probe')) {
        throw new RuntimeException('Signature verification failed.');
    }
    $_ENV['APP_KEY'] = '';
    if ((SignedCache::add('probe') === null) !== $threadedApache) {
        throw new RuntimeException('Invalid request key was handled incorrectly.');
    }
};
