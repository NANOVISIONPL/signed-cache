<?php

namespace Nanovision\SignedCache;

final class SignedCache
{
    private const COOKIE_PREFIX = 'sc_';
    private const COOKIE_LIFETIME = 30 * 86400;

    private static ?array $lastVerification = null;
    private static array $cookieNames = [];

    public static function name(string $name): ?string
    {
        $host = self::host();

        return $host === null ? null : self::cookieName($host, $name);
    }

    public static function data(string $name): ?array
    {
        $cookieName = self::name($name);
        if ($cookieName === null) {
            return null;
        }

        $encoded = $_COOKIE[$cookieName . '_data'] ?? null;
        if (!is_string($encoded) || !self::check($name)) {
            return null;
        }

        $json = base64_decode($encoded, true);
        if ($json === false) {
            return null;
        }

        $data = json_decode($json, true);

        return is_array($data) ? $data : null;
    }

    /** @return list<array{name: string, value: string, expires: int}>|null */
    public static function add(string $name, ?array $data = null, ?string $host = null): ?array
    {
        $requestHost = self::host();
        $host = $host === null ? $requestHost : self::normalizeHost($host);
        if ($host === null) {
            return null;
        }

        $issuedAt = time();
        $signature = self::sign($host, $name, $issuedAt, self::applicationKey());
        if ($signature === null) {
            return null;
        }

        $cookieName = self::cookieName($host, $name);
        $expires = $issuedAt + self::COOKIE_LIFETIME;
        $cookies = [[
            'name' => $cookieName,
            'value' => "$issuedAt.$signature",
            'expires' => $expires,
        ]];

        if ($data !== null && !self::isList($data)) {
            $json = json_encode($data);
            if ($json === false) {
                return null;
            }

            $cookies[] = [
                'name' => $cookieName . '_data',
                'value' => base64_encode($json),
                'expires' => $expires,
            ];
        }

        if ($host === $requestHost && !in_array(PHP_SAPI, ['cli', 'phpdbg'], true) && !headers_sent()) {
            self::forget(array_column($cookies, 'name'));

            foreach ($cookies as $cookie) {
                self::writeCookie($cookie['name'], $cookie['value'], $cookie['expires']);
            }
        }

        return $cookies;
    }

    /** @param list<string> $except */
    public static function forget(array $except = []): void
    {
        if (headers_sent()) {
            return;
        }

        foreach (array_keys($_COOKIE) as $cookieName) {
            if (!str_starts_with((string) $cookieName, self::COOKIE_PREFIX)
                || in_array($cookieName, $except, true)
                || preg_match('/[=,;\x00-\x20\x7f]/', $cookieName)) {
                continue;
            }

            if (self::writeCookie($cookieName, '', 1)) {
                unset($_COOKIE[$cookieName]);
            }
        }
    }

    private static function isList(array $data): bool
    {
        $index = 0;
        foreach ($data as $key => $_) {
            if ($key !== $index++) {
                return false;
            }
        }

        return true;
    }


    private static function writeCookie(string $cookieName, string $value, int $expires): bool
    {
        return setcookie($cookieName, $value, [
            'expires' => $expires,
            'path' => '/',
            'secure' => filter_var($_SERVER['HTTPS'] ?? false, FILTER_VALIDATE_BOOLEAN),
            'httponly' => true,
            'samesite' => 'Lax',
        ]);
    }

    public static function check(string $name, int $maxAgeSeconds = self::COOKIE_LIFETIME): bool
    {
        $host = self::host();
        if ($host === null) {
            return false;
        }

        $cookie = $_COOKIE[self::cookieName($host, $name)] ?? null;
        if (!is_string($cookie)) {
            return false;
        }

        $key = self::applicationKey();
        $input = [$host, $name, $cookie, $key];
        if ((self::$lastVerification['input'] ?? null) === $input) {
            return self::$lastVerification['valid']
                && self::isCurrent(self::$lastVerification['issuedAt'], $maxAgeSeconds);
        }

        if (!preg_match('/\A([1-9][0-9]{0,11})\.([a-f0-9]{64})\z/', $cookie, $parts)) {
            return false;
        }

        $issuedAt = (int) $parts[1];
        if (!self::isCurrent($issuedAt, $maxAgeSeconds)) {
            return false;
        }

        $signature = self::sign($host, $name, $issuedAt, $key);
        $valid = $signature !== null && hash_equals($signature, $parts[2]);

        self::$lastVerification = [
            'input' => $input,
            'issuedAt' => $issuedAt,
            'valid' => $valid,
        ];

        return $valid;
    }

    private static function isCurrent(int $issuedAt, int $maxAgeSeconds): bool
    {
        $age = time() - $issuedAt;

        return $age >= 0 && $age < $maxAgeSeconds;
    }

    private static function host(): ?string
    {
        $authority = trim($_SERVER['HTTP_HOST'] ?? '');
        if ($authority === '') {
            $environment = array_change_key_case(getenv(), CASE_UPPER)
                + array_change_key_case($_ENV, CASE_UPPER);
            $authority = trim($environment['HOST'] ?? '');
        }

        return self::normalizeHost($authority);
    }

    private static function normalizeHost(string $authority): ?string
    {
        if (!preg_match('/\A([a-z0-9]+(?:-[a-z0-9]+)*(?:\.[a-z0-9]+(?:-[a-z0-9]+)*)+)(?::[0-9]+)?\z/', strtolower(trim($authority)), $parts)) {
            return null;
        }

        return $parts[1];
    }

    private static function cookieName(string $host, string $name): string
    {
        return self::$cookieNames[$host][$name] ??= self::COOKIE_PREFIX
            . str_replace('.', '_', $host) . '-' . substr(hash('sha256', $name), 0, 12);
    }

    private static function applicationKey(): ?string
    {
        $key = PHP_SAPI === 'apache2handler' && PHP_ZTS
            ? ($_ENV['APP_KEY'] ?? getenv('APP_KEY'))
            : getenv('APP_KEY');
        if ($key === false) {
            $key = $_ENV['APP_KEY'] ?? null;
        }

        return is_string($key) ? $key : null;
    }

    private static function sign(string $host, string $name, int $issuedAt, ?string $key): ?string
    {
        if ($key === null) {
            return null;
        }

        if (str_starts_with($key, 'base64:')) {
            $key = base64_decode(substr($key, 7), true);
        }
        if ($key === false || strlen($key) !== 32) {
            return null;
        }

        $signingKey = hash_hkdf('sha256', $key, 32, 'csorp.signed-cache.v2');

        return hash_hmac('sha256', "$host:$name:$issuedAt", $signingKey);
    }
}
