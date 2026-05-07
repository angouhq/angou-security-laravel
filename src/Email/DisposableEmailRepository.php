<?php

declare(strict_types=1);

namespace Angou\Security\Email;

/**
 * In-memory repository of known disposable email domains.
 *
 * The embedded list ships in src/Email/disposable-domains.txt (~250 most
 * common providers). Apps can extend the list via the `extra_domains`
 * argument (wired from config in the SP).
 *
 * Parsed once per process and cached as a static array — lookup is O(1).
 */
final class DisposableEmailRepository
{
    /** @var array<string, true>|null */
    private static ?array $cache = null;

    /** @var array<int, string> */
    private array $extraDomains;

    /**
     * @param  array<int, string>  $extraDomains
     */
    public function __construct(array $extraDomains = [])
    {
        $this->extraDomains = $extraDomains;
    }

    public function isDisposable(string $email): bool
    {
        $domain = $this->extractDomain($email);

        if ($domain === null) {
            return false;
        }

        return isset($this->getDomains()[$domain]);
    }

    /**
     * @return array<string, true>
     */
    public function getDomains(): array
    {
        if (self::$cache === null) {
            self::$cache = $this->loadEmbeddedDomains();
        }

        $merged = self::$cache;
        foreach ($this->extraDomains as $extra) {
            $normalized = $this->normalizeDomain((string) $extra);
            if ($normalized !== null) {
                $merged[$normalized] = true;
            }
        }

        return $merged;
    }

    public function count(): int
    {
        return count($this->getDomains());
    }

    /**
     * Reset the static cache. Test-only.
     */
    public static function flushCache(): void
    {
        self::$cache = null;
    }

    private function extractDomain(string $email): ?string
    {
        $email = trim($email);
        if ($email === '') {
            return null;
        }

        $atPos = strrpos($email, '@');
        if ($atPos === false || $atPos === strlen($email) - 1) {
            return null;
        }

        return $this->normalizeDomain(substr($email, $atPos + 1));
    }

    private function normalizeDomain(string $domain): ?string
    {
        $domain = strtolower(trim($domain));
        $domain = ltrim($domain, '.');
        if ($domain === '') {
            return null;
        }

        return $domain;
    }

    /**
     * @return array<string, true>
     */
    private function loadEmbeddedDomains(): array
    {
        $path = __DIR__.'/disposable-domains.txt';
        if (! is_readable($path)) {
            return [];
        }

        $domains = [];
        $handle = fopen($path, 'rb');
        if ($handle === false) {
            return [];
        }

        try {
            while (($line = fgets($handle)) !== false) {
                $line = trim($line);
                if ($line === '' || str_starts_with($line, '#')) {
                    continue;
                }

                $normalized = $this->normalizeDomain($line);
                if ($normalized !== null) {
                    $domains[$normalized] = true;
                }
            }
        } finally {
            fclose($handle);
        }

        return $domains;
    }
}
