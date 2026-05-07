<?php

declare(strict_types=1);

namespace Angou\Security\Turnstile;

use Illuminate\Support\Facades\Http;
use Throwable;

/**
 * Verifies a Cloudflare Turnstile token against the siteverify endpoint.
 *
 *   https://developers.cloudflare.com/turnstile/get-started/server-side-validation/
 *
 * If the secret is not configured (e.g. local dev), `verify()` returns true
 * to avoid breaking signup flows. In production, set TURNSTILE_SECRET.
 */
final class TurnstileVerifier
{
    public function __construct(
        private readonly string $secret,
        private readonly string $verifyUrl = 'https://challenges.cloudflare.com/turnstile/v0/siteverify',
        private readonly int $timeoutSeconds = 5,
    ) {}

    public function isConfigured(): bool
    {
        return $this->secret !== '';
    }

    public function verify(string $token, ?string $remoteIp = null): bool
    {
        if (! $this->isConfigured()) {
            return true;
        }

        if ($token === '') {
            return false;
        }

        $payload = [
            'secret' => $this->secret,
            'response' => $token,
        ];

        if ($remoteIp !== null && $remoteIp !== '') {
            $payload['remoteip'] = $remoteIp;
        }

        try {
            $response = Http::timeout($this->timeoutSeconds)
                ->asForm()
                ->post($this->verifyUrl, $payload);
        } catch (Throwable) {
            return false;
        }

        if (! $response->successful()) {
            return false;
        }

        $body = (array) $response->json();

        return ($body['success'] ?? false) === true;
    }
}
