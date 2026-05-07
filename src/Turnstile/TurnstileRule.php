<?php

declare(strict_types=1);

namespace Angou\Security\Turnstile;

use Illuminate\Http\Request;

/**
 * Validation rule that proxies to Cloudflare Turnstile's siteverify endpoint.
 *
 *     ['cf-turnstile-response' => ['required', 'string', 'angou_turnstile']]
 *
 * If TURNSTILE_SECRET is empty, the rule passes (dev-friendly).
 */
final class TurnstileRule
{
    public function __construct(private readonly TurnstileVerifier $verifier) {}

    public function passes(string $attribute, mixed $value): bool
    {
        if (! is_string($value)) {
            return false;
        }

        $remoteIp = null;
        if (function_exists('app') && app()->bound(Request::class)) {
            $remoteIp = app(Request::class)->ip();
        }

        return $this->verifier->verify($value, $remoteIp);
    }

    public function message(): string
    {
        return 'The :attribute challenge could not be verified.';
    }
}
