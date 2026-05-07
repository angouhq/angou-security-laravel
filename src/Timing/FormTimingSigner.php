<?php

declare(strict_types=1);

namespace Angou\Security\Timing;

use InvalidArgumentException;

/**
 * Signs and verifies HMAC-SHA256 tokens that encode a unix timestamp.
 *
 * Usage in a controller (issuing the token to the form):
 *
 *     $token = app(FormTimingSigner::class)->sign();
 *     // pass $token to the view, embed in <input type="hidden" name="form_started_at">
 *
 * Usage when validating (via `angou_human_timing` rule or directly):
 *
 *     app(FormTimingSigner::class)->verify($request->input('form_started_at'));
 *
 * Token format: "<unix_seconds>.<hmac_hex>" where hmac is over the timestamp
 * using the configured secret. URL-safe and trivial to embed in HTML.
 */
final class FormTimingSigner
{
    private string $secret;

    public function __construct(string $secret)
    {
        if ($secret === '') {
            throw new InvalidArgumentException('FormTimingSigner requires a non-empty secret.');
        }

        $this->secret = $secret;
    }

    public function sign(?int $timestamp = null): string
    {
        $timestamp ??= time();
        $hmac = hash_hmac('sha256', (string) $timestamp, $this->secret);

        return $timestamp.'.'.$hmac;
    }

    public function verify(string $token, int $minSeconds = 1, int $maxSeconds = 3600): bool
    {
        if ($token === '') {
            return false;
        }

        $parts = explode('.', $token, 2);
        if (count($parts) !== 2) {
            return false;
        }

        [$timestampStr, $providedHmac] = $parts;

        if (! ctype_digit($timestampStr) || $providedHmac === '') {
            return false;
        }

        $timestamp = (int) $timestampStr;
        $expectedHmac = hash_hmac('sha256', (string) $timestamp, $this->secret);

        if (! hash_equals($expectedHmac, $providedHmac)) {
            return false;
        }

        $elapsed = time() - $timestamp;
        if ($elapsed < $minSeconds) {
            return false;
        }

        if ($elapsed > $maxSeconds) {
            return false;
        }

        return true;
    }
}
