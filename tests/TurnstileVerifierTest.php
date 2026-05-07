<?php

declare(strict_types=1);

use Angou\Security\Turnstile\TurnstileRule;
use Angou\Security\Turnstile\TurnstileVerifier;
use Illuminate\Support\Facades\Http;

it('returns true when no secret is configured', function (): void {
    $verifier = new TurnstileVerifier(secret: '');

    expect($verifier->isConfigured())->toBeFalse();
    expect($verifier->verify('any-token'))->toBeTrue();
});

it('returns true when Cloudflare confirms success', function (): void {
    Http::fake([
        'https://challenges.cloudflare.com/*' => Http::response([
            'success' => true,
            'challenge_ts' => '2026-05-07T10:00:00Z',
        ], 200),
    ]);

    $verifier = new TurnstileVerifier(secret: 'configured-secret');

    expect($verifier->verify('valid-token'))->toBeTrue();

    Http::assertSent(function ($request) {
        return str_contains($request->url(), 'siteverify')
            && $request['secret'] === 'configured-secret'
            && $request['response'] === 'valid-token';
    });
});

it('returns false when Cloudflare reports failure', function (): void {
    Http::fake([
        'https://challenges.cloudflare.com/*' => Http::response([
            'success' => false,
            'error-codes' => ['invalid-input-response'],
        ], 200),
    ]);

    $verifier = new TurnstileVerifier(secret: 'configured-secret');

    expect($verifier->verify('bad-token'))->toBeFalse();
});

it('returns false on HTTP error', function (): void {
    Http::fake([
        'https://challenges.cloudflare.com/*' => Http::response('upstream down', 503),
    ]);

    $verifier = new TurnstileVerifier(secret: 'configured-secret');

    expect($verifier->verify('any-token'))->toBeFalse();
});

it('returns false on connection exception', function (): void {
    Http::fake(function (): void {
        throw new RuntimeException('network down');
    });

    $verifier = new TurnstileVerifier(secret: 'configured-secret');

    expect($verifier->verify('any-token'))->toBeFalse();
});

it('returns false for an empty token even when secret is configured', function (): void {
    $verifier = new TurnstileVerifier(secret: 'configured-secret');

    expect($verifier->verify(''))->toBeFalse();
});

it('passes the optional remote ip to Cloudflare', function (): void {
    Http::fake([
        'https://challenges.cloudflare.com/*' => Http::response(['success' => true], 200),
    ]);

    $verifier = new TurnstileVerifier(secret: 'configured-secret');
    expect($verifier->verify('valid-token', remoteIp: '203.0.113.7'))->toBeTrue();

    Http::assertSent(fn ($request) => $request['remoteip'] === '203.0.113.7');
});

it('rule delegates to the verifier and returns its result', function (): void {
    Http::fake([
        'https://challenges.cloudflare.com/*' => Http::response(['success' => true], 200),
    ]);

    $verifier = new TurnstileVerifier(secret: 'configured-secret');
    $rule = new TurnstileRule($verifier);

    expect($rule->passes('cf-turnstile-response', 'valid-token'))->toBeTrue();
});
