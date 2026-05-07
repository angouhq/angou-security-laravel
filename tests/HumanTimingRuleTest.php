<?php

declare(strict_types=1);

use Angou\Security\Timing\FormTimingSigner;
use Angou\Security\Timing\HumanTimingRule;
use Illuminate\Support\Facades\Validator;

it('signs and verifies tokens that fall within the allowed window', function (): void {
    $signer = new FormTimingSigner('test-secret');
    $token = $signer->sign(time() - 5);

    expect($signer->verify($token, minSeconds: 1, maxSeconds: 60))->toBeTrue();
});

it('rejects tokens younger than the minimum elapsed time', function (): void {
    $signer = new FormTimingSigner('test-secret');
    $token = $signer->sign(time());

    expect($signer->verify($token, minSeconds: 2, maxSeconds: 60))->toBeFalse();
});

it('rejects tokens older than the maximum elapsed time', function (): void {
    $signer = new FormTimingSigner('test-secret');
    $token = $signer->sign(time() - 7200);

    expect($signer->verify($token, minSeconds: 1, maxSeconds: 3600))->toBeFalse();
});

it('rejects tokens with a tampered HMAC', function (): void {
    $signer = new FormTimingSigner('test-secret');
    $token = $signer->sign(time() - 5);

    [$ts, $hmac] = explode('.', $token, 2);
    $tampered = $ts.'.'.str_repeat('0', strlen($hmac));

    expect($signer->verify($tampered))->toBeFalse();
});

it('rejects tokens signed with a different secret', function (): void {
    $signerA = new FormTimingSigner('secret-a');
    $signerB = new FormTimingSigner('secret-b');
    $token = $signerA->sign(time() - 5);

    expect($signerB->verify($token))->toBeFalse();
});

it('rejects malformed tokens', function (): void {
    $signer = new FormTimingSigner('test-secret');

    expect($signer->verify(''))->toBeFalse();
    expect($signer->verify('garbage'))->toBeFalse();
    expect($signer->verify('123.'))->toBeFalse();
    expect($signer->verify('.abc'))->toBeFalse();
    expect($signer->verify('abc.def'))->toBeFalse();
});

it('throws if instantiated without a secret', function (): void {
    expect(fn () => new FormTimingSigner(''))->toThrow(InvalidArgumentException::class);
});

it('rule passes for fresh-but-not-too-fresh tokens', function (): void {
    $signer = new FormTimingSigner('test-secret');
    $token = $signer->sign(time() - 10);

    $rule = new HumanTimingRule(signer: $signer, minSeconds: 1, maxSeconds: 60);
    expect($rule->passes('form_started_at', $token))->toBeTrue();
});

it('rule fails for empty or non-string values', function (): void {
    $rule = new HumanTimingRule(signer: new FormTimingSigner('test-secret'));

    expect($rule->passes('form_started_at', ''))->toBeFalse();
    expect($rule->passes('form_started_at', null))->toBeFalse();
    expect($rule->passes('form_started_at', 123))->toBeFalse();
});

it('integrates with Laravel validator via the angou_human_timing rule', function (): void {
    /** @var FormTimingSigner $signer */
    $signer = $this->app->make(FormTimingSigner::class);
    $token = $signer->sign(time() - 5);

    $passing = Validator::make(
        ['form_started_at' => $token],
        ['form_started_at' => ['required', 'string', 'angou_human_timing']],
    );
    expect($passing->passes())->toBeTrue();

    $failing = Validator::make(
        ['form_started_at' => 'totally.fake'],
        ['form_started_at' => ['required', 'string', 'angou_human_timing']],
    );
    expect($failing->passes())->toBeFalse();
});
