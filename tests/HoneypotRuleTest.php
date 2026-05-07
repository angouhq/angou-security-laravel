<?php

declare(strict_types=1);

use Angou\Security\Honeypot\HoneypotRule;
use Illuminate\Support\Facades\Validator;

it('passes when the honeypot field is null', function (): void {
    $rule = new HoneypotRule;

    expect($rule->passes('user_url', null))->toBeTrue();
});

it('passes when the honeypot field is an empty string', function (): void {
    $rule = new HoneypotRule;

    expect($rule->passes('user_url', ''))->toBeTrue();
    expect($rule->passes('user_url', '   '))->toBeTrue();
});

it('passes when the honeypot field is an empty array', function (): void {
    $rule = new HoneypotRule;

    expect($rule->passes('user_url', []))->toBeTrue();
});

it('fails when the honeypot field has any value', function (): void {
    $rule = new HoneypotRule;

    expect($rule->passes('user_url', 'http://spam.example'))->toBeFalse();
    expect($rule->passes('user_url', 'a'))->toBeFalse();
    expect($rule->passes('user_url', '0'))->toBeFalse();
});

it('fails when the honeypot field is a non-empty array', function (): void {
    $rule = new HoneypotRule;

    expect($rule->passes('user_url', ['x']))->toBeFalse();
});

it('integrates with Laravel validator via the angou_honeypot rule', function (): void {
    $passing = Validator::make(
        ['user_url' => ''],
        ['user_url' => ['nullable', 'angou_honeypot']],
    );
    expect($passing->passes())->toBeTrue();

    $failing = Validator::make(
        ['user_url' => 'http://bot.example'],
        ['user_url' => ['nullable', 'angou_honeypot']],
    );
    expect($failing->passes())->toBeFalse();
    expect($failing->errors()->has('user_url'))->toBeTrue();
});
