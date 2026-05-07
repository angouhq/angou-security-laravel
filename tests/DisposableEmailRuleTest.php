<?php

declare(strict_types=1);

use Angou\Security\Email\DisposableEmailRepository;
use Angou\Security\Email\DisposableEmailRule;
use Illuminate\Support\Facades\Validator;

beforeEach(function (): void {
    DisposableEmailRepository::flushCache();
});

it('loads a non-trivial number of disposable domains', function (): void {
    $repo = new DisposableEmailRepository;

    expect($repo->count())->toBeGreaterThan(200);
});

it('flags well-known disposable providers as disposable', function (): void {
    $repo = new DisposableEmailRepository;

    expect($repo->isDisposable('john@mailinator.com'))->toBeTrue();
    expect($repo->isDisposable('alice@10minutemail.com'))->toBeTrue();
    expect($repo->isDisposable('eve@guerrillamail.com'))->toBeTrue();
    expect($repo->isDisposable('eve@yopmail.com'))->toBeTrue();
});

it('does not flag legitimate providers', function (): void {
    $repo = new DisposableEmailRepository;

    expect($repo->isDisposable('john@gmail.com'))->toBeFalse();
    expect($repo->isDisposable('alice@protonmail.com'))->toBeFalse();
    expect($repo->isDisposable('eve@angou.com.mx'))->toBeFalse();
});

it('normalizes domain casing and stray dots', function (): void {
    $repo = new DisposableEmailRepository;

    expect($repo->isDisposable('john@MAILINATOR.com'))->toBeTrue();
    expect($repo->isDisposable('john@.mailinator.com'))->toBeTrue();
});

it('returns false for malformed input', function (): void {
    $repo = new DisposableEmailRepository;

    expect($repo->isDisposable(''))->toBeFalse();
    expect($repo->isDisposable('not-an-email'))->toBeFalse();
    expect($repo->isDisposable('foo@'))->toBeFalse();
});

it('respects extra domains passed via constructor', function (): void {
    $repo = new DisposableEmailRepository(extraDomains: ['custom-spam.test']);

    expect($repo->isDisposable('user@custom-spam.test'))->toBeTrue();
    expect($repo->isDisposable('user@gmail.com'))->toBeFalse();
});

it('passes the validation rule for legit emails and fails for disposable', function (): void {
    $rule = new DisposableEmailRule(new DisposableEmailRepository);

    expect($rule->passes('email', 'foo@gmail.com'))->toBeTrue();
    expect($rule->passes('email', 'foo@mailinator.com'))->toBeFalse();
});

it('integrates with Laravel validator via the angou_not_disposable rule', function (): void {
    $passing = Validator::make(
        ['email' => 'foo@gmail.com'],
        ['email' => ['required', 'email', 'angou_not_disposable']],
    );
    expect($passing->passes())->toBeTrue();

    $failing = Validator::make(
        ['email' => 'foo@mailinator.com'],
        ['email' => ['required', 'email', 'angou_not_disposable']],
    );
    expect($failing->passes())->toBeFalse();
    expect($failing->errors()->has('email'))->toBeTrue();
});
