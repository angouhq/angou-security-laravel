<?php

declare(strict_types=1);

namespace Angou\Security\Email;

/**
 * Validation rule that rejects disposable / throwaway email addresses.
 *
 * Use as the registered rule name `angou_not_disposable`:
 *
 *     ['email' => ['required', 'email', 'angou_not_disposable']]
 */
final class DisposableEmailRule
{
    public function __construct(private readonly DisposableEmailRepository $repository) {}

    public function passes(string $attribute, mixed $value): bool
    {
        if (! is_string($value) || $value === '') {
            return true;
        }

        return ! $this->repository->isDisposable($value);
    }

    public function message(): string
    {
        return 'The :attribute may not use a disposable email provider.';
    }
}
