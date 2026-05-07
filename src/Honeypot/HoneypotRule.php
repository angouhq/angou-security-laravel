<?php

declare(strict_types=1);

namespace Angou\Security\Honeypot;

/**
 * Validation rule that requires a honeypot field to be empty.
 *
 * Spam bots tend to fill every field they encounter; legitimate users
 * never see the field because it's hidden via CSS/aria-hidden.
 */
final class HoneypotRule
{
    public function passes(string $attribute, mixed $value): bool
    {
        if ($value === null) {
            return true;
        }

        if (is_string($value)) {
            return trim($value) === '';
        }

        if (is_array($value)) {
            return $value === [];
        }

        return false;
    }

    public function message(): string
    {
        return 'The :attribute field must be empty.';
    }
}
