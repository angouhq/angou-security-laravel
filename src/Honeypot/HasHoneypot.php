<?php

declare(strict_types=1);

namespace Angou\Security\Honeypot;

/**
 * Trait for FormRequest classes to add honeypot validation.
 *
 * Usage:
 *
 *     class StoreContactRequest extends FormRequest
 *     {
 *         use HasHoneypot;
 *
 *         public function rules(): array
 *         {
 *             return array_merge($this->honeypotRules(), [
 *                 'email' => ['required', 'email'],
 *             ]);
 *         }
 *     }
 *
 * The honeypot field name is read from `config('security.honeypot.field')`
 * and defaults to "user_url".
 */
trait HasHoneypot
{
    /**
     * Validation rules to merge into your FormRequest rules.
     *
     * @return array<string, array<int, string>>
     */
    public function honeypotRules(): array
    {
        if (! config('security.honeypot.enabled', true)) {
            return [];
        }

        return [
            $this->honeypotField() => ['nullable', 'string', 'angou_honeypot'],
        ];
    }

    /**
     * The configured honeypot field name.
     */
    public function honeypotField(): string
    {
        return (string) config('security.honeypot.field', 'user_url');
    }
}
