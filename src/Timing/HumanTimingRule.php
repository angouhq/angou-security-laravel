<?php

declare(strict_types=1);

namespace Angou\Security\Timing;

/**
 * Validation rule that ensures a form was filled by a human (took >=N seconds).
 *
 * Pair with FormTimingSigner: server signs a timestamp and embeds it in
 * a hidden form field; the rule verifies the elapsed time falls inside
 * [min_seconds, max_seconds].
 *
 *     ['form_started_at' => ['required', 'string', 'angou_human_timing']]
 */
final class HumanTimingRule
{
    public function __construct(
        private readonly FormTimingSigner $signer,
        private readonly int $minSeconds = 1,
        private readonly int $maxSeconds = 3600,
    ) {}

    public function passes(string $attribute, mixed $value): bool
    {
        if (! is_string($value) || $value === '') {
            return false;
        }

        return $this->signer->verify($value, $this->minSeconds, $this->maxSeconds);
    }

    public function message(): string
    {
        return 'The :attribute appears to be from automated activity.';
    }
}
