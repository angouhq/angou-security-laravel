<?php

declare(strict_types=1);

namespace Angou\Security\BotDetection;

use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

/**
 * Middleware that rejects requests with obvious bot indicators.
 *
 * Heuristics:
 *  - User-Agent matches a known scripting/library substring (configurable list).
 *  - User-Agent is empty.
 *  - Accept header is missing (real browsers always send one).
 *  - Accept-Language is missing.
 *
 * Returns 403 with a generic JSON payload to avoid leaking which heuristic
 * triggered. Configurable via `security.bot_detection.*`.
 *
 * Register via the `angou.bot-detection` alias on routes that mostly serve
 * humans (signup, contact, password reset).
 */
final class BotDetectionMiddleware
{
    public function handle(Request $request, Closure $next): Response
    {
        $config = (array) config('security.bot_detection', []);

        if (! ($config['enabled'] ?? true)) {
            return $next($request);
        }

        $excluded = (array) ($config['exclude_routes'] ?? []);
        if ($this->isExcluded($request, $excluded)) {
            return $next($request);
        }

        $userAgent = (string) $request->headers->get('User-Agent', '');
        $blocked = (array) ($config['blocked_user_agents'] ?? []);

        if ($this->isBotUserAgent($userAgent, $blocked)) {
            return $this->reject();
        }

        if (($config['require_accept_header'] ?? true) && ! $request->headers->has('Accept')) {
            return $this->reject();
        }

        if (($config['require_accept_language'] ?? true) && ! $request->headers->has('Accept-Language')) {
            return $this->reject();
        }

        return $next($request);
    }

    /**
     * @param  array<int, string>  $excluded
     */
    private function isExcluded(Request $request, array $excluded): bool
    {
        if ($excluded === []) {
            return false;
        }

        foreach ($excluded as $pattern) {
            if (! is_string($pattern) || $pattern === '') {
                continue;
            }

            if ($request->is($pattern)) {
                return true;
            }
        }

        return false;
    }

    /**
     * @param  array<int, string>  $blocked
     */
    private function isBotUserAgent(string $userAgent, array $blocked): bool
    {
        if ($userAgent === '') {
            return true;
        }

        foreach ($blocked as $needle) {
            if (! is_string($needle) || $needle === '') {
                continue;
            }

            if (stripos($userAgent, $needle) !== false) {
                return true;
            }
        }

        return false;
    }

    private function reject(): Response
    {
        return response()->json(['error' => 'bot_detected'], 403);
    }
}
