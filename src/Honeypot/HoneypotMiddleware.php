<?php

declare(strict_types=1);

namespace Angou\Security\Honeypot;

use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

/**
 * Middleware that aborts requests where the honeypot field has any value.
 *
 * Apply on routes you don't want to wire up FormRequest validation for
 * (e.g. legacy routes, ad-hoc endpoints). Returns 422 with a generic
 * validation-style payload to mimic regular form errors.
 */
final class HoneypotMiddleware
{
    public function handle(Request $request, Closure $next): Response
    {
        if (! config('security.honeypot.enabled', true)) {
            return $next($request);
        }

        $field = (string) config('security.honeypot.field', 'user_url');
        $value = $request->input($field);

        if (! (new HoneypotRule)->passes($field, $value)) {
            return response()->json([
                'message' => 'The given data was invalid.',
                'errors' => [
                    $field => ['The :attribute field must be empty.'],
                ],
            ], 422);
        }

        // Strip the honeypot from the request so downstream code doesn't see it.
        $request->request->remove($field);
        $request->query->remove($field);

        return $next($request);
    }
}
