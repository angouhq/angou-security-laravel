<?php

declare(strict_types=1);

return [
    /*
    |--------------------------------------------------------------------------
    | Honeypot
    |--------------------------------------------------------------------------
    |
    | Hidden form field that legitimate users never fill (CSS-hidden, label
    | "leave empty"). If filled, the request is rejected. Default field name
    | "user_url" looks innocent to bots scraping field names.
    |
    */
    'honeypot' => [
        'enabled' => env('ANGOU_SECURITY_HONEYPOT_ENABLED', true),
        'field' => env('ANGOU_SECURITY_HONEYPOT_FIELD', 'user_url'),
    ],

    /*
    |--------------------------------------------------------------------------
    | Disposable Email
    |--------------------------------------------------------------------------
    |
    | Block emails from known disposable / throwaway providers. Embedded
    | domain list ships with the package; merge custom domains via
    | `extra_domains` (env-configurable as comma-separated list).
    |
    */
    'disposable_email' => [
        'enabled' => env('ANGOU_SECURITY_DISPOSABLE_EMAIL_ENABLED', true),
        'extra_domains' => array_filter(array_map(
            'trim',
            explode(',', (string) env('ANGOU_SECURITY_DISPOSABLE_EXTRA_DOMAINS', ''))
        )),
    ],

    /*
    |--------------------------------------------------------------------------
    | Form Human Timing
    |--------------------------------------------------------------------------
    |
    | Server signs a timestamp and embeds it in the form; on submit, server
    | verifies the elapsed time falls in [min_seconds, max_seconds]. Bots
    | submit instantly; humans take >1s. Tokens expire after max_seconds to
    | block stockpiling.
    |
    */
    'human_timing' => [
        'enabled' => env('ANGOU_SECURITY_HUMAN_TIMING_ENABLED', true),
        'min_seconds' => (int) env('ANGOU_SECURITY_HUMAN_TIMING_MIN', 1),
        'max_seconds' => (int) env('ANGOU_SECURITY_HUMAN_TIMING_MAX', 3600),
    ],

    /*
    |--------------------------------------------------------------------------
    | Cloudflare Turnstile
    |--------------------------------------------------------------------------
    |
    | Cloudflare's CAPTCHA alternative. Get keys at
    | https://dash.cloudflare.com/?to=/:account/turnstile
    |
    | If `secret` is empty (e.g. local dev without Turnstile keys), the
    | verifier returns true and the rule passes. Set both keys in production.
    |
    */
    'turnstile' => [
        'site_key' => env('TURNSTILE_SITE_KEY'),
        'secret' => env('TURNSTILE_SECRET'),
        'verify_url' => env(
            'TURNSTILE_VERIFY_URL',
            'https://challenges.cloudflare.com/turnstile/v0/siteverify'
        ),
        'timeout' => (int) env('TURNSTILE_TIMEOUT', 5),
    ],

    /*
    |--------------------------------------------------------------------------
    | Bot Detection Middleware
    |--------------------------------------------------------------------------
    |
    | Middleware-level rejection of obvious bots based on User-Agent and
    | request headers. Designed to be paranoid on signup and contact routes.
    | Register on routes via `->middleware('angou.bot-detection')`.
    |
    */
    'bot_detection' => [
        'enabled' => env('ANGOU_SECURITY_BOT_DETECTION_ENABLED', true),
        'blocked_user_agents' => [
            'python-requests',
            'Go-http-client',
            'curl/',
            'Wget/',
            'libwww-perl',
            'Apache-HttpClient',
            'Java/',
            'okhttp/',
            'PostmanRuntime',
            'node-fetch',
            'axios/',
            'http.rb/',
        ],
        'require_accept_header' => true,
        'require_accept_language' => true,
        'exclude_routes' => [],
    ],
];
