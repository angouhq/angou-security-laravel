<?php

declare(strict_types=1);

use Angou\Security\BotDetection\BotDetectionMiddleware;
use Illuminate\Http\Request;
use Illuminate\Http\Response;
use Symfony\Component\HttpFoundation\Response as SymfonyResponse;

function dispatchMiddleware(Request $request): SymfonyResponse
{
    $middleware = new BotDetectionMiddleware;

    return $middleware->handle($request, fn () => new Response('ok', 200));
}

beforeEach(function (): void {
    config()->set('security.bot_detection', [
        'enabled' => true,
        'blocked_user_agents' => [
            'python-requests',
            'Go-http-client',
            'curl/',
        ],
        'require_accept_header' => true,
        'require_accept_language' => true,
        'exclude_routes' => [],
    ]);
});

it('lets a normal browser request through', function (): void {
    $request = Request::create('/signup', 'POST');
    $request->headers->set('User-Agent', 'Mozilla/5.0 (Macintosh) AppleWebKit Chrome/124');
    $request->headers->set('Accept', 'text/html');
    $request->headers->set('Accept-Language', 'es-MX,es;q=0.9,en;q=0.8');

    $response = dispatchMiddleware($request);

    expect($response->getStatusCode())->toBe(200);
    expect($response->getContent())->toBe('ok');
});

it('rejects python-requests by user agent', function (): void {
    $request = Request::create('/signup', 'POST');
    $request->headers->set('User-Agent', 'python-requests/2.31');
    $request->headers->set('Accept', 'application/json');
    $request->headers->set('Accept-Language', 'en');

    $response = dispatchMiddleware($request);

    expect($response->getStatusCode())->toBe(403);
    expect(json_decode($response->getContent(), true))->toBe(['error' => 'bot_detected']);
});

it('rejects curl by user agent', function (): void {
    $request = Request::create('/signup', 'POST');
    $request->headers->set('User-Agent', 'curl/8.4.0');
    $request->headers->set('Accept', '*/*');
    $request->headers->set('Accept-Language', 'en');

    $response = dispatchMiddleware($request);

    expect($response->getStatusCode())->toBe(403);
});

it('rejects when User-Agent is empty', function (): void {
    $request = Request::create('/signup', 'POST');
    $request->headers->remove('User-Agent');
    $request->server->remove('HTTP_USER_AGENT');
    $request->headers->set('Accept', 'text/html');
    $request->headers->set('Accept-Language', 'es-MX');

    $response = dispatchMiddleware($request);

    expect($response->getStatusCode())->toBe(403);
});

it('rejects when Accept header is missing', function (): void {
    $request = Request::create('/signup', 'POST');
    $request->headers->set('User-Agent', 'Mozilla/5.0 Chrome/124');
    $request->headers->set('Accept-Language', 'es-MX');
    $request->headers->remove('Accept');

    $response = dispatchMiddleware($request);

    expect($response->getStatusCode())->toBe(403);
});

it('rejects when Accept-Language header is missing', function (): void {
    $request = Request::create('/signup', 'POST');
    $request->headers->set('User-Agent', 'Mozilla/5.0 Chrome/124');
    $request->headers->set('Accept', 'text/html');
    $request->headers->remove('Accept-Language');

    $response = dispatchMiddleware($request);

    expect($response->getStatusCode())->toBe(403);
});

it('lets requests through when disabled', function (): void {
    config()->set('security.bot_detection.enabled', false);

    $request = Request::create('/signup', 'POST');
    $request->headers->set('User-Agent', 'python-requests/2.31');

    $response = dispatchMiddleware($request);

    expect($response->getStatusCode())->toBe(200);
});

it('skips the check on excluded routes', function (): void {
    config()->set('security.bot_detection.exclude_routes', ['api/health*']);

    $request = Request::create('/api/health', 'GET');
    $request->headers->set('User-Agent', 'curl/8.4.0');

    $response = dispatchMiddleware($request);

    expect($response->getStatusCode())->toBe(200);
});
