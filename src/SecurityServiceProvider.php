<?php

declare(strict_types=1);

namespace Angou\Security;

use Angou\Security\BotDetection\BotDetectionMiddleware;
use Angou\Security\Email\DisposableEmailRepository;
use Angou\Security\Email\DisposableEmailRule;
use Angou\Security\Honeypot\HoneypotRule;
use Angou\Security\Timing\FormTimingSigner;
use Angou\Security\Timing\HumanTimingRule;
use Angou\Security\Turnstile\TurnstileRule;
use Angou\Security\Turnstile\TurnstileVerifier;
use Illuminate\Routing\Router;
use Illuminate\Support\Facades\Validator;
use Illuminate\Support\ServiceProvider;

final class SecurityServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $this->mergeConfigFrom(__DIR__.'/../config/security.php', 'security');

        $this->app->singleton(DisposableEmailRepository::class, function ($app) {
            $extra = (array) $app['config']->get('security.disposable_email.extra_domains', []);

            return new DisposableEmailRepository(extraDomains: $extra);
        });

        $this->app->singleton(FormTimingSigner::class, function ($app) {
            return new FormTimingSigner(secret: (string) $app['config']->get('app.key', ''));
        });

        $this->app->singleton(TurnstileVerifier::class, function ($app) {
            $config = (array) $app['config']->get('security.turnstile', []);

            return new TurnstileVerifier(
                secret: (string) ($config['secret'] ?? ''),
                verifyUrl: (string) ($config['verify_url'] ?? 'https://challenges.cloudflare.com/turnstile/v0/siteverify'),
                timeoutSeconds: (int) ($config['timeout'] ?? 5),
            );
        });
    }

    public function boot(): void
    {
        $this->publishes([
            __DIR__.'/../config/security.php' => $this->app->configPath('security.php'),
        ], 'angou-security-config');

        $this->registerValidationRules();
        $this->registerMiddleware();
    }

    private function registerValidationRules(): void
    {
        Validator::extend('angou_honeypot', function (string $attribute, mixed $value): bool {
            return (new HoneypotRule)->passes($attribute, $value);
        }, 'The :attribute field must be empty.');

        Validator::extend('angou_not_disposable', function (string $attribute, mixed $value): bool {
            return (new DisposableEmailRule(
                $this->app->make(DisposableEmailRepository::class)
            ))->passes($attribute, $value);
        }, 'The :attribute may not use a disposable email provider.');

        Validator::extend('angou_human_timing', function (string $attribute, mixed $value): bool {
            $config = (array) $this->app['config']->get('security.human_timing', []);

            return (new HumanTimingRule(
                signer: $this->app->make(FormTimingSigner::class),
                minSeconds: (int) ($config['min_seconds'] ?? 1),
                maxSeconds: (int) ($config['max_seconds'] ?? 3600),
            ))->passes($attribute, $value);
        }, 'The :attribute appears to be from automated activity.');

        Validator::extend('angou_turnstile', function (string $attribute, mixed $value): bool {
            return (new TurnstileRule(
                $this->app->make(TurnstileVerifier::class)
            ))->passes($attribute, $value);
        }, 'The :attribute challenge could not be verified.');
    }

    private function registerMiddleware(): void
    {
        $router = $this->app->make(Router::class);
        $router->aliasMiddleware('angou.bot-detection', BotDetectionMiddleware::class);
    }
}
