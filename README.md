# angou/security-laravel

Anti-bot defense layer for Laravel applications. Bundles five complementary checks so you don't roll them yourself across every product:

- **Honeypot fields** — invisible form fields bots fill, humans never see.
- **Disposable email blocker** — embedded list of ~250 throwaway providers, plus your custom additions.
- **Form human-timing** — HMAC-signed timestamp tokens that let you assert a form was filled in a realistic window of time.
- **Cloudflare Turnstile verifier** — service + validation rule for Cloudflare's CAPTCHA alternative.
- **User-agent / header bot detection middleware** — fast rejection for obvious scripts hitting your routes.

Built and consumed by the Ango ecosystem (`angoshop`, `angoranch`, `angoflow`).

## Requirements

- PHP 8.3 or 8.4
- Laravel 11, 12 or 13

## Installation

```bash
composer require angou/security-laravel
```

The service provider auto-registers via Laravel's package discovery. Publish the config if you want to tweak defaults:

```bash
php artisan vendor:publish --tag=angou-security-config
```

This creates `config/security.php`. Every setting is also configurable via environment variables (see the file for the full list).

## Honeypot

A hidden field bots almost always fill in but real users never see. Default field name is `user_url` (looks innocent if a scraper sniffs the form).

### Blade

```blade
<form method="POST" action="/contact">
    @csrf
    {{-- Visible fields --}}
    <input type="email" name="email" required>
    <textarea name="message" required></textarea>

    {{-- Honeypot: invisible, with a clear "leave empty" hint for screen readers --}}
    <div aria-hidden="true" style="position:absolute;left:-9999px;top:auto;width:1px;height:1px;overflow:hidden;">
        <label for="user_url">Si eres humano, deja este campo vacío</label>
        <input type="text" id="user_url" name="user_url" tabindex="-1" autocomplete="off">
    </div>

    <button type="submit">Enviar</button>
</form>
```

### FormRequest with the trait

```php
use Angou\Security\Honeypot\HasHoneypot;
use Illuminate\Foundation\Http\FormRequest;

final class StoreContactRequest extends FormRequest
{
    use HasHoneypot;

    public function rules(): array
    {
        return array_merge($this->honeypotRules(), [
            'email' => ['required', 'email'],
            'message' => ['required', 'string', 'max:2000'],
        ]);
    }
}
```

### Or via middleware

```php
// routes/api.php
Route::post('/contact', ContactController::class)
    ->middleware(\Angou\Security\Honeypot\HoneypotMiddleware::class);
```

The middleware aborts with HTTP 422 and a generic validation payload if the field is non-empty.

## Disposable email

Reject signups from `mailinator.com`, `10minutemail.com`, `guerrillamail.com`, etc. Embedded list ships with the package; merge custom domains via env or config.

```php
public function rules(): array
{
    return [
        'email' => ['required', 'email', 'angou_not_disposable'],
    ];
}
```

Add custom domains in `.env`:

```dotenv
ANGOU_SECURITY_DISPOSABLE_EXTRA_DOMAINS=spam-corp.test,known-trash.example
```

The repository can also be used directly:

```php
$repo = app(\Angou\Security\Email\DisposableEmailRepository::class);
$repo->isDisposable('user@mailinator.com'); // true
$repo->count(); // ~250 + your extras
```

## Human timing

Pair `FormTimingSigner` (issues an HMAC-signed timestamp) with the `angou_human_timing` rule (verifies elapsed time and signature).

### Controller (issue token)

```php
use Angou\Security\Timing\FormTimingSigner;

public function showSignup(FormTimingSigner $signer)
{
    return view('signup', ['formStartedAt' => $signer->sign()]);
}
```

### View (embed token)

```blade
<form method="POST" action="/signup">
    @csrf
    <input type="hidden" name="form_started_at" value="{{ $formStartedAt }}">
    <input type="email" name="email" required>
    <button type="submit">Crear cuenta</button>
</form>
```

### Validation

```php
public function rules(): array
{
    return [
        'form_started_at' => ['required', 'string', 'angou_human_timing'],
        'email' => ['required', 'email', 'angou_not_disposable'],
    ];
}
```

By default the rule passes if elapsed time is between 1 second and 1 hour. Tune with:

```dotenv
ANGOU_SECURITY_HUMAN_TIMING_MIN=2
ANGOU_SECURITY_HUMAN_TIMING_MAX=1800
```

> Tokens are HMAC-signed with `config('app.key')`. Tampering or reusing tokens from a different installation will fail.

## Cloudflare Turnstile

Get keys at [Cloudflare Turnstile](https://dash.cloudflare.com/?to=/:account/turnstile), then:

```dotenv
TURNSTILE_SITE_KEY=0x4AAA...
TURNSTILE_SECRET=0x4AAA...
```

### Frontend (vanilla)

```html
<form method="POST" action="/signup">
    <!-- ... your fields ... -->
    <div class="cf-turnstile" data-sitekey="{{ config('security.turnstile.site_key') }}"></div>
    <button type="submit">Continuar</button>
</form>
<script src="https://challenges.cloudflare.com/turnstile/v0/api.js" async defer></script>
```

Cloudflare injects the input as `name="cf-turnstile-response"`.

### Validation

```php
public function rules(): array
{
    return [
        'cf-turnstile-response' => ['required', 'string', 'angou_turnstile'],
    ];
}
```

> If `TURNSTILE_SECRET` is empty (typical in local dev), the rule passes — so signup flows aren't blocked while you're working without keys. Set both keys in production.

## Bot detection middleware

Rejects requests with obvious bot indicators (User-Agent matches a scripting library, missing `Accept` / `Accept-Language` headers).

```php
// routes/api.php
Route::middleware('angou.bot-detection')->group(function () {
    Route::post('/signup', SignupController::class);
    Route::post('/contact', ContactController::class);
    Route::post('/auth/forgot-password', ForgotPasswordController::class);
});
```

Requests that fail the heuristics receive HTTP 403 with `{"error":"bot_detected"}`.

Tune the blocked list and exclusions in `config/security.php` or via env. To exclude routes (e.g. `api/health`):

```php
'exclude_routes' => ['api/health*', 'webhooks/*'],
```

## Configuration

All defaults live in `config/security.php` and accept env overrides:

| Env var | Default | Description |
|---|---|---|
| `ANGOU_SECURITY_HONEYPOT_ENABLED` | `true` | Toggle honeypot rule globally. |
| `ANGOU_SECURITY_HONEYPOT_FIELD` | `user_url` | Honeypot field name. |
| `ANGOU_SECURITY_DISPOSABLE_EMAIL_ENABLED` | `true` | Toggle disposable check. |
| `ANGOU_SECURITY_DISPOSABLE_EXTRA_DOMAINS` | (empty) | Comma-separated extra domains to block. |
| `ANGOU_SECURITY_HUMAN_TIMING_ENABLED` | `true` | Toggle human-timing rule. |
| `ANGOU_SECURITY_HUMAN_TIMING_MIN` | `1` | Minimum elapsed seconds. |
| `ANGOU_SECURITY_HUMAN_TIMING_MAX` | `3600` | Maximum elapsed seconds. |
| `TURNSTILE_SITE_KEY` | (empty) | Cloudflare Turnstile site key. |
| `TURNSTILE_SECRET` | (empty) | Cloudflare Turnstile secret. Empty -> rule passes. |
| `TURNSTILE_TIMEOUT` | `5` | HTTP timeout (seconds) when calling Cloudflare. |
| `ANGOU_SECURITY_BOT_DETECTION_ENABLED` | `true` | Toggle middleware. |

## Testing in your app

`Http::fake()` works with the Turnstile verifier without further setup:

```php
use Illuminate\Support\Facades\Http;

Http::fake([
    'challenges.cloudflare.com/*' => Http::response(['success' => true], 200),
]);
```

For human timing, sign tokens at known offsets:

```php
$signer = app(\Angou\Security\Timing\FormTimingSigner::class);
$validToken = $signer->sign(time() - 5);
```

## Local development of this package

```bash
composer install
./vendor/bin/pest
./vendor/bin/pint --test
```

Pre-commit hooks (lefthook) run `scan-secrets` + `pint` on staged files. Install once:

```bash
brew install lefthook
lefthook install
```

## License

MIT — see [LICENSE](LICENSE).
