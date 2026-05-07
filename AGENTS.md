# AGENTS.md

Canon para agentes de IA trabajando en `angou/security-laravel`.

## Identidad del paquete

Paquete Composer publicado como `angou/security-laravel`. Repo: <https://github.com/angouhq/angou-security-laravel>.

Provee defensa anti-bot drop-in para apps Laravel del ecosistema Ango (`angoshop`, `angoranch`, `angoflow`):

- Honeypot fields (trait + middleware + regla de validación).
- Bloqueador de emails desechables (lista embebida + regla `angou_not_disposable`).
- Form human-timing (firma HMAC + regla `angou_human_timing`).
- Cloudflare Turnstile (verifier + regla `angou_turnstile`).
- Middleware de detección de bots por User-Agent / headers.

## Stack y restricciones

- PHP 8.3 o 8.4. No bajar el `require` mínimo.
- Laravel 11/12/13. Usar contracts/illuminate splits, no el package monolítico.
- Pest 4 para tests (ver `tests/Pest.php`). No usar PHPUnit puro.
- Pint con preset Laravel + `declare_strict_types=true` global.
- Cero dependencias adicionales más allá de illuminate/* y orchestra/testbench (dev). Cualquier dep nueva requiere justificación explícita.

## Idioma

- Español neutro **es-MX** en docs (README, comentarios largos, AGENTS.md).
- "Tú" no "vos". Acentos correctos siempre.
- Inglés en código: nombres de clases, métodos, variables, mensajes de error técnicos, commits, PR titles, body de issues.
- Mensajes de validación user-facing: en inglés en el código (Laravel los traduce vía `lang/`).

## Estructura

```
src/
  SecurityServiceProvider.php   ← provider único, registra config + reglas + middleware alias
  Honeypot/                     ← HasHoneypot (trait), HoneypotRule, HoneypotMiddleware
  Email/                        ← DisposableEmailRule, DisposableEmailRepository, disposable-domains.txt
  Timing/                       ← FormTimingSigner, HumanTimingRule
  Turnstile/                    ← TurnstileVerifier, TurnstileRule
  BotDetection/                 ← BotDetectionMiddleware
config/security.php             ← config publishable, defaults documentados inline
tests/                          ← Pest tests, uno por módulo
```

## Convenciones de código

- `final class` por defecto. Sólo dejar abierto si hay razón documentada.
- `readonly` en propiedades inyectadas por constructor.
- DTOs simples como `final readonly class`. Sin `__toArray()` salvo necesidad.
- Métodos públicos pequeños; helpers privados al final del archivo.
- Una clase por archivo. Namespace coincide con `src/<Sub>/`.
- Validation rules implementan `passes(string $attribute, mixed $value): bool` + `message(): string`.
  Se registran con `Validator::extend()` en el SP, no como `Rule` objects (más fácil de combinar con strings).
- Service classes que llaman APIs externas: nunca lanzar excepciones a callers; capturar `Throwable`, devolver bool/null/Result según contrato.

## Testing

- Cada módulo tiene su propio test file.
- Cobertura mínima: feliz path + 2-3 edge cases por método público.
- Para `TurnstileVerifier`: usar `Http::fake()`. Nunca pegar a la API real en tests.
- Para `BotDetectionMiddleware`: instanciar `Request::create()`, ajustar headers, despachar el middleware con un closure que devuelva `Response('ok')`.
- Para `FormTimingSigner`: pasar timestamps explícitos vía `sign(time() - 5)` para tests deterministas.
- Tests deben pasar en sqlite en memoria. No requerir Postgres.
- Run: `./vendor/bin/pest`. Lint: `./vendor/bin/pint --test`.

## Configuración

- Todo setting tiene env var documentado en README.
- Defaults en `config/security.php` con docblocks explicando el tradeoff.
- Sin secrets hardcodeados. La única "secret-like" es Turnstile, leído de env.

## Git y commits

- **Sin** `Co-Authored-By: Claude...` en commits.
- **Sin** `🤖 Generated with Claude Code` en PRs/release notes.
- Convención: `feat(scope): ...`, `fix(scope): ...`, `chore(scope): ...`, `docs(scope): ...`.
  Scopes: `honeypot`, `email`, `timing`, `turnstile`, `bot-detection`, `provider`, `tests`, `ci`, `docs`.
- Squash merges en PRs hacia `main`. Tags semver para releases.
- No commitear `vendor/`, `composer.lock` (es una librería, no app), `.idea/`, `.vscode/`.

## Pre-commit hooks (lefthook)

Vive en `lefthook.yml` raíz. Hooks activos:

- `scan-secrets` — aborta si el diff staged tiene Stripe/AWS/Slack/GitHub PAT keys.
- `pint` — corre `vendor/bin/pint --test` sobre archivos PHP staged.

Setup: `brew install lefthook && lefthook install`.

## CI

Vive en `.github/workflows/ci.yml`. Matrix: PHP 8.3 + 8.4 × Laravel 11 + 12. Pasos: composer install → pint test → pest. Sqlite in-memory, sin servicios extra.

## Compatibilidad

- Soportar Laravel 11+. Si en el futuro hay que romper compat (ej. para Laravel 14), abrir un major.
- Los consumidores (`angoshop`, `angoranch`, `angoflow`) hacen `composer require angou/security-laravel`.
- Cambios breaking en API pública: requieren bump de major + nota explícita en CHANGELOG.

## Cosas que NO hacer

- No agregar middleware "global". Todo opt-in por route group.
- No mutar `$request` con efectos colaterales no documentados (excepción: `HoneypotMiddleware` strip del field, documentado).
- No depender de Eloquent ni de tablas DB. El paquete es stateless por diseño.
- No introducir caching que dependa de Redis. Cache estático en proceso es suficiente para la lista de dominios.
- No agregar UI/views. Esto es backend puro; los consumidores arman su propio Blade.
