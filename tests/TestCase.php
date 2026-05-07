<?php

declare(strict_types=1);

namespace Angou\Security\Tests;

use Angou\Security\SecurityServiceProvider;
use Orchestra\Testbench\TestCase as Orchestra;

abstract class TestCase extends Orchestra
{
    protected function getPackageProviders($app): array
    {
        return [SecurityServiceProvider::class];
    }

    protected function defineEnvironment($app): void
    {
        $app['config']->set('app.key', 'base64:gAH3UTYBJ6QbI4f2wNqgmfhR+7ZF5tDwGmeYf0jNqN0=');
        $app['config']->set('app.cipher', 'AES-256-CBC');
        $app['config']->set('database.default', 'sqlite');
        $app['config']->set('database.connections.sqlite', [
            'driver' => 'sqlite',
            'database' => ':memory:',
            'prefix' => '',
        ]);
    }
}
