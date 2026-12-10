# Laravel adapter

This adapter uses PHP's `password_hash`/`password_verify` implementation. It does
not implement Argon2id itself. It is source-tested only when PHP is available on
the machine; the Python test suite runs a syntax check when `php` is installed
and otherwise reports a skip.

## Install

Copy `KadavucholHasher.php` and `KadavucholUserProvider.php` into the application
and autoload them, or add this directory to `composer.json`:

```json
{
  "autoload": {
    "psr-4": {
      "Kadavuchol\\Laravel\\": "adapters/laravel/"
    }
  }
}
```

Then run `composer dump-autoload`.

## Register the hasher and provider

In `AppServiceProvider::boot()` (Laravel 10+) register the driver:

```php
use Illuminate\Support\Facades\Hash;
use Kadavuchol\Laravel\KadavucholHasher;

Hash::extend('kadavuchol', fn () => new KadavucholHasher([
    'memory_cost' => 65536,
    'time_cost' => 3,
    'threads' => 4,
]));
```

Set the driver in `config/hashing.php`:

```php
'driver' => env('HASH_DRIVER', 'kadavuchol'),
```

Register the provider in `AppServiceProvider::boot()`:

```php
use Illuminate\Support\Facades\Auth;
use Kadavuchol\Laravel\KadavucholUserProvider;

Auth::provider('kadavuchol', function ($app, array $config) {
    return new KadavucholUserProvider($app['hash']->driver(), $config['model']);
});
```

Then point the provider at it in `config/auth.php`:

```php
'providers' => [
    'users' => [
        'driver' => 'kadavuchol',
        'model' => App\Models\User::class,
    ],
],
```

Existing bcrypt, Argon2, and other `password_hash` values still verify. After a
successful login, `needsRehash()` moves a legacy value to the configured
Argon2id parameters. A failure while saving the replacement is logged and the
valid login is preserved.

## Before deploying

- Confirm the PHP build exposes `PASSWORD_ARGON2ID` (`php -r 'var_dump(defined("PASSWORD_ARGON2ID"));'`).
- Benchmark the parameters on the production web workers. A 64 MiB hash per
  login can exceed memory limits when many requests arrive at once.
- Keep a database backup and a rollback plan. Verify one non-production account
  with the old password before migrating all users.
- Do not put passwords, hashes, or peppers in logs, error messages, or support
  tickets.
