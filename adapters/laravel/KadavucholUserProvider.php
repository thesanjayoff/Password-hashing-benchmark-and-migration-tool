<?php

declare(strict_types=1);

namespace Kadavuchol\Laravel;

use Illuminate\Auth\EloquentUserProvider;
use Illuminate\Contracts\Auth\Authenticatable;
use Throwable;

/**
 * Eloquent provider that upgrades a successfully verified legacy hash.
 *
 * The write happens only after the old password has been checked. A database
 * failure during the upgrade is logged and does not turn a valid login into a
 * failure; the old hash remains usable and will be retried next time.
 */
final class KadavucholUserProvider extends EloquentUserProvider
{
    /**
     * @param array<string, mixed> $credentials
     */
    public function validateCredentials(Authenticatable $user, array $credentials): bool
    {
        $plain = $credentials['password'] ?? null;
        if (!is_string($plain) || $plain === '') {
            return false;
        }
        $stored = $user->getAuthPassword();
        if (!is_string($stored) || !$this->hasher->check($plain, $stored)) {
            return false;
        }
        if ($this->hasher->needsRehash($stored)) {
            $column = method_exists($user, 'getAuthPasswordName')
                ? $user->getAuthPasswordName()
                : 'password';
            try {
                $user->forceFill([$column => $this->hasher->make($plain)])->save();
            } catch (Throwable $exception) {
                logger()->warning('Kadavuchol hash upgrade failed; the existing hash was kept', [
                    'exception' => $exception::class,
                ]);
            }
        }
        return true;
    }
}
