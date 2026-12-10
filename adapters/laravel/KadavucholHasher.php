<?php

declare(strict_types=1);

namespace Kadavuchol\Laravel;

use Illuminate\Contracts\Hashing\Hasher;
use InvalidArgumentException;
use RuntimeException;

/**
 * Laravel hasher using PHP's Argon2id implementation for new passwords.
 *
 * Every existing PHP password_hash value (bcrypt and Argon2) can still be
 * checked; needsRehash() asks the runtime to move it to the current Argon2id
 * parameters after a successful login. No cryptography is implemented here.
 */
final class KadavucholHasher implements Hasher
{
    public const MIN_MEMORY_COST = 19456;
    public const MIN_TIME_COST = 2;
    public const MIN_THREADS = 1;

    /** @var array{memory_cost:int,time_cost:int,threads:int} */
    private array $options;

    /**
     * @param array<string, int> $options
     */
    public function __construct(array $options = [])
    {
        if (!defined('PASSWORD_ARGON2ID')) {
            throw new RuntimeException('This PHP build does not expose PASSWORD_ARGON2ID');
        }
        $this->options = [
            'memory_cost' => $options['memory_cost'] ?? 65536,
            'time_cost' => $options['time_cost'] ?? 3,
            'threads' => $options['threads'] ?? 4,
        ];
        if ($this->options['memory_cost'] < self::MIN_MEMORY_COST
            || $this->options['time_cost'] < self::MIN_TIME_COST
            || $this->options['threads'] < self::MIN_THREADS) {
            throw new InvalidArgumentException('Argon2id parameters are below the Kadavuchol policy floor');
        }
    }

    /**
     * @param string $value
     * @param array<string, int> $options
     */
    public function make($value, array $options = []): string
    {
        $parameters = array_replace($this->options, $options);
        if ($parameters['memory_cost'] < self::MIN_MEMORY_COST
            || $parameters['time_cost'] < self::MIN_TIME_COST
            || $parameters['threads'] < self::MIN_THREADS) {
            throw new InvalidArgumentException('Refusing to hash with parameters below the policy floor');
        }
        $hash = password_hash((string) $value, PASSWORD_ARGON2ID, $parameters);
        if (!is_string($hash) || $hash === '') {
            throw new RuntimeException('password_hash failed');
        }
        return $hash;
    }

    /**
     * @param string $value
     * @param string $hashedValue
     * @param array<string, int> $options
     */
    public function check($value, $hashedValue, array $options = []): bool
    {
        if (!is_string($hashedValue) || $hashedValue === '') {
            return false;
        }
        return password_verify((string) $value, $hashedValue);
    }

    /**
     * @param string $hashedValue
     * @param array<string, int> $options
     */
    public function needsRehash($hashedValue, array $options = []): bool
    {
        if (!is_string($hashedValue) || $hashedValue === '') {
            return true;
        }
        return password_needs_rehash($hashedValue, PASSWORD_ARGON2ID, array_replace($this->options, $options));
    }

    /**
     * @param string $hashedValue
     * @return array<string, mixed>
     */
    public function info($hashedValue): array
    {
        if (!is_string($hashedValue) || $hashedValue === '') {
            return ['algo' => null, 'algoName' => 'unknown', 'options' => []];
        }
        return password_get_info($hashedValue);
    }
}
