<?php

declare(strict_types=1);

namespace Mmeyer2k\SecretBox;

use Random\RandomException;
use SensitiveParameter;
use SodiumException;

class SecretBox
{
    /**
     * Encrypt secretbox message
     * @param string $message
     * @param string $key
     * @return string
     * @throws SodiumException|RandomException
     */
    public static function encrypt(
        #[SensitiveParameter] string $message,
        #[SensitiveParameter] string $key
    ): string {
        $nonce = random_bytes(SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);

        return $nonce . sodium_crypto_secretbox($message, $nonce, $key);
    }

    /**
     * Decrypt secretbox message
     *
     * All keys are validated before any is tried, so a malformed key is
     * reported no matter where it is in the list.
     * @param string $encrypted
     * @param array<string>|string $keys
     * @return string
     * @throws SodiumException
     */
    public static function decrypt(
        string $encrypted,
        #[SensitiveParameter] array|string $keys
    ): string {
        $keys = is_string($keys) ? [$keys] : $keys;

        foreach ($keys as $index => $key) {
            self::assertValidKey($key, $index);
        }

        $nonce = substr($encrypted, 0, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
        $cipher = substr($encrypted, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);

        foreach ($keys as $key) {
            $plain = sodium_crypto_secretbox_open($cipher, $nonce, $key);

            if (false !== $plain) {
                return $plain;
            }
        }

        throw new SodiumException('SecretBox: decryption failed');
    }

    /**
     * @throws SodiumException
     */
    private static function assertValidKey(#[SensitiveParameter] mixed $key, int|string $index): void
    {
        if (!is_string($key) || strlen($key) !== SODIUM_CRYPTO_SECRETBOX_KEYBYTES) {
            throw new SodiumException(sprintf(
                'SecretBox: key at index %s must be a string of exactly %d bytes',
                $index,
                SODIUM_CRYPTO_SECRETBOX_KEYBYTES
            ));
        }
    }
}
