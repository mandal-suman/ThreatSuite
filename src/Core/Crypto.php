<?php

declare(strict_types=1);

namespace ThreatSuite\Core;

use RuntimeException;

final class Crypto
{
    private string $key;

    public function __construct(string $encodedKey)
    {
        $this->key = $this->decodeKey($encodedKey);
    }

    public function encrypt(string $plaintext): string
    {
        $nonce = random_bytes(SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
        $ciphertext = sodium_crypto_secretbox($plaintext, $nonce, $this->key);
        $encoded = base64_encode($nonce . $ciphertext);
        sodium_memzero($plaintext);
        return $encoded;
    }

    public function decrypt(string $payload): string
    {
        $raw = base64_decode($payload, true);
        if ($raw === false || strlen($raw) <= SODIUM_CRYPTO_SECRETBOX_NONCEBYTES) {
            throw new RuntimeException('Invalid encrypted payload.');
        }
        $nonce = substr($raw, 0, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
        $ciphertext = substr($raw, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES);
        $plaintext = sodium_crypto_secretbox_open($ciphertext, $nonce, $this->key);
        if ($plaintext === false) {
            throw new RuntimeException('Decryption authentication failed.');
        }
        return $plaintext;
    }

    public static function generateKeyBase64(): string
    {
        return base64_encode(random_bytes(SODIUM_CRYPTO_SECRETBOX_KEYBYTES));
    }

    private function decodeKey(string $encodedKey): string
    {
        $trimmed = trim($encodedKey);
        if ($trimmed === '') {
            throw new RuntimeException('APP_ENCRYPTION_KEY is not configured.');
        }
        $decoded = base64_decode($trimmed, true);
        if ($decoded !== false && strlen($decoded) === SODIUM_CRYPTO_SECRETBOX_KEYBYTES) {
            return $decoded;
        }
        if (ctype_xdigit($trimmed) && strlen($trimmed) === SODIUM_CRYPTO_SECRETBOX_KEYBYTES * 2) {
            $hex = hex2bin($trimmed);
            if ($hex !== false) {
                return $hex;
            }
        }
        throw new RuntimeException('APP_ENCRYPTION_KEY must be a 32-byte base64 or 64-char hex string.');
    }
}
