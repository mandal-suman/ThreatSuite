<?php

declare(strict_types=1);

namespace ThreatSuite\Tests\Unit;

use PHPUnit\Framework\TestCase;
use ThreatSuite\Core\Crypto;
use ThreatSuite\Core\Exceptions\ValidationException;
use ThreatSuite\Modules\Auth\PasswordPolicy;

final class PasswordAndTotpTest extends TestCase
{
    public function testArgon2idHashingAndPolicy(): void
    {
        $policy = new PasswordPolicy([
            'min_length' => 12,
            'max_length' => 128,
            'require_mixed_classes' => true,
            'blocked_common' => ['password1234', 'threatsuite1'],
        ]);

        $strong = 'S0c!Investigate#2026';
        $policy->validate($strong, 'analyst@example.org');
        $hash = $policy->hash($strong);

        $this->assertTrue($policy->verify($strong, $hash));
        $this->assertFalse($policy->verify('WrongPassword!123', $hash));
        if (defined('PASSWORD_ARGON2ID')) {
            $this->assertStringStartsWith('$argon2id$', $hash);
        }
    }

    public function testRejectsShortOrWeakPasswords(): void
    {
        $policy = new PasswordPolicy(['min_length' => 12, 'blocked_common' => ['password1234']]);

        $this->expectException(ValidationException::class);
        $policy->validate('Short!1', 'user@example.org');
    }

    public function testRejectsPasswordContainingEmailLocalPart(): void
    {
        $policy = new PasswordPolicy(['min_length' => 12]);

        $this->expectException(ValidationException::class);
        $policy->validate('Suman!Sec2026#9', 'suman@example.org');
    }

    public function testCryptoEncryptDecryptAndTamperDetection(): void
    {
        $key = Crypto::generateKeyBase64();
        $crypto = new Crypto($key);

        $ciphertext = $crypto->encrypt('JBSWY3DPEHPK3PXP');
        $this->assertSame('JBSWY3DPEHPK3PXP', $crypto->decrypt($ciphertext));

        $tampered = substr($ciphertext, 0, -4) . 'AAAA';
        $this->expectException(\RuntimeException::class);
        $crypto->decrypt($tampered);
    }
}
