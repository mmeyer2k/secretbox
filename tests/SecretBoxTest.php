<?php

declare(strict_types=1);

use Mmeyer2k\SecretBox\SecretBox;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class SecretBoxTest extends TestCase
{
    public function testBasicEncryption(): void
    {
        $msg = 'Hello World!';
        $key = random_bytes(32);

        $enc = SecretBox::encrypt($msg, $key);
        $dec = SecretBox::decrypt($enc, $key);

        $this->assertSame($dec, $msg);
    }

    public function testBadChecksum(): void
    {
        $key = random_bytes(32);

        $this->expectException(SodiumException::class);

        SecretBox::decrypt('a bunch of garbage', $key);
    }

    public function testBadKey(): void
    {
        $this->expectException(SodiumException::class);

        SecretBox::encrypt('asdf', 'bad key');
    }

    public function testKeyRotation(): void
    {
        $key0 = random_bytes(32);
        $key1 = random_bytes(32);
        $key2 = random_bytes(32);

        $keys = [$key0, $key1, $key2];

        $msg = 'Hello World!';

        $enc = SecretBox::encrypt($msg, $key0);
        $dec = SecretBox::decrypt($enc, $keys);
        $this->assertEquals($msg, $dec);

        $enc = SecretBox::encrypt($msg, $key1);
        $dec = SecretBox::decrypt($enc, $keys);
        $this->assertEquals($msg, $dec);

        $enc = SecretBox::encrypt($msg, $key2);
        $dec = SecretBox::decrypt($enc, $keys);
        $this->assertEquals($msg, $dec);
    }

    public function testVector(): void
    {
        $msg = 'Hello World!';
        $key = str_repeat(chr(0), 32);
        $vector = base64_decode('YC6q3zfHDmvwkpn1cVprKn2zcEBQDECzM10HlhPnpLRbMc5q/yZsKUX5RzZ3oyvOeKmVsA==');
        $dec = SecretBox::decrypt($vector, $key);
        $this->assertEquals($msg, $dec);
    }

    /**
     * @return array<string, array{mixed}>
     */
    public static function malformedKeys(): array
    {
        return [
            'too short' => ['short'],
            'too long' => [str_repeat('a', 33)],
            'empty' => [''],
            'false' => [false],
            'null' => [null],
        ];
    }

    #[DataProvider('malformedKeys')]
    public function testMalformedKeyIsReportedRegardlessOfPosition(mixed $bad): void
    {
        $good = random_bytes(32);
        $enc = SecretBox::encrypt('Hello World!', $good);

        foreach ([0 => [$bad, $good], 1 => [$good, $bad]] as $index => $keys) {
            try {
                SecretBox::decrypt($enc, $keys);
                $this->fail("Malformed key at index $index was accepted");
            } catch (SodiumException $e) {
                $this->assertStringContainsString("key at index $index ", $e->getMessage());
            }
        }
    }

    public function testEmptyKeyList(): void
    {
        $enc = SecretBox::encrypt('Hello World!', random_bytes(32));

        $this->expectException(SodiumException::class);

        SecretBox::decrypt($enc, []);
    }

    public function testNoMatchingKey(): void
    {
        $enc = SecretBox::encrypt('Hello World!', random_bytes(32));

        $this->expectException(SodiumException::class);

        SecretBox::decrypt($enc, [random_bytes(32), random_bytes(32)]);
    }

    public function testTamperedCiphertext(): void
    {
        $key = random_bytes(32);
        $enc = SecretBox::encrypt('Hello World!', $key);

        // Flip one bit in every byte in turn: nonce, tag and body
        for ($i = 0; $i < strlen($enc); $i++) {
            $bad = $enc;
            $bad[$i] = chr(ord($bad[$i]) ^ 1);

            try {
                SecretBox::decrypt($bad, $key);
                $this->fail("Tampering at byte $i was not detected");
            } catch (SodiumException $e) {
                $this->assertSame('SecretBox: decryption failed', $e->getMessage());
            }
        }
    }

    public function testTruncatedCiphertext(): void
    {
        $key = random_bytes(32);
        $enc = SecretBox::encrypt('Hello World!', $key);

        for ($length = 0; $length < strlen($enc); $length++) {
            $rejected = false;

            try {
                SecretBox::decrypt(substr($enc, 0, $length), $key);
            } catch (SodiumException) {
                $rejected = true;
            }

            $this->assertTrue($rejected, "Truncation to $length bytes was not detected");
        }
    }

    public function testEmptyMessage(): void
    {
        $key = random_bytes(32);

        $this->assertSame('', SecretBox::decrypt(SecretBox::encrypt('', $key), $key));
    }

    public function testCallerKeysAreLeftIntact(): void
    {
        $key = random_bytes(32);
        $copy = bin2hex($key);
        $keys = [&$key];

        $enc = SecretBox::encrypt('Hello World!', $key);
        SecretBox::decrypt($enc, $keys);

        $this->assertIsString($key);
        $this->assertSame($copy, bin2hex($key));
    }

    public function testSecretParametersAreMarkedSensitive(): void
    {
        foreach (['encrypt' => ['message', 'key'], 'decrypt' => ['keys']] as $method => $names) {
            foreach ((new ReflectionMethod(SecretBox::class, $method))->getParameters() as $param) {
                if (in_array($param->getName(), $names, true)) {
                    $this->assertCount(
                        1,
                        $param->getAttributes(SensitiveParameter::class),
                        "$method(\${$param->getName()}) must be marked sensitive"
                    );
                }
            }
        }
    }
}
