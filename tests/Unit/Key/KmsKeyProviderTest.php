<?php

declare(strict_types=1);

namespace Kyzegs\DoctrineEncryptionBundle\Tests\Unit\Key;

use Kyzegs\DoctrineEncryptionBundle\Encryptors\AesGcmEncryptor;
use Kyzegs\DoctrineEncryptionBundle\Exception\EncryptException;
use Kyzegs\DoctrineEncryptionBundle\Hashers\HmacBlindIndexHasher;
use Kyzegs\DoctrineEncryptionBundle\Key\KmsKeyProvider;
use Kyzegs\DoctrineEncryptionBundle\Key\StaticKeyProvider;
use PHPUnit\Framework\TestCase;
use Symfony\Component\EventDispatcher\EventDispatcher;
use Symfony\Component\KeyManagement\DataKeyGeneratorInterface;
use Symfony\Component\KeyManagement\Exception\ExceptionInterface;
use Symfony\Component\KeyManagement\Test\InMemoryKms;

final class KmsKeyProviderTest extends TestCase
{
    private const MASTER_KEY = 'alias/app-key';

    private InMemoryKms $kms;

    protected function setUp(): void
    {
        if (!interface_exists(DataKeyGeneratorInterface::class)) {
            self::markTestSkipped('Requires symfony/key-management.');
        }

        $this->kms = new InMemoryKms('test');
    }

    public function testUnwrapsEachKeyOnceOnFirstUse(): void
    {
        $provider = new KmsKeyProvider($this->kms, self::MASTER_KEY, $this->wrap(str_repeat('A', 32)), 'current', ['retired' => $this->wrap(str_repeat('B', 32))]);
        self::assertSame(0, $this->kms->calls);

        self::assertSame('current', $provider->currentKeyId());
        self::assertSame(str_repeat('A', 32), $provider->currentKey());
        self::assertSame(str_repeat('A', 32), $provider->key('current'));
        self::assertSame(1, $this->kms->calls);

        self::assertSame(str_repeat('B', 32), $provider->key('retired'));
        $provider->key('retired');
        self::assertSame(2, $this->kms->calls);
    }

    public function testIntegerLikeKeyIdsAreFound(): void
    {
        $provider = new KmsKeyProvider($this->kms, self::MASTER_KEY, $this->wrap(str_repeat('A', 32)), '2026', [2025 => $this->wrap(str_repeat('B', 32))]);

        self::assertSame(str_repeat('B', 32), $provider->key('2025'));
    }

    public function testRejectsAValueThatIsNotBase64WithoutCallingTheKms(): void
    {
        try {
            new KmsKeyProvider($this->kms, self::MASTER_KEY, 'not base64!');
            self::fail('A value that is not base64 must be refused.');
        } catch (EncryptException $e) {
            self::assertStringNotContainsString('not base64!', $e->getMessage());
        }

        self::assertSame(0, $this->kms->calls);
    }

    public function testRejectsInvalidKeyIds(): void
    {
        $this->expectException(EncryptException::class);
        $this->expectExceptionMessage('Encryption key IDs must contain only');
        new KmsKeyProvider($this->kms, self::MASTER_KEY, $this->wrap(str_repeat('A', 32)), 'not a key id');
    }

    public function testRejectsAnUnknownKeyId(): void
    {
        $provider = new KmsKeyProvider($this->kms, self::MASTER_KEY, $this->wrap(str_repeat('A', 32)));

        $this->expectException(EncryptException::class);
        $provider->key('missing');
    }

    public function testRejectsAKeyThatDoesNotUnwrapTo256Bits(): void
    {
        $provider = new KmsKeyProvider($this->kms, self::MASTER_KEY, $this->wrap('too short'));

        $this->expectException(EncryptException::class);
        $this->expectExceptionMessage('must unwrap to a 256-bit key');
        $provider->currentKey();
    }

    public function testWrapsAKmsFailureWithoutKeyMaterial(): void
    {
        $key = str_repeat('A', 32);
        $provider = new KmsKeyProvider(new InMemoryKms('another'), self::MASTER_KEY, $this->wrap($key));

        try {
            $provider->currentKey();
            self::fail('A key the KMS cannot unwrap must be refused.');
        } catch (EncryptException $e) {
            self::assertInstanceOf(ExceptionInterface::class, $e->getPrevious());
            self::assertStringContainsString('Encryption key "default" could not be unwrapped', $e->getMessage());
            self::assertStringNotContainsString($key, $e->getMessage());
        }
    }

    public function testLazyKeyUnwrapsAnyLengthOnceOnItsFirstCall(): void
    {
        $provider = new KmsKeyProvider($this->kms, self::MASTER_KEY, $this->wrap(str_repeat('A', 32)));

        $key = $provider->lazyKey($this->wrap('a-blind-index-key'));
        self::assertSame(0, $this->kms->calls);
        self::assertSame('a-blind-index-key', $key());
        $key();
        self::assertSame(1, $this->kms->calls);
    }

    public function testKeysMovedToTheKmsReadWhatTheirStaticFormsWrote(): void
    {
        $encryptKey = 'YBmNcBGfrZoayB+V254wdYa/abvxSUWJsjCtlMc1tRI=';
        $blindIndexKey = 'a-distinct-blind-index-key';

        $before = new AesGcmEncryptor(new EventDispatcher());
        $before->setKeyProvider(new StaticKeyProvider($encryptKey, '2026'));
        $ciphertext = (string) $before->encrypt('secret', 'notes');
        $beforeHasher = new HmacBlindIndexHasher($blindIndexKey, ['an-earlier-key']);

        // An encryption key is wrapped as its decoded 32 bytes, a blind index key as the exact bytes of its string.
        $provider = new KmsKeyProvider($this->kms, self::MASTER_KEY, $this->wrap(base64_decode($encryptKey, true)), '2026');
        $after = new AesGcmEncryptor(new EventDispatcher());
        $after->setKeyProvider($provider);
        $afterHasher = new HmacBlindIndexHasher($provider->lazyKey($this->wrap($blindIndexKey)), [$provider->lazyKey($this->wrap('an-earlier-key'))]);

        self::assertSame('secret', $after->decrypt($ciphertext, 'notes'));
        self::assertSame($beforeHasher->hash('Value', 'lowercase'), $afterHasher->hash('Value', 'lowercase'));
        self::assertSame($beforeHasher->hash('Value', name: 'index'), $afterHasher->hash('Value', name: 'index'));
        self::assertSame($beforeHasher->hashes('Value'), $afterHasher->hashes('Value'));
    }

    private function wrap(#[\SensitiveParameter] string $key): string
    {
        $wrapped = base64_encode($this->kms->wrapDataKey(self::MASTER_KEY, $key)->blob);
        $this->kms->calls = 0;

        return $wrapped;
    }
}
