<?php

declare(strict_types=1);

namespace Kyzegs\DoctrineEncryptionBundle\Tests\Unit\Hashers;

use Kyzegs\DoctrineEncryptionBundle\Annotations\BlindIndex;
use Kyzegs\DoctrineEncryptionBundle\BlindIndex\BlindIndexNormalizerInterface;
use Kyzegs\DoctrineEncryptionBundle\Exception\EncryptException;
use Kyzegs\DoctrineEncryptionBundle\Hashers\HmacBlindIndexHasher;
use PHPUnit\Framework\TestCase;

class HmacBlindIndexHasherTest extends TestCase
{
    public function testHashUsesHmacSha256(): void
    {
        $hasher = new HmacBlindIndexHasher('secret');

        $this->assertSame(
            hash_hmac('sha256', 'test@example.com', 'secret'),
            $hasher->hash('test@example.com')
        );
    }

    public function testLowercaseNormalizerTrimsAndLowercasesValue(): void
    {
        $hasher = new HmacBlindIndexHasher('secret');

        $this->assertSame(
            $hasher->hash('test@example.com'),
            $hasher->hash('  Test@Example.COM  ', BlindIndex::NORMALIZE_LOWERCASE)
        );
    }

    public function testNullValueStaysNull(): void
    {
        $hasher = new HmacBlindIndexHasher('secret');

        $this->assertNull($hasher->hash(null));
    }

    public function testHashingWithoutAConfiguredKeyThrowsException(): void
    {
        $hasher = new HmacBlindIndexHasher();

        $this->expectException(EncryptException::class);
        $this->expectExceptionMessage('Blind indexes require a "blind_index_key"');

        $hasher->hash('test@example.com');
    }

    public function testUnknownNormalizerThrowsException(): void
    {
        $hasher = new HmacBlindIndexHasher('secret');

        $this->expectException(EncryptException::class);

        $hasher->hash('test@example.com', 'unknown');
    }

    public function testNamedIndexesHashUnderTheirOwnSubkey(): void
    {
        $hasher = new HmacBlindIndexHasher('secret');
        $subkey = hash_hkdf('sha256', 'secret', 32, 'kyzegs/doctrine-encryption/blind-index/v1/email');

        $this->assertSame(hash_hmac('sha256', 'value', $subkey), $hasher->hash('value', BlindIndex::NORMALIZE_NONE, 'email'));
        $this->assertNotSame($hasher->hash('value'), $hasher->hash('value', BlindIndex::NORMALIZE_NONE, 'email'));
        $this->assertNotSame($hasher->hash('value', BlindIndex::NORMALIZE_NONE, 'other'), $hasher->hash('value', BlindIndex::NORMALIZE_NONE, 'email'));
        $this->assertMatchesRegularExpression('/^[0-9a-f]{64}$/', $hasher->hash('value', BlindIndex::NORMALIZE_NONE, 'email'));
    }

    public function testEmptyIndexNameIsRejected(): void
    {
        $this->expectException(EncryptException::class);

        (new HmacBlindIndexHasher('secret'))->hash('value', BlindIndex::NORMALIZE_NONE, '');
    }

    public function testHashesListsTheCurrentKeyFirstThenRetiredKeys(): void
    {
        $hasher = new HmacBlindIndexHasher('current', ['old', 'older']);

        $this->assertSame(
            [hash_hmac('sha256', 'value', 'current'), hash_hmac('sha256', 'value', 'old'), hash_hmac('sha256', 'value', 'older')],
            $hasher->hashes('value'),
        );
        $this->assertSame(hash_hmac('sha256', 'value', 'current'), $hasher->hash('value'));
    }

    public function testClosureKeysAreResolvedOnlyWhenAHashNeedsThem(): void
    {
        $calls = [];
        $key = static function (string $key) use (&$calls): \Closure {
            return static function () use ($key, &$calls): string {
                $calls[] = $key;

                return $key;
            };
        };
        $hasher = new HmacBlindIndexHasher($key("\x00binary"), [$key('old')]);

        $this->assertNull($hasher->hash(null));
        $this->assertSame([], $calls);
        $this->assertSame(hash_hmac('sha256', 'value', "\x00binary"), $hasher->hash('value'));
        $this->assertSame(["\x00binary"], $calls);
        $this->assertSame([hash_hmac('sha256', 'value', "\x00binary"), hash_hmac('sha256', 'value', 'old')], $hasher->hashes('value'));
    }

    public function testEmailNormalizerFoldsOnlyTheDomain(): void
    {
        $hasher = new HmacBlindIndexHasher('secret');

        $this->assertSame(
            $hasher->hash('Local.Part@xn--bcher-kva.example'),
            $hasher->hash('  Local.Part@BÜCHER.Example ', BlindIndex::NORMALIZE_EMAIL),
        );
        $this->assertNotSame(
            $hasher->hash('local.part@example.com', BlindIndex::NORMALIZE_EMAIL),
            $hasher->hash('Local.Part@example.com', BlindIndex::NORMALIZE_EMAIL),
        );
    }

    public function testEmailDomainNormalizerAcceptsAnAddressOrABareDomain(): void
    {
        $hasher = new HmacBlindIndexHasher('secret');

        $this->assertSame($hasher->hash('xn--bcher-kva.example'), $hasher->hash('Someone@Bücher.EXAMPLE', BlindIndex::NORMALIZE_EMAIL_DOMAIN));
        $this->assertSame($hasher->hash('xn--bcher-kva.example'), $hasher->hash(' bücher.example ', BlindIndex::NORMALIZE_EMAIL_DOMAIN));
        // Not a valid IDNA name, so it falls back to lowercasing.
        $this->assertSame($hasher->hash('under_score.example'), $hasher->hash('a@Under_Score.EXAMPLE', BlindIndex::NORMALIZE_EMAIL_DOMAIN));
    }

    public function testNormalizerClassIsInstantiatedAndApplied(): void
    {
        $hasher = new HmacBlindIndexHasher('secret');

        $this->assertSame($hasher->hash('12345'), $hasher->hash('12 34-5', DigitsOnlyNormalizer::class));
    }
}

final class DigitsOnlyNormalizer implements BlindIndexNormalizerInterface
{
    public function normalize(#[\SensitiveParameter] string $value): string
    {
        return (string) preg_replace('/\D/', '', $value);
    }
}
