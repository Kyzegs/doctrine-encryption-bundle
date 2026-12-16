<?php

declare(strict_types=1);

namespace Kyzegs\DoctrineEncryptionBundle\Tests\Unit\DependencyInjection;

use Kyzegs\DoctrineEncryptionBundle\DependencyInjection\Configuration;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Config\Definition\Exception\InvalidConfigurationException;
use Symfony\Component\Config\Definition\Processor;

final class ConfigurationTest extends TestCase
{
    private const ENCRYPT_KEY = 'YBmNcBGfrZoayB+V254wdYa/abvxSUWJsjCtlMc1tRI=';
    private const MEDICAL_KEY = 'TU1NTU1NTU1NTU1NTU1NTU1NTU1NTU1NTU1NTU1NTU0=';
    private const OTHER_KEY = 'QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkI=';

    public function testDistinctKeysAreAccepted(): void
    {
        $config = $this->process([
            'encrypt_key' => self::ENCRYPT_KEY,
            'blind_index_key' => 'a-distinct-blind-index-key',
        ]);

        self::assertSame('a-distinct-blind-index-key', $config['blind_index_key']);
        self::assertFalse($config['allow_legacy_cbc']);
        self::assertTrue($config['verify_associated_data']);
        self::assertTrue($config['allow_plaintext']);
        self::assertFalse($config['derive_value_keys']);
        self::assertSame([], $config['keys']);
    }

    public function testNamedKeysAreAccepted(): void
    {
        $config = $this->process([
            'encrypt_key' => self::ENCRYPT_KEY,
            'key_id' => '2026',
            'decryption_keys' => ['2025' => self::OTHER_KEY],
            'keys' => ['medical' => ['encrypt_key' => self::MEDICAL_KEY, 'key_id' => 'medical-2026']],
        ]);

        self::assertSame(['medical' => ['encrypt_key' => self::MEDICAL_KEY, 'key_id' => 'medical-2026']], $config['keys']);
    }

    public function testNamedKeyMaySkipItsKeyWhenAProviderResolvesIt(): void
    {
        $config = $this->process([
            'key_provider_service' => 'app.key_provider',
            'keys' => ['medical' => ['key_id' => 'medical-2026']],
        ]);

        self::assertNull($config['keys']['medical']['encrypt_key']);
    }

    /** @param array<string, mixed> $config */
    #[DataProvider('invalidNamedKeys')]
    public function testInvalidNamedKeysAreRejected(array $config, string $message): void
    {
        $this->expectException(InvalidConfigurationException::class);
        $this->expectExceptionMessage($message);

        $this->process($config + ['encrypt_key' => self::ENCRYPT_KEY, 'key_id' => '2026']);
    }

    /** @return iterable<string, array{array<string, mixed>, string}> */
    public static function invalidNamedKeys(): iterable
    {
        yield 'missing key' => [['keys' => ['medical' => ['key_id' => 'medical-2026']]], 'named key "medical" needs an "encrypt_key"'];
        yield 'same ID as the default key' => [['keys' => ['medical' => ['encrypt_key' => self::MEDICAL_KEY, 'key_id' => '2026']]], 'key ID "2026" of the named key "medical" is already used'];
        yield 'same ID as a decryption key' => [[
            'decryption_keys' => ['2025' => self::OTHER_KEY],
            'keys' => ['medical' => ['encrypt_key' => self::MEDICAL_KEY, 'key_id' => '2025']],
        ], 'key ID "2025" of the named key "medical" is already used'];
        yield 'same ID as another named key' => [['keys' => [
            'medical' => ['encrypt_key' => self::MEDICAL_KEY, 'key_id' => 'shared'],
            'billing' => ['encrypt_key' => self::OTHER_KEY, 'key_id' => 'shared'],
        ]], 'key ID "shared" of the named key "billing" is already used'];
        yield 'blind index key reusing a named key' => [[
            'blind_index_key' => self::MEDICAL_KEY,
            'keys' => ['medical' => ['encrypt_key' => self::MEDICAL_KEY, 'key_id' => 'medical-2026']],
        ], 'must differ from "encrypt_key" and every named key'];
    }

    public function testBlindIndexKeyIsOptionalForApplicationsWithoutBlindIndexes(): void
    {
        $config = $this->process(['encrypt_key' => self::ENCRYPT_KEY]);

        self::assertNull($config['blind_index_key']);
    }

    public function testBlindIndexKeyReusingTheEncryptionKeyIsRejected(): void
    {
        $this->expectException(InvalidConfigurationException::class);
        $this->expectExceptionMessage('must differ from "encrypt_key"');

        $this->process([
            'encrypt_key' => self::ENCRYPT_KEY,
            'blind_index_key' => self::ENCRYPT_KEY,
        ]);
    }

    public function testRetiredBlindIndexKeysDefaultToNone(): void
    {
        $config = $this->process(['encrypt_key' => self::ENCRYPT_KEY, 'blind_index_key' => 'current']);

        self::assertSame([], $config['retired_blind_index_keys']);
        self::assertSame(['old'], $this->process(['encrypt_key' => self::ENCRYPT_KEY, 'blind_index_key' => 'current', 'retired_blind_index_keys' => ['old']])['retired_blind_index_keys']);
    }

    public function testRetiredBlindIndexKeyReusingTheEncryptionKeyIsRejected(): void
    {
        $this->expectException(InvalidConfigurationException::class);
        $this->expectExceptionMessage('A retired blind index key must differ');

        $this->process([
            'encrypt_key' => self::ENCRYPT_KEY,
            'blind_index_key' => 'current',
            'retired_blind_index_keys' => ['old', self::ENCRYPT_KEY],
        ]);
    }

    public function testRetiredBlindIndexKeyEqualToTheCurrentOneIsRejected(): void
    {
        $this->expectException(InvalidConfigurationException::class);
        $this->expectExceptionMessage('A retired blind index key must differ');

        $this->process([
            'encrypt_key' => self::ENCRYPT_KEY,
            'blind_index_key' => 'current',
            'retired_blind_index_keys' => ['current'],
        ]);
    }

    /**
     * @param array<string, mixed> $config
     *
     * @return array<string, mixed>
     */
    private function process(array $config): array
    {
        return (new Processor())->processConfiguration(new Configuration(), [$config]);
    }
}
