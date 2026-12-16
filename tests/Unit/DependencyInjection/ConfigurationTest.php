<?php

declare(strict_types=1);

namespace Kyzegs\DoctrineEncryptionBundle\Tests\Unit\DependencyInjection;

use Kyzegs\DoctrineEncryptionBundle\DependencyInjection\Configuration;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Config\Definition\Exception\InvalidConfigurationException;
use Symfony\Component\Config\Definition\Processor;
use Symfony\Component\KeyManagement\DataKeyGeneratorInterface;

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
        yield 'type with an unknown key' => [['types' => ['user_iban' => ['type' => 'string', 'key' => 'medical']]], 'The encrypted type "user_iban" uses the key "medical", which is not configured'];
    }

    public function testEncryptedTypesAreAccepted(): void
    {
        $config = $this->process([
            'encrypt_key' => self::ENCRYPT_KEY,
            'keys' => ['medical' => ['encrypt_key' => self::MEDICAL_KEY, 'key_id' => 'medical-2026']],
            'types' => ['diagnosis' => ['type' => 'text', 'key' => 'medical', 'context' => 'patient.diagnosis'], 'birthday' => ['type' => 'date_immutable']],
        ]);

        self::assertSame([
            'diagnosis' => ['type' => 'text', 'key' => 'medical', 'context' => 'patient.diagnosis'],
            'birthday' => ['type' => 'date_immutable', 'key' => null, 'context' => null],
        ], $config['types']);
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

    public function testRetiredBlindIndexKeyReusingANamedKeyIsRejected(): void
    {
        $this->expectException(InvalidConfigurationException::class);
        $this->expectExceptionMessage('A retired blind index key must differ');

        $this->process([
            'encrypt_key' => self::ENCRYPT_KEY,
            'keys' => ['medical' => ['encrypt_key' => self::MEDICAL_KEY, 'key_id' => 'medical-2026']],
            'blind_index_key' => 'current',
            'retired_blind_index_keys' => [self::MEDICAL_KEY],
        ]);
    }

    public function testIntegerKeyIdsBecomeStrings(): void
    {
        // YAML reads "key_id: 2026" as an integer.
        $config = $this->process([
            'encrypt_key' => self::ENCRYPT_KEY,
            'key_id' => 2026,
            'decryption_keys' => [2025 => self::OTHER_KEY],
            'keys' => ['medical' => ['encrypt_key' => self::MEDICAL_KEY, 'key_id' => 2027]],
        ]);

        self::assertSame('2026', $config['key_id']);
        self::assertSame('2027', $config['keys']['medical']['key_id']);
        self::assertSame([2025 => self::OTHER_KEY], $config['decryption_keys']);
    }

    public function testKmsIsAccepted(): void
    {
        if (!interface_exists(DataKeyGeneratorInterface::class)) {
            self::markTestSkipped('Requires symfony/key-management.');
        }

        $config = $this->process(['encrypt_key' => 'd3JhcHBlZA==', 'kms' => ['client' => 'key_management.aws', 'key_id' => 'alias/app-key']]);

        self::assertSame(['client' => 'key_management.aws', 'key_id' => 'alias/app-key'], $config['kms']);
        self::assertArrayNotHasKey('kms', $this->process(['encrypt_key' => self::ENCRYPT_KEY]));
    }

    public function testKmsWithoutThePackageIsRejected(): void
    {
        if (interface_exists(DataKeyGeneratorInterface::class)) {
            self::markTestSkipped('Requires symfony/key-management to be absent.');
        }

        $this->expectException(InvalidConfigurationException::class);
        $this->expectExceptionMessage('composer require symfony/key-management');
        $this->process(['encrypt_key' => 'd3JhcHBlZA==', 'kms' => ['client' => 'key_management.aws', 'key_id' => 'alias/app-key']]);
    }

    /** @param array<string, mixed> $config */
    #[DataProvider('invalidKmsConfigs')]
    public function testInvalidKmsConfigIsRejected(array $config, string $message): void
    {
        $this->expectException(InvalidConfigurationException::class);
        $this->expectExceptionMessage($message);

        $this->process($config + ['encrypt_key' => 'd3JhcHBlZA==']);
    }

    /** @return iterable<string, array{array<string, mixed>, string}> */
    public static function invalidKmsConfigs(): iterable
    {
        yield 'no client' => [['kms' => ['key_id' => 'alias/app-key']], '"client" under "doctrine_encryption.kms" must be configured'];
        yield 'no master key' => [['kms' => ['client' => 'key_management.aws']], '"key_id" under "doctrine_encryption.kms" must be configured'];
        yield 'with a key provider service' => [[
            'kms' => ['client' => 'key_management.aws', 'key_id' => 'alias/app-key'],
            'key_provider_service' => 'app.key_provider',
        ], interface_exists(DataKeyGeneratorInterface::class) ? 'Configure either "kms" or "key_provider_service", not both.' : 'composer require symfony/key-management'];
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
