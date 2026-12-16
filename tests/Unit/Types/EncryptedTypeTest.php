<?php

declare(strict_types=1);

namespace Kyzegs\DoctrineEncryptionBundle\Tests\Unit\Types;

use Doctrine\DBAL\Platforms\SQLitePlatform;
use Doctrine\DBAL\Types\GuidType;
use Doctrine\DBAL\Types\Type;
use Kyzegs\DoctrineEncryptionBundle\Encryptors\AesGcmEncryptor;
use Kyzegs\DoctrineEncryptionBundle\Encryptors\CiphertextEnvelope;
use Kyzegs\DoctrineEncryptionBundle\Encryptors\EncryptorRegistry;
use Kyzegs\DoctrineEncryptionBundle\Exception\EncryptException;
use Kyzegs\DoctrineEncryptionBundle\Key\StaticKeyProvider;
use Kyzegs\DoctrineEncryptionBundle\Types\EncryptedType;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Symfony\Component\EventDispatcher\EventDispatcher;

final class EncryptedTypeTest extends TestCase
{
    private const TEST_KEY = 'YBmNcBGfrZoayB+V254wdYa/abvxSUWJsjCtlMc1tRI=';

    private AesGcmEncryptor $encryptor;

    protected function setUp(): void
    {
        $this->encryptor = new AesGcmEncryptor(new EventDispatcher());
        $this->encryptor->setKeyProvider(new StaticKeyProvider(self::TEST_KEY, 'unit'));
        EncryptedType::register(new EncryptorRegistry($this->encryptor), []);
    }

    protected function tearDown(): void
    {
        EncryptedType::unsetEncryptors();
        parent::tearDown();
    }

    public function testEveryBuiltInTypeIsRegisteredButEncryptedTextIsLeftAlone(): void
    {
        $type = Type::getType('encrypted_date_immutable');
        self::assertInstanceOf(EncryptedType::class, $type);
        self::assertSame('type:date_immutable', $type->getAssociatedData());
        self::assertFalse(Type::hasType('encrypted_text') && Type::getType('encrypted_text') instanceof EncryptedType);
    }

    public function testWithoutAnEncryptorTheFailureNamesTheCause(): void
    {
        EncryptedType::unsetEncryptors();

        $this->expectException(EncryptException::class);
        $this->expectExceptionMessage('The "encrypted_integer" type has no encryptor');
        Type::getType('encrypted_integer')->convertToDatabaseValue(1, new SQLitePlatform());
    }

    public function testValuesAreBoundToTheirType(): void
    {
        $platform = new SQLitePlatform();
        $ciphertext = Type::getType('encrypted_integer')->convertToDatabaseValue(42, $platform);
        self::assertIsString($ciphertext);
        self::assertSame('type:integer', CiphertextEnvelope::decodeValue($ciphertext)?->associatedData);

        $this->expectException(EncryptException::class);
        $this->expectExceptionMessage('is bound to "type:integer"');
        Type::getType('encrypted_smallint')->convertToPHPValue($ciphertext, $platform);
    }

    /** DBAL's conversion errors quote the value they could not convert. */
    public function testConversionErrorsDoNotQuoteTheValue(): void
    {
        $platform = new SQLitePlatform();
        $type = Type::getType('encrypted_date_immutable');

        foreach ([
            static fn (): mixed => $type->convertToDatabaseValue('top-secret-value', $platform),
            fn (): mixed => $type->convertToPHPValue($this->encryptor->encrypt('top-secret-value', 'type:date_immutable'), $platform),
        ] as $conversion) {
            try {
                $conversion();
                self::fail('The conversion should have failed.');
            } catch (EncryptException $exception) {
                self::assertStringNotContainsString('top-secret-value', $exception->getMessage());
                self::assertStringContainsString('could not convert a value', $exception->getMessage());
                self::assertNull($exception->getPrevious());
            }
        }
    }

    public function testFloatsRoundTripExactlyAndNonFiniteOnesAreRefused(): void
    {
        $platform = new SQLitePlatform();
        $type = Type::getType('encrypted_float');

        self::assertSame(0.1 + 0.2, $type->convertToPHPValue($type->convertToDatabaseValue(0.1 + 0.2, $platform), $platform));
        self::assertSame(1.0e300, $type->convertToPHPValue($type->convertToDatabaseValue(1.0e300, $platform), $platform));

        $this->expectException(EncryptException::class);
        $this->expectExceptionMessage('cannot encrypt a float that is not finite');
        $type->convertToDatabaseValue(\INF, $platform);
    }

    public function testStreamsAreReadWithoutBeingConsumed(): void
    {
        $platform = new SQLitePlatform();
        $stream = fopen('php://memory', 'r+');
        self::assertIsResource($stream);
        fwrite($stream, "head\0binary tail");
        fseek($stream, 4);

        $ciphertext = Type::getType('encrypted_blob')->convertToDatabaseValue($stream, $platform);

        self::assertSame(4, ftell($stream));
        self::assertSame("\0binary tail", $this->encryptor->decrypt($ciphertext, 'type:blob'));
    }

    public function testBooleansAreStoredAsOneOrZero(): void
    {
        $platform = new SQLitePlatform();
        $type = Type::getType('encrypted_boolean');

        self::assertSame('0', $this->encryptor->decrypt($type->convertToDatabaseValue(false, $platform), 'type:boolean'));
        self::assertFalse($type->convertToPHPValue($type->convertToDatabaseValue(false, $platform), $platform));
    }

    /** A simple_array converts an SQL NULL to an empty array, and an empty array to SQL NULL. */
    public function testSqlNullIsWrittenForNullAndReadByTheParent(): void
    {
        $platform = new SQLitePlatform();
        $type = Type::getType('encrypted_simple_array');

        self::assertNull($type->convertToDatabaseValue(null, $platform));
        self::assertSame([], $type->convertToPHPValue(null, $platform));
        self::assertNull($type->convertToDatabaseValue([], $platform));
    }

    public function testPlaintextIsHandedToTheParentOnlyWhileAllowed(): void
    {
        $platform = new SQLitePlatform();
        $type = Type::getType('encrypted_integer');
        self::assertSame(42, $type->convertToPHPValue('42', $platform));

        $this->encryptor->setPlaintextAllowed(false);
        $this->expectException(EncryptException::class);
        $this->expectExceptionMessage('plaintext is refused');
        $type->convertToPHPValue('42', $platform);
    }

    public function testConfiguredTypesUseTheirKeyAndContext(): void
    {
        $named = new StaticKeyProvider(self::TEST_KEY, 'unit', ['financial' => 'k1m7c9QkTrZpN5u3l2l9Rr0b1JmM2y7zq0x8u6w4v2s=']);
        $this->encryptor->setKeyProvider($named);
        EncryptedType::register(new EncryptorRegistry($this->encryptor, ['financial' => 'financial']), [
            'unit_iban' => ['type' => 'string', 'key' => 'financial', 'context' => 'user.iban'],
            'unit_note' => ['type' => 'string', 'key' => null, 'context' => null],
        ]);
        $platform = new SQLitePlatform();

        $iban = CiphertextEnvelope::decodeValue((string) Type::getType('unit_iban')->convertToDatabaseValue('NL91ABNA0417164300', $platform));
        self::assertSame(['financial', 'user.iban'], [$iban?->keyId, $iban?->associatedData]);
        $note = CiphertextEnvelope::decodeValue((string) Type::getType('unit_note')->convertToDatabaseValue('note', $platform));
        self::assertSame(['unit', 'type:unit_note'], [$note?->keyId, $note?->associatedData]);
    }

    /** @return iterable<string, array{string}> */
    public static function clashingNames(): iterable
    {
        yield 'built-in type' => ['string'];
        yield 'encrypted built-in type' => ['encrypted_integer'];
    }

    #[DataProvider('clashingNames')]
    public function testConfiguredNamesMayNotClashWithExistingTypes(string $name): void
    {
        $this->expectException(EncryptException::class);
        $this->expectExceptionMessage(sprintf('The encrypted type "%s" is named like an existing Doctrine type', $name));
        EncryptedType::register(new EncryptorRegistry($this->encryptor), [$name => ['type' => 'string', 'key' => null, 'context' => null]]);
    }

    public function testATypeTheApplicationDeclaredUnderAnEncryptedNameIsKept(): void
    {
        $registry = Type::getTypeRegistry();
        $original = $registry->get('encrypted_guid');
        $registry->override('encrypted_guid', new GuidType());

        try {
            EncryptedType::register(new EncryptorRegistry($this->encryptor), []);
            self::assertInstanceOf(GuidType::class, Type::getType('encrypted_guid'));
        } finally {
            $registry->override('encrypted_guid', $original);
        }
    }
}
