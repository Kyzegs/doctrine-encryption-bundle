<?php

declare(strict_types=1);

namespace Kyzegs\DoctrineEncryptionBundle\Tests\Unit\Encryptors;

use Kyzegs\DoctrineEncryptionBundle\Encryptors\AesCbcEncryptor;
use Kyzegs\DoctrineEncryptionBundle\Encryptors\AesGcmEncryptor;
use Kyzegs\DoctrineEncryptionBundle\Exception\EncryptException;
use Kyzegs\DoctrineEncryptionBundle\Key\StaticKeyProvider;
use PHPUnit\Framework\Attributes\DataProvider;
use Symfony\Component\EventDispatcher\EventDispatcher;

/**
 * @author David Dadon <david.dadon@neftys.fr>
 */
class AesGcmEncryptorTest extends \PHPUnit\Framework\TestCase
{
    private const TEST_KEY = 'YBmNcBGfrZoayB+V254wdYa/abvxSUWJsjCtlMc1tRI=';

    public function testEncryptNullReturnsNull(): void
    {
        // Given
        $encryptor = new AesGcmEncryptor(new EventDispatcher());
        $encryptor->setSecretKey(self::TEST_KEY);
        $encryptor->setDefaultAssociatedData(null);

        // When
        $result = $encryptor->encrypt(null);

        // Then
        $this->assertTrue(null === $result);
    }

    public function testPlaintextEndingInTheSuffixIsStillEncrypted(): void
    {
        // Given
        $encryptor = new AesGcmEncryptor(new EventDispatcher());
        $encryptor->setSecretKey(self::TEST_KEY);
        $encryptor->setDefaultAssociatedData(null);

        // When
        $result = $encryptor->encrypt('<ENC>');

        // Then
        $this->assertIsString($result);
        $this->assertStringStartsWith('SSEB1:gcm:', $result);
        $this->assertSame('<ENC>', $encryptor->decrypt($result));
    }

    public function testUserSuppliedTextEndingInTheSuffixIsNotStoredInTheClear(): void
    {
        // Given
        $encryptor = new AesGcmEncryptor(new EventDispatcher());
        $encryptor->setSecretKey(self::TEST_KEY);
        $value = 'harmless note <ENC>';

        // When
        $result = $encryptor->encrypt($value, 'note');

        // Then
        $this->assertIsString($result);
        $this->assertStringNotContainsString('harmless note', $result);
        $this->assertSame($value, $encryptor->decrypt($result, 'note'));
    }

    public function testCiphertextSubmittedAsPlaintextIsEncryptedAgain(): void
    {
        // Given
        $encryptor = new AesGcmEncryptor(new EventDispatcher());
        $encryptor->setSecretKey(self::TEST_KEY);
        $leaked = $encryptor->encrypt('123-45-6789', 'ssn');
        $this->assertIsString($leaked);

        // When
        $result = $encryptor->encrypt($leaked, 'ssn');

        // Then
        $this->assertIsString($result);
        $this->assertNotSame($leaked, $result);
        $this->assertSame($leaked, $encryptor->decrypt($result, 'ssn'));
    }

    public function testLegacyCiphertextSubmittedAsPlaintextIsEncryptedAgain(): void
    {
        // Given
        $encryptor = new AesGcmEncryptor(new EventDispatcher());
        $encryptor->setSecretKey(self::TEST_KEY);
        $leaked = 'g5wofClWz/wG44umXsUw+wAHQiqhTmo0eGIcODXvV6bjU3xDR8paa7wzu8EoJh0xGOJPD+Ue<ENC>';

        // When
        $result = $encryptor->encrypt($leaked);

        // Then
        $this->assertIsString($result);
        $this->assertStringStartsWith('SSEB1:gcm:', $result);
        $this->assertSame($leaked, $encryptor->decrypt($result));
    }

    public function testEmptyStringSurvivesARoundTrip(): void
    {
        // Given
        $encryptor = new AesGcmEncryptor(new EventDispatcher());
        $encryptor->setSecretKey(self::TEST_KEY);

        // When
        $ciphertext = $encryptor->encrypt('', 'note');

        // Then
        $this->assertIsString($ciphertext);
        $this->assertSame('', $encryptor->decrypt($ciphertext, 'note'));
    }

    public function testCiphertextCannotBeReadFromAnotherColumn(): void
    {
        // Given
        $encryptor = new AesGcmEncryptor(new EventDispatcher());
        $encryptor->setSecretKey(self::TEST_KEY);
        $ciphertext = $encryptor->encrypt('123-45-6789', 'ssn');
        $this->assertIsString($ciphertext);

        // Then
        $this->expectException(EncryptException::class);
        $encryptor->decrypt($ciphertext, 'nickname');
    }

    public function testEncryptAndDecryptReturnsOriginalValue(): void
    {
        // Given
        $encryptor = new AesGcmEncryptor(new EventDispatcher());
        $encryptor->setSecretKey(self::TEST_KEY);
        $encryptor->setDefaultAssociatedData(null);
        $value = 'Honey, where are my pants?';

        // When
        $encryptedValue = $encryptor->encrypt($value);

        // Then
        $this->assertTrue($encryptedValue !== $value);

        // When
        $decrypted = $encryptor->decrypt($encryptedValue);

        // Then
        $this->assertTrue($decrypted === $value);
    }

    /**
     * @throws \Exception
     */
    public function testDecryptNullReturnsNull(): void
    {
        // Given
        $encryptor = new AesGcmEncryptor(new EventDispatcher());
        $encryptor->setSecretKey(self::TEST_KEY);
        $encryptor->setDefaultAssociatedData(null);

        // When
        $result = $encryptor->decrypt(null);

        // Then
        $this->assertTrue(null === $result);
    }

    public function testDecryptWithoutSuffixReturnsOrignialValue(): void
    {
        // Given
        $encryptor = new AesGcmEncryptor(new EventDispatcher());
        $encryptor->setSecretKey(self::TEST_KEY);
        $encryptor->setDefaultAssociatedData(null);

        // When
        $result = $encryptor->decrypt('Test value <ENC');

        // Then
        $this->assertTrue('Test value <ENC' === $result);
    }

    public function testDecryptReturnsExpectedValue(): void
    {
        // Given
        $encryptor = new AesGcmEncryptor(new EventDispatcher());
        $encryptor->setSecretKey(self::TEST_KEY);
        $encryptor->setDefaultAssociatedData(null);

        // When
        $decrypted = $encryptor->decrypt('g5wofClWz/wG44umXsUw+wAHQiqhTmo0eGIcODXvV6bjU3xDR8paa7wzu8EoJh0xGOJPD+Ue<ENC>');

        // Then
        $this->assertTrue('Honey, where are my pants?' === $decrypted);
    }

    public function testEncryptWithColumnName(): void
    {
        // Given
        $encryptor = new AesGcmEncryptor(new EventDispatcher());
        $encryptor->setSecretKey(self::TEST_KEY);
        $value = 'Honey, where are my pants?';

        // When
        $encryptedValue = $encryptor->encrypt($value, 'columnName');

        // Then
        $this->assertFalse($encryptedValue === $value);

        // When
        $decrypted = $encryptor->decrypt($encryptedValue, 'columnName');

        // Then
        $this->assertTrue($decrypted === $value);
    }

    public function testEncryptWithDefaultAssociatedData(): void
    {
        // Given
        $encryptor = new AesGcmEncryptor(new EventDispatcher());
        $encryptor->setSecretKey(self::TEST_KEY);
        $encryptor->setDefaultAssociatedData('DefaultAssociatedData');
        $value = 'Honey, where are my pants?';

        // When
        $encryptedValue = $encryptor->encrypt($value);

        // Then
        $this->assertFalse($encryptedValue === $value);

        // When
        $decrypted = $encryptor->decrypt($encryptedValue);

        // Then
        $this->assertTrue($decrypted === $value);
    }

    public function testNewCiphertextIsVersionedAndCarriesItsAssociatedData(): void
    {
        $encryptor = new AesGcmEncryptor(new EventDispatcher());
        $encryptor->setKeyProvider(new StaticKeyProvider(self::TEST_KEY, 'primary'));

        $ciphertext = $encryptor->encrypt('secret', 'oldPropertyName');

        $this->assertIsString($ciphertext);
        $this->assertStringStartsWith('SSEB1:gcm:primary:', $ciphertext);
        $this->assertSame('secret', $encryptor->decrypt($ciphertext, 'oldPropertyName'));
    }

    public function testRenamedFieldStaysReadableWhileVerificationIsRelaxed(): void
    {
        $encryptor = new AesGcmEncryptor(new EventDispatcher());
        $encryptor->setKeyProvider(new StaticKeyProvider(self::TEST_KEY, 'primary'));

        $ciphertext = $encryptor->encrypt('secret', 'oldPropertyName');
        $this->assertIsString($ciphertext);

        $encryptor->setAssociatedDataVerified(false);
        $this->assertSame('secret', $encryptor->decrypt($ciphertext, 'renamedProperty'));
    }

    public function testRetiredKeyCanDecryptBeforeRotation(): void
    {
        $oldEncryptor = new AesGcmEncryptor(new EventDispatcher());
        $oldEncryptor->setKeyProvider(new StaticKeyProvider(self::TEST_KEY, '2025'));
        $ciphertext = $oldEncryptor->encrypt('rotate me', 'secret');

        $newKey = base64_encode(str_repeat('B', 32));
        $newEncryptor = new AesGcmEncryptor(new EventDispatcher());
        $newEncryptor->setKeyProvider(new StaticKeyProvider($newKey, '2026', ['2025' => self::TEST_KEY]));

        $this->assertSame('rotate me', $newEncryptor->decrypt($ciphertext, 'secret'));
        $newCiphertext = $newEncryptor->encrypt('rotate me', 'secret');
        $this->assertIsString($newCiphertext);
        $this->assertStringStartsWith('SSEB1:gcm:2026:', $newCiphertext);
    }

    public function testTamperedCiphertextFailsAuthentication(): void
    {
        $encryptor = new AesGcmEncryptor(new EventDispatcher());
        $encryptor->setSecretKey(self::TEST_KEY);
        $ciphertext = $encryptor->encrypt('secret', 'field');
        $this->assertIsString($ciphertext);
        $payloadSeparator = strrpos($ciphertext, ':');
        $this->assertNotFalse($payloadSeparator);
        $payloadStart = $payloadSeparator + 1;
        $ciphertext[$payloadStart] = 'A' === $ciphertext[$payloadStart] ? 'B' : 'A';

        $this->expectException(EncryptException::class);
        $encryptor->decrypt($ciphertext, 'field');
    }

    public function testLegacyCbcCiphertextIsRefusedByDefault(): void
    {
        $encryptor = new AesGcmEncryptor(new EventDispatcher());
        $encryptor->setSecretKey(self::TEST_KEY);

        $this->expectException(EncryptException::class);
        $encryptor->decrypt('5hhCphjZSgXvZgAu9t3O99fnFsdDgHr67QR7lf8NVZdgHTH8Dj/gsfQ+AI2agJOc<ENC>');
    }

    public function testLegacyCbcCiphertextIsReadableWhenExplicitlyAllowed(): void
    {
        $encryptor = new AesGcmEncryptor(new EventDispatcher());
        $encryptor->setSecretKey(self::TEST_KEY);
        $encryptor->setLegacyCbcAllowed(true);

        $this->assertSame(
            'Honey, where are my pants?',
            $encryptor->decrypt('5hhCphjZSgXvZgAu9t3O99fnFsdDgHr67QR7lf8NVZdgHTH8Dj/gsfQ+AI2agJOc<ENC>'),
        );
    }

    public function testCbcEnvelopeCannotDowngradeTheGcmEncryptor(): void
    {
        $keyProvider = new StaticKeyProvider(self::TEST_KEY, 'primary');
        $cbcEncryptor = new AesCbcEncryptor(new EventDispatcher());
        $cbcEncryptor->setKeyProvider($keyProvider);
        $cbcCiphertext = $cbcEncryptor->encrypt('downgraded', 'note');
        $this->assertIsString($cbcCiphertext);

        $encryptor = new AesGcmEncryptor(new EventDispatcher());
        $encryptor->setKeyProvider($keyProvider);

        $this->expectException(EncryptException::class);
        $encryptor->decrypt($cbcCiphertext, 'note');
    }

    /** @return iterable<string, array{string}> */
    public static function plaintextValues(): iterable
    {
        yield 'plain text' => ['plain text'];
        yield 'empty string' => [''];
        yield 'bare suffix' => ['<ENC>'];
        yield 'text ending in the suffix' => ['not base64!<ENC>'];
    }

    #[DataProvider('plaintextValues')]
    public function testStrictModeRefusesPlaintext(string $value): void
    {
        $encryptor = $this->encryptor();
        $encryptor->setPlaintextAllowed(false);

        $this->expectException(EncryptException::class);
        $this->expectExceptionMessage('plaintext is refused');
        $encryptor->decrypt($value, 'note');
    }

    public function testStrictModeStillReadsCiphertextAndNull(): void
    {
        $encryptor = $this->encryptor();
        $encryptor->setPlaintextAllowed(false);
        $ciphertext = $encryptor->encrypt('', 'note');
        $this->assertIsString($ciphertext);

        $this->assertSame('', $encryptor->decrypt($ciphertext, 'note'));
        $this->assertNull($encryptor->decrypt(null, 'note'));
        $this->assertSame(
            'Honey, where are my pants?',
            $encryptor->decrypt('g5wofClWz/wG44umXsUw+wAHQiqhTmo0eGIcODXvV6bjU3xDR8paa7wzu8EoJh0xGOJPD+Ue<ENC>'),
        );
    }

    public function testDerivedValueKeysWriteTheNewAlgorithmAndEitherSettingReadsBoth(): void
    {
        $derived = $this->encryptor();
        $derived->setValueKeysDerived(true);
        $plain = $this->encryptor();

        $derivedCiphertext = $derived->encrypt('secret', 'note');
        $plainCiphertext = $plain->encrypt('secret', 'note');
        $this->assertIsString($derivedCiphertext);
        $this->assertIsString($plainCiphertext);

        $this->assertStringStartsWith('SSEB1:gcm-hkdf:primary:', $derivedCiphertext);
        $this->assertStringStartsWith('SSEB1:gcm:primary:', $plainCiphertext);
        $this->assertSame('secret', $derived->decrypt($derivedCiphertext, 'note'));
        $this->assertSame('secret', $plain->decrypt($derivedCiphertext, 'note'));
        $this->assertSame('secret', $derived->decrypt($plainCiphertext, 'note'));
    }

    public function testDerivedValueKeyFormatIsStable(): void
    {
        $key = base64_decode(self::TEST_KEY, true);
        $salt = str_repeat("\x01", 32);
        $iv = str_repeat("\x02", 12);
        $header = 'SSEB1:gcm-hkdf:primary:bm90ZQ';
        $tag = '';
        $ciphertext = openssl_encrypt('secret', 'aes-256-gcm', hash_hkdf('sha256', $key, 32, 'kyzegs/doctrine-encryption/value/v1', $salt), \OPENSSL_RAW_DATA, $iv, $tag, $header, 16);
        $this->assertIsString($ciphertext);
        $payload = rtrim(strtr(base64_encode($salt.$iv.$tag.$ciphertext), '+/', '-_'), '=');

        $this->assertSame('secret', $this->encryptor()->decrypt($header.':'.$payload.'<ENC>', 'note'));
    }

    /** @return iterable<string, array{string, string}> */
    public static function derivedHeaderTampering(): iterable
    {
        yield 'algorithm' => [':gcm-hkdf:', ':gcm:'];
        yield 'key ID' => [':primary:', ':alias:'];
        yield 'associated data' => [':bm90ZQ:', ':b3RoZXI:'];
    }

    #[DataProvider('derivedHeaderTampering')]
    public function testDerivedCiphertextAuthenticatesItsWholeHeader(string $search, string $replace): void
    {
        // The alias holds the same key material, so only the authenticated header can tell the two apart.
        $encryptor = new AesGcmEncryptor(new EventDispatcher());
        $encryptor->setKeyProvider(new StaticKeyProvider(self::TEST_KEY, 'primary', ['alias' => self::TEST_KEY]));
        $encryptor->setValueKeysDerived(true);
        $encryptor->setAssociatedDataVerified(false);
        $ciphertext = $encryptor->encrypt('secret', 'note');
        $this->assertIsString($ciphertext);
        $this->assertStringContainsString($search, $ciphertext);

        $this->expectException(EncryptException::class);
        $encryptor->decrypt(str_replace($search, $replace, $ciphertext), 'note');
    }

    public function testDerivedCiphertextCannotBeReadFromAnotherColumn(): void
    {
        $encryptor = $this->encryptor();
        $encryptor->setValueKeysDerived(true);
        $ciphertext = $encryptor->encrypt('secret', 'ssn');
        $this->assertIsString($ciphertext);

        $this->expectException(EncryptException::class);
        $this->expectExceptionMessage('is bound to "ssn"');
        $encryptor->decrypt($ciphertext, 'nickname');
    }

    public function testNamedKeyEncryptsUnderItsOwnIdAndAnyInstanceDecrypts(): void
    {
        $medicalKey = base64_encode(str_repeat('M', 32));
        $encryptor = new AesGcmEncryptor(new EventDispatcher());
        $encryptor->setKeyProvider(new StaticKeyProvider(self::TEST_KEY, 'primary', ['medical-2026' => $medicalKey]));
        $medical = $encryptor->withKeyId('medical-2026');

        $ciphertext = $medical->encrypt('diagnosis', 'notes');
        $this->assertIsString($ciphertext);
        $this->assertStringStartsWith('SSEB1:gcm:medical-2026:', $ciphertext);
        $this->assertSame('diagnosis', $encryptor->decrypt($ciphertext, 'notes'));
        $this->assertStringStartsWith('SSEB1:gcm:primary:', (string) $encryptor->encrypt('other', 'notes'));

        $onlyMedical = new AesGcmEncryptor(new EventDispatcher());
        $onlyMedical->setKeyProvider(new StaticKeyProvider($medicalKey, 'medical-2026'));
        $this->assertSame('diagnosis', $onlyMedical->decrypt($ciphertext, 'notes'));
    }

    public function testNamedKeyNeedsAKeyProvider(): void
    {
        $encryptor = new AesGcmEncryptor(new EventDispatcher());
        $encryptor->setSecretKey(self::TEST_KEY);

        $this->expectException(EncryptException::class);
        $this->expectExceptionMessage('key ID "medical"');
        $encryptor->withKeyId('medical')->encrypt('diagnosis');
    }

    public function testIsCurrentComparesAlgorithmKeyIdAndAssociatedDataWithoutDecrypting(): void
    {
        $encryptor = new AesGcmEncryptor(new EventDispatcher());
        $encryptor->setKeyProvider(new StaticKeyProvider(self::TEST_KEY, 'primary', ['2025' => base64_encode(str_repeat('B', 32))]));
        $ciphertext = $encryptor->encrypt('secret', 'note');
        $this->assertIsString($ciphertext);

        $this->assertTrue($encryptor->isCurrent($ciphertext, 'note'));
        $this->assertFalse($encryptor->isCurrent($ciphertext, 'other'));
        $this->assertFalse($encryptor->isCurrent($ciphertext, null));
        $this->assertFalse($encryptor->withKeyId('2025')->isCurrent($ciphertext, 'note'));
        $this->assertFalse($encryptor->isCurrent('g5wofClWz/wG44umXsUw+wAHQiqhTmo0eGIcODXvV6bjU3xDR8paa7wzu8EoJh0xGOJPD+Ue<ENC>', 'note'));
        $this->assertFalse($encryptor->isCurrent('plain text', 'note'));
        $this->assertFalse($encryptor->isCurrent('SSEB1:broken<ENC>', 'note'));
        // A forged payload is never decrypted, only the header is compared.
        $this->assertTrue($encryptor->isCurrent('SSEB1:gcm:primary:bm90ZQ:AAAA<ENC>', 'note'));

        $encryptor->setValueKeysDerived(true);
        $this->assertFalse($encryptor->isCurrent($ciphertext, 'note'));
        $derived = $encryptor->encrypt('secret', null);
        $this->assertIsString($derived);
        $this->assertTrue($encryptor->isCurrent($derived, null));
    }

    private function encryptor(): AesGcmEncryptor
    {
        $encryptor = new AesGcmEncryptor(new EventDispatcher());
        $encryptor->setKeyProvider(new StaticKeyProvider(self::TEST_KEY, 'primary'));

        return $encryptor;
    }
}
