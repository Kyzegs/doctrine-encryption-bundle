<?php

declare(strict_types=1);
/**
 * Created by PhpStorm.
 * User: mark
 * Date: 20/06/19
 * Time: 22:55.
 */

namespace Kyzegs\DoctrineEncryptionBundle\Tests\Unit\Encryptors;

use Kyzegs\DoctrineEncryptionBundle\Encryptors\AesCbcEncryptor;
use Symfony\Component\EventDispatcher\EventDispatcher;

class AesCbcEncryptorTest extends \PHPUnit\Framework\TestCase
{
    private const TEST_KEY = 'YBmNcBGfrZoayB+V254wdYa/abvxSUWJsjCtlMc1tRI=';

    /**
     * @throws \Exception
     */
    public function testEncrypt(): void
    {
        $encryptor = new AesCbcEncryptor(new EventDispatcher());
        $encryptor->setSecretKey(self::TEST_KEY);

        // Assert that empty value returns an empty value.
        $result = $encryptor->encrypt(null);
        $this->assertTrue(null === $result);

        // Assert that plaintext which merely ends with the suffix is still encrypted.
        $result = $encryptor->encrypt('<ENC>');
        $this->assertIsString($result);
        $this->assertStringStartsWith('SSEB1:cbc:', $result);
        $this->assertTrue('<ENC>' === $encryptor->decrypt($result));

        // Assert that ciphertext submitted as plaintext is encrypted again rather than stored verbatim.
        $leaked = $encryptor->encrypt('leaked');
        $this->assertIsString($leaked);
        $result = $encryptor->encrypt($leaked);
        $this->assertNotSame($leaked, $result);
        $this->assertSame($leaked, $encryptor->decrypt($result));

        // Assert that an encrypted then decrypted value returns the original value;
        $value = 'Honey, where are my pants?';
        $encryptedValue = $encryptor->encrypt($value);
        $decrypted = $encryptor->decrypt($encryptedValue);
        $this->assertTrue($value === $decrypted);
    }

    /**
     * @throws \Exception
     */
    public function testDecrypt(): void
    {
        $encryptor = new AesCbcEncryptor(new EventDispatcher());
        $encryptor->setSecretKey(self::TEST_KEY);

        // Assert that empty value returns an empty value.
        $result = $encryptor->decrypt(null);
        $this->assertTrue(null === $result);

        // Assert that string without "<ENC>" returns an same string;
        $result = $encryptor->decrypt('Test value <ENC');
        $this->assertTrue('Test value <ENC' === $result);

        // Assert that an encrypted value returns the expected decrypted value;
        $decrypted = $encryptor->decrypt('5hhCphjZSgXvZgAu9t3O99fnFsdDgHr67QR7lf8NVZdgHTH8Dj/gsfQ+AI2agJOc<ENC>');
        $this->assertTrue('Honey, where are my pants?' === $decrypted);
    }
}
