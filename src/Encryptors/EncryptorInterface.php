<?php

declare(strict_types=1);

namespace Kyzegs\DoctrineEncryptionBundle\Encryptors;

/**
 * Encryptor interface for encryptors.
 */
interface EncryptorInterface
{
    /** @deprecated Encryption keys should be supplied through KeyProviderInterface. */
    public function setSecretKey(#[\SensitiveParameter] string $key): void;

    /**
     * Must accept data and return encrypted data.
     *
     * @param string|null $data Unencrypted string
     *
     * @return string|null Encrypted string
     */
    public function encrypt(#[\SensitiveParameter] ?string $data, ?string $columnName = null): ?string;

    /**
     * Must accept data and return decrypted data.
     *
     * @param string $data Encrypted string
     *
     * @return string Unencrypted string
     */
    public function decrypt(?string $data, ?string $columnName = null): ?string;
}
