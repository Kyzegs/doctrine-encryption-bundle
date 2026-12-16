<?php

declare(strict_types=1);

namespace Kyzegs\DoctrineEncryptionBundle\Encryptors;

use Kyzegs\DoctrineEncryptionBundle\Exception\EncryptException;

/** Hands out the encryptor for a key configured under "keys", by name. */
final class EncryptorRegistry
{
    /** @var array<string, EncryptorInterface> */
    private array $encryptors = [];

    /** @param array<string, string> $keyIds key IDs indexed by key name */
    public function __construct(
        private readonly EncryptorInterface $encryptor,
        private readonly array $keyIds = [],
    ) {
    }

    public function get(?string $keyName = null): EncryptorInterface
    {
        if (null === $keyName) {
            return $this->encryptor;
        }

        if (!isset($this->keyIds[$keyName])) {
            throw new EncryptException(sprintf('No encryption key is named "%s". Configured names: %s.', $keyName, [] === $this->keyIds ? 'none' : '"'.implode('", "', array_keys($this->keyIds)).'"'));
        }

        if (!method_exists($this->encryptor, 'withKeyId')) {
            throw new EncryptException(sprintf('The encryptor %s cannot encrypt with the named key "%s": it has no withKeyId() method.', get_debug_type($this->encryptor), $keyName));
        }

        $encryptor = $this->encryptors[$keyName] ??= $this->encryptor->withKeyId($this->keyIds[$keyName]);
        if (!$encryptor instanceof EncryptorInterface) {
            throw new EncryptException(sprintf('%s::withKeyId() must return an encryptor.', get_debug_type($this->encryptor)));
        }

        return $encryptor;
    }
}
