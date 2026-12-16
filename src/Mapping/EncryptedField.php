<?php

declare(strict_types=1);

namespace Kyzegs\DoctrineEncryptionBundle\Mapping;

use Kyzegs\DoctrineEncryptionBundle\Attribute\Encrypted;
use Kyzegs\DoctrineEncryptionBundle\Exception\EncryptException;

final readonly class EncryptedField
{
    /**
     * @param \Closure(object): mixed       $reader
     * @param \Closure(object, mixed): void $writer
     * @param string|null                   $key            the name of the key under "keys" to encrypt with
     * @param string|null                   $associatedData what a ciphertext is bound to, without the row
     * @param bool                          $rowBound       whether a ciphertext is bound to its row as well
     */
    public function __construct(
        private \Closure $reader,
        private \Closure $writer,
        private string $format = Encrypted::FORMAT_SCALAR,
        private ?string $key = null,
        private ?string $associatedData = null,
        private bool $rowBound = false,
    ) {
    }

    public function getValue(object $entity): mixed
    {
        return ($this->reader)($entity);
    }

    public function setValue(object $entity, mixed $value): void
    {
        ($this->writer)($entity, $value);
    }

    public function getFormat(): string
    {
        return $this->format;
    }

    public function getKey(): ?string
    {
        return $this->key;
    }

    public function isRowBound(): bool
    {
        return $this->rowBound;
    }

    /**
     * The associated data a value of this field is encrypted with, or null when none was mapped, which callers
     * read as the field name.
     *
     * @param string|null $rowId the row identifier from RowIdentifier, required when the field is bound to its row
     */
    public function getAssociatedData(?string $rowId = null): ?string
    {
        if (!$this->rowBound) {
            return $this->associatedData;
        }

        if (null === $rowId) {
            throw new EncryptException(sprintf('Encrypted field "%s" is bound to its row, whose identifier is not known yet.', $this->associatedData));
        }

        return $this->associatedData.'#'.$rowId;
    }
}
