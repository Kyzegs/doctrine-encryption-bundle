<?php

declare(strict_types=1);

namespace Kyzegs\DoctrineEncryptionBundle\Command;

/** @internal */
final readonly class DatabaseEncryptedField
{
    /**
     * @param string                     $column         the column name, as printed
     * @param string                     $sqlColumn      the column name, as used in SQL
     * @param \Closure(?string): ?string $associatedData gives the associated data for a row identifier from RowIdentifier,
     *                                                   or null for the encryptor's default
     * @param bool                       $rowBound       whether the associated data needs the row identifier
     * @param string|null                $key            the name of the key under "keys" to encrypt with
     * @param bool                       $typed          whether an EncryptedType encrypts the column
     */
    public function __construct(
        public string $column,
        public string $sqlColumn,
        public string $format,
        public \Closure $associatedData,
        public bool $rowBound = false,
        public ?string $key = null,
        public bool $typed = false,
    ) {
    }

    /** Whether a value written through either field reads through the other. */
    public function isEquivalentTo(self $field): bool
    {
        // Any identifier does, since both fields are given the same one.
        return [$this->sqlColumn, $this->format, $this->key, $this->rowBound, ($this->associatedData)('')]
            === [$field->sqlColumn, $field->format, $field->key, $field->rowBound, ($field->associatedData)('')];
    }
}
