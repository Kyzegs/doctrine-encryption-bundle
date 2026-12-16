<?php

declare(strict_types=1);

namespace Kyzegs\DoctrineEncryptionBundle\Command;

use Doctrine\DBAL\Types\Type;
use Kyzegs\DoctrineEncryptionBundle\Exception\EncryptException;

/** @internal */
final class EncryptedDatabaseTable
{
    /** @var array<string, DatabaseEncryptedField> */
    private array $fields = [];

    /**
     * @param string              $name        the table name, as printed
     * @param array<string, Type> $identifiers Doctrine types of the identifier columns, indexed by their SQL name
     * @param string              $sqlName     the table name, as used in SQL
     */
    public function __construct(
        public readonly string $name,
        public readonly array $identifiers,
        public readonly string $sqlName,
    ) {
    }

    /**
     * Keyed by column, since entities of one single table hierarchy may map one field name to distinct columns,
     * and one column under distinct field names.
     */
    public function addField(DatabaseEncryptedField $field): void
    {
        $existing = $this->fields[$field->sqlColumn] ?? null;
        if (null !== $existing && !$existing->isEquivalentTo($field)) {
            throw new EncryptException(sprintf('Column "%s.%s" is mapped by more than one encrypted field, with differing format, key or associated data.', $this->name, $field->column));
        }

        $this->fields[$field->sqlColumn] = $field;
    }

    /** @return array<string, DatabaseEncryptedField> indexed by the SQL column name */
    public function fields(): array
    {
        return $this->fields;
    }
}
