<?php

declare(strict_types=1);

namespace Kyzegs\DoctrineEncryptionBundle\Mapping;

use Doctrine\DBAL\Connection;
use Doctrine\DBAL\Platforms\AbstractPlatform;
use Doctrine\DBAL\Types\Type;
use Doctrine\ORM\Mapping\ClassMetadata;
use Kyzegs\DoctrineEncryptionBundle\Exception\EncryptException;
use Kyzegs\DoctrineEncryptionBundle\Types\ConnectionTypes;

/**
 * Identifies a row for the associated data of a field bound to it.
 *
 * The listener reads the identifier from the entity and encrypt:database from the row, so both go through the
 * database value Doctrine writes for it, which is the only form they share.
 *
 * @internal
 */
final class RowIdentifier
{
    /**
     * @param ClassMetadata<object> $metadata
     *
     * @return string|null null while an identifier is not assigned
     */
    public static function fromEntity(ClassMetadata $metadata, object $entity, Connection $connection): ?string
    {
        $values = $metadata->getIdentifierValues($entity);
        $databaseValues = [];

        foreach ($metadata->getIdentifierFieldNames() as $field) {
            if (!isset($values[$field])) {
                return null;
            }

            $databaseValues[] = self::databaseValue(ConnectionTypes::get($connection, (string) $metadata->getTypeOfField($field)), $values[$field], $connection->getDatabasePlatform());
        }

        return self::encode($databaseValues);
    }

    /** The value Doctrine writes for a PHP value, with a stream read into a string. */
    public static function databaseValue(Type $type, mixed $value, AbstractPlatform $platform): mixed
    {
        $value = $type->convertToDatabaseValue($value, $platform);
        if (!is_resource($value)) {
            return $value;
        }

        // The stream may still be bound to an INSERT, so it is left where it was.
        $position = ftell($value);
        $contents = stream_get_contents($value, -1, 0);
        if (false === $contents || false === $position || 0 !== fseek($value, $position)) {
            throw new EncryptException('Cannot read an identifier stream to bind a value to its row.');
        }

        return $contents;
    }

    /**
     * Encodes every part, so a binary identifier is safe and a composite one unambiguous.
     *
     * @param list<mixed> $databaseValues
     */
    public static function encode(array $databaseValues): string
    {
        return implode(',', array_map(static function (mixed $value): string {
            if (!is_scalar($value)) {
                throw new EncryptException(sprintf('Cannot bind a value to a row identified by a value of type %s.', get_debug_type($value)));
            }

            $value = (string) $value;

            // SQL Server returns GUIDs in upper case.
            if (1 === preg_match('/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i', $value)) {
                $value = strtolower($value);
            }

            return rawurlencode($value);
        }, $databaseValues));
    }
}
