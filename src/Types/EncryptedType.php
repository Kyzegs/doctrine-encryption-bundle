<?php

declare(strict_types=1);

namespace Kyzegs\DoctrineEncryptionBundle\Types;

use Doctrine\DBAL\Platforms\AbstractPlatform;
use Doctrine\DBAL\Types\Type;
use Doctrine\DBAL\Types\Types;
use Kyzegs\DoctrineEncryptionBundle\Encryptors\EncryptorInterface;
use Kyzegs\DoctrineEncryptionBundle\Encryptors\EncryptorRegistry;
use Kyzegs\DoctrineEncryptionBundle\Exception\EncryptException;

/**
 * Encrypts a column of any other Doctrine type, its parent: a value is converted by the parent first and encrypted
 * as text, and decrypted before the parent converts it back.
 *
 * A DBAL type never sees the table or row, so the associated data binds a value to its type, or to a configured
 * context, instead.
 */
final class EncryptedType extends Type
{
    public const PREFIX = 'encrypted_';

    /** Handed over during boot, as for EncryptedTextType, since Doctrine builds types outside the container. */
    private static ?EncryptorRegistry $encryptors = null;

    private string $name;

    /** The name of the parent type, resolved on use so a type registered or overridden later is the one used. */
    private string $parent;

    private ?string $key = null;

    private string $associatedData;

    public static function create(string $name, string $parent, ?string $key, string $associatedData): self
    {
        // DBAL 3 declares the constructor final.
        $type = new self();
        $type->name = $name;
        $type->parent = $parent;
        $type->key = $key;
        $type->associatedData = $associatedData;

        return $type;
    }

    /** The name of the key under "keys" to encrypt with, or null for the default key. */
    public function getKey(): ?string
    {
        return $this->key;
    }

    public function getAssociatedData(): string
    {
        return $this->associatedData;
    }

    /**
     * Registers "encrypted_<type>" for every built-in type, and the configured types, replacing those of an earlier
     * boot but not a type the application declared under that name itself.
     *
     * @param array<string, array{type: string, key: ?string, context: ?string}> $configured indexed by type name
     */
    public static function register(EncryptorRegistry $encryptors, array $configured): void
    {
        self::$encryptors = $encryptors;
        $registry = Type::getTypeRegistry();

        $types = [];
        foreach ((new \ReflectionClass(Types::class))->getConstants() as $parent) {
            // encrypted_text predates this type and writes values without associated data.
            if (is_string($parent) && EncryptedTextType::NAME !== self::PREFIX.$parent) {
                $types[self::PREFIX.$parent] = self::create(self::PREFIX.$parent, $parent, null, 'type:'.$parent);
            }
        }

        foreach ($configured as $name => $type) {
            if (isset($types[$name]) || ($registry->has($name) && !$registry->get($name) instanceof self)) {
                throw new EncryptException(sprintf('The encrypted type "%s" is named like an existing Doctrine type. Choose another name under "doctrine_encryption.types".', $name));
            }
            $types[$name] = self::create($name, $type['type'], $type['key'], $type['context'] ?? 'type:'.$name);
        }

        foreach ($types as $name => $type) {
            if (!$registry->has($name)) {
                $registry->register($name, $type);
            } elseif ($registry->get($name) instanceof self) {
                $registry->override($name, $type);
            }
        }
    }

    public static function unsetEncryptors(): void
    {
        self::$encryptors = null;
    }

    /** @param array<string, mixed> $column */
    public function getSQLDeclaration(array $column, AbstractPlatform $platform): string
    {
        // A length declared for the plaintext would truncate the ciphertext, which outgrows it.
        unset($column['length']);

        return $platform->getClobTypeDeclarationSQL($column);
    }

    public function convertToDatabaseValue(#[\SensitiveParameter] mixed $value, AbstractPlatform $platform): ?string
    {
        // A parent may store a null PHP value as something else, which would no longer read as SQL NULL.
        if (null === $value) {
            return null;
        }

        $parent = Type::getType($this->parent);

        try {
            $value = $parent->convertToDatabaseValue($value, $platform);
        } catch (\Throwable $exception) {
            throw $this->conversionFailed($exception, 'to the database');
        }

        $plaintext = $this->toText($value);

        return null === $plaintext ? null : $this->encryptor()->encrypt($plaintext, $this->associatedData);
    }

    public function convertToPHPValue(mixed $value, AbstractPlatform $platform): mixed
    {
        // SQL NULL reads as the parent reads it, so a simple_array stored empty comes back as an empty array.
        $value = $this->toText($value);
        // A value that is not ciphertext comes back as it is, or is refused, as "allow_plaintext" says.
        $plaintext = null === $value ? null : $this->encryptor()->decrypt($value, $this->associatedData);
        $parent = Type::getType($this->parent);

        try {
            return $parent->convertToPHPValue($plaintext, $platform);
        } catch (\Throwable $exception) {
            throw $this->conversionFailed($exception, 'to PHP');
        }
    }

    /** Required by DBAL 3, and harmless on DBAL 4, which resolves types through the registry alone. */
    public function getName(): string
    {
        return $this->name;
    }

    /**
     * DBAL 3 tells the type of an introspected column by its comment, and without one would report the CLOB as a
     * text column on platforms without inline comments, such as PostgreSQL, making every schema diff alter it.
     */
    public function requiresSQLCommentHint(AbstractPlatform $platform): bool
    {
        return true;
    }

    /** The text a value is encrypted as, which reads back alike on every platform. */
    private function toText(#[\SensitiveParameter] mixed $value): ?string
    {
        return match (true) {
            null === $value, is_string($value) => $value,
            is_bool($value) => $value ? '1' : '0',
            is_int($value), $value instanceof \Stringable => (string) $value,
            // A cast rounds to the "precision" setting; var_export() writes as many digits as read back exactly.
            is_float($value) => is_finite($value) ? var_export($value, true) : throw new EncryptException(sprintf('The "%s" type cannot encrypt a float that is not finite.', $this->name)),
            is_resource($value) => $this->read($value),
            default => throw new EncryptException(sprintf('The "%s" type cannot encrypt a value of type %s.', $this->name, get_debug_type($value))),
        };
    }

    /**
     * Reads a stream from where it stands, as binding it would, and leaves it there for the caller.
     *
     * @param resource $stream
     */
    private function read($stream): string
    {
        $position = ftell($stream);
        $contents = stream_get_contents($stream);
        if (false !== $position) {
            fseek($stream, $position);
        }

        return false === $contents ? throw new EncryptException(sprintf('The "%s" type could not read a stream.', $this->name)) : $contents;
    }

    /** DBAL conversion errors quote the value, so the error is replaced rather than chained. */
    private function conversionFailed(\Throwable $exception, string $direction): EncryptException
    {
        return new EncryptException(sprintf('The "%s" type could not convert a value %s: the "%s" type threw %s.', $this->name, $direction, $this->parent, $exception::class));
    }

    private function encryptor(): EncryptorInterface
    {
        if (!self::$encryptors instanceof EncryptorRegistry) {
            throw new EncryptException(sprintf('The "%s" type has no encryptor. It is available once DoctrineEncryptionBundle has booted.', $this->name));
        }

        return self::$encryptors->get($this->key);
    }
}
