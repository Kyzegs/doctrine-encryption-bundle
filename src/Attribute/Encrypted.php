<?php

declare(strict_types=1);

namespace Kyzegs\DoctrineEncryptionBundle\Attribute;

#[\Attribute(\Attribute::TARGET_PROPERTY)]
class Encrypted
{
    public const FORMAT_SCALAR = 'scalar';
    public const FORMAT_JSON = 'json';

    /** A ciphertext reads only from a field of this name, in any table. */
    public const BIND_FIELD = 'field';
    /** A ciphertext reads only from this field of the table holding its column. */
    public const BIND_TABLE = 'table';
    /** A ciphertext reads only from this field of the row it was written to, which needs an identifier known before the INSERT. */
    public const BIND_ROW = 'row';

    public const BINDINGS = [self::BIND_FIELD, self::BIND_TABLE, self::BIND_ROW];

    public readonly string $format;

    /**
     * @param string|null $key  the name of a key under "keys" to encrypt with, instead of the current key
     * @param string      $bind what a ciphertext is bound to, one of the BIND_* constants
     */
    public function __construct(
        string $format = self::FORMAT_SCALAR,
        public readonly ?string $key = null,
        public readonly string $bind = self::BIND_FIELD,
    ) {
        if (!in_array($format, [self::FORMAT_SCALAR, self::FORMAT_JSON], true)) {
            throw new \InvalidArgumentException(sprintf('Unsupported encrypted field format "%s".', $format));
        }

        if ('' === $key) {
            throw new \InvalidArgumentException('An encrypted field key name cannot be empty.');
        }

        if (!in_array($bind, self::BINDINGS, true)) {
            throw new \InvalidArgumentException(sprintf('Unsupported encrypted field binding "%s". Use one of "%s".', $bind, implode('", "', self::BINDINGS)));
        }

        $this->format = $format;
    }
}
