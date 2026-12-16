<?php

declare(strict_types=1);

namespace Kyzegs\DoctrineEncryptionBundle\Attribute;

use Kyzegs\DoctrineEncryptionBundle\Exception\EncryptException;

#[\Attribute(\Attribute::TARGET_PROPERTY)]
class BlindIndex
{
    public const NORMALIZE_NONE = 'none';
    public const NORMALIZE_TRIM = 'trim';
    public const NORMALIZE_LOWERCASE = 'lowercase';
    public const NORMALIZE_UPPERCASE = 'uppercase';
    public const NORMALIZE_EMAIL = 'email';
    public const NORMALIZE_EMAIL_DOMAIN = 'email_domain';

    /**
     * @param string      $normalizer One of the NORMALIZE_* constants, or the class name of a BlindIndexNormalizerInterface
     * @param string|null $name       Hashes under a subkey derived for this name, so the same value does not hash
     *                                alike in two indexes. Changing it, or setting it on an existing index, changes
     *                                every hash: rebuild with encrypt:blind-index.
     */
    public function __construct(
        private readonly string $sourceField,
        private readonly string $normalizer = self::NORMALIZE_NONE,
        private readonly ?string $name = null,
    ) {
        if ('' === $name) {
            throw new EncryptException(sprintf('The blind index name for "%s" cannot be empty.', $sourceField));
        }
    }

    public function getSourceField(): string
    {
        return $this->sourceField;
    }

    public function getNormalizer(): string
    {
        return $this->normalizer;
    }

    public function getName(): ?string
    {
        return $this->name;
    }
}
