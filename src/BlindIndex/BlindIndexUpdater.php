<?php

declare(strict_types=1);

namespace Kyzegs\DoctrineEncryptionBundle\BlindIndex;

use Kyzegs\DoctrineEncryptionBundle\Exception\EncryptException;
use Kyzegs\DoctrineEncryptionBundle\Hashers\BlindIndexHasherInterface;
use Kyzegs\DoctrineEncryptionBundle\Hashers\HmacBlindIndexHasher;

final readonly class BlindIndexUpdater
{
    public function __construct(
        private BlindIndexHasherInterface $blindIndexHasher,
    ) {
    }

    /**
     * Writes each blind index whose hash differs from what its property holds, so a stale or missing hash
     * repairs itself, and a hash written under a retired key moves to the current one.
     *
     * @param array<string, BlindIndexField> $blindIndexFields
     * @param array<string, mixed>|null      $changedFields    Only the indexes of these source fields, when given
     * @param bool                           $fillMissing      Also an index of another source that holds nothing while
     *                                                         its source holds a value. An unchanged source never
     *                                                         replaces a hash, since it may not hold the plaintext,
     *                                                         as in a partial object.
     *
     * @return bool Whether any property was written
     */
    public function update(object $entity, array $blindIndexFields, ?array $changedFields = null, bool $fillMissing = false): bool
    {
        $hasUpdated = false;

        foreach ($blindIndexFields as $blindIndexField) {
            $sourceProperty = $blindIndexField->getSourceProperty();
            $property = $blindIndexField->getProperty();

            if (!$sourceProperty->isInitialized($entity)) {
                continue;
            }

            if (null !== $changedFields && !array_key_exists($blindIndexField->getSourceField(), $changedFields)) {
                $isEmpty = !$property->isInitialized($entity) || null === $property->getValue($entity);
                if (!$fillMissing || !$isEmpty || null === $sourceProperty->getValue($entity)) {
                    continue;
                }
            }

            $hash = $this->hash($entity, $blindIndexField, $sourceProperty->getValue($entity));

            if ($property->isInitialized($entity) && $property->getValue($entity) === $hash) {
                continue;
            }

            // A clear error rather than the TypeError setValue() would raise.
            if (null === $hash && false === $property->getType()?->allowsNull()) {
                throw new EncryptException(sprintf('Blind index field "%s" on "%s" must be nullable, because its source field "%s" is null.', $blindIndexField->getField(), $entity::class, $blindIndexField->getSourceField()));
            }

            $property->setValue($entity, $hash);
            $hasUpdated = true;
        }

        return $hasUpdated;
    }

    private function hash(object $entity, BlindIndexField $blindIndexField, #[\SensitiveParameter] mixed $value): ?string
    {
        $value = match (true) {
            null === $value, is_string($value) => $value,
            is_int($value), $value instanceof \Stringable => (string) $value,
            $value instanceof \BackedEnum => (string) $value->value,
            // A bool or float has no single string form, so its hash would silently miss searches.
            default => throw new EncryptException(sprintf('Cannot create a blind index from a value of type "%s" at %s:%s.', get_debug_type($value), $entity::class, $blindIndexField->getSourceField())),
        };

        $name = $blindIndexField->getName();

        if (null === $name) {
            return $this->blindIndexHasher->hash($value, $blindIndexField->getNormalizer());
        }

        // Passing the name to a hasher that does not declare it would drop it silently and hash with the shared key.
        if (!$this->blindIndexHasher instanceof HmacBlindIndexHasher) {
            throw new EncryptException(sprintf('The named blind index "%s" needs %s; %s cannot derive its subkey.', $name, HmacBlindIndexHasher::class, $this->blindIndexHasher::class));
        }

        return $this->blindIndexHasher->hash($value, $blindIndexField->getNormalizer(), $name);
    }
}
