<?php

declare(strict_types=1);

namespace Kyzegs\DoctrineEncryptionBundle\BlindIndex;

use Doctrine\ORM\Mapping\ClassMetadata;
use Doctrine\Persistence\ManagerRegistry;
use Doctrine\Persistence\ObjectManager;
use Kyzegs\DoctrineEncryptionBundle\Exception\EncryptException;
use Kyzegs\DoctrineEncryptionBundle\Hashers\BlindIndexHasherInterface;
use Kyzegs\DoctrineEncryptionBundle\Hashers\HmacBlindIndexHasher;

/**
 * Builds blind-index lookups from the mapping instead of from a normalizer the caller has to remember.
 *
 * Hashing a search term by hand works only while the normalizer passed at the call site stays identical to
 * the one on the attribute; the two drift silently, and the query then returns nothing.
 */
final readonly class BlindIndexQueryHelper
{
    public function __construct(
        private ManagerRegistry $registry,
        private BlindIndexMetadataProvider $metadataProvider,
        private BlindIndexHasherInterface $hasher,
    ) {
    }

    /**
     * Hashes a value the way the named blind-index field is hashed, under the current key.
     *
     * @param class-string $className
     */
    public function hash(string $className, string $blindIndexField, #[\SensitiveParameter] ?string $value): ?string
    {
        return $this->hashes($className, $blindIndexField, $value)[0] ?? null;
    }

    /**
     * Hashes a value under the current key, then under each retired one, for an `IN (:hashes)` condition.
     *
     * Rows keep the hash of the key they were last written under until encrypt:blind-index rebuilds them,
     * so a lookup has to match every key still configured. A null value yields no hash.
     *
     * @param class-string $className
     *
     * @return list<string>
     */
    public function hashes(string $className, string $blindIndexField, #[\SensitiveParameter] ?string $value): array
    {
        $fields = $this->getBlindIndexFields($className);

        if (!isset($fields[$blindIndexField])) {
            throw new EncryptException(sprintf('"%s" is not a blind index on "%s".', $blindIndexField, $className));
        }

        return $this->hashField($fields[$blindIndexField], $value);
    }

    /**
     * Builds findBy()/findOneBy() criteria from the encrypted field a caller actually searches on.
     *
     * A source field carrying several blind indexes yields one criterion each, which narrows the result
     * rather than widening it. While retired keys are configured a criterion is the list of hashes under
     * every key, which findBy() turns into IN (...).
     *
     * @param class-string $className
     *
     * @return array<string, string|non-empty-list<string>|null>
     */
    public function criteria(string $className, string $sourceField, #[\SensitiveParameter] ?string $value): array
    {
        $criteria = [];

        foreach ($this->getBlindIndexFields($className) as $field => $blindIndex) {
            if ($blindIndex->getSourceField() === $sourceField) {
                $hashes = $this->hashField($blindIndex, $value);
                $criteria[$field] = 1 < count($hashes) ? $hashes : $hashes[0] ?? null;
            }
        }

        if ([] === $criteria) {
            throw new EncryptException(sprintf('No blind index on "%s" indexes "%s".', $className, $sourceField));
        }

        return $criteria;
    }

    /**
     * @return list<string>
     */
    private function hashField(BlindIndexField $blindIndex, #[\SensitiveParameter] ?string $value): array
    {
        if ($this->hasher instanceof HmacBlindIndexHasher) {
            return null === $value ? [] : $this->hasher->hashes($value, $blindIndex->getNormalizer(), $blindIndex->getName());
        }

        // Passing the name to a hasher that does not declare it would drop it silently and hash with the shared key.
        if (null !== $blindIndex->getName()) {
            throw new EncryptException(sprintf('The named blind index "%s" needs %s; %s cannot derive its subkey.', $blindIndex->getName(), HmacBlindIndexHasher::class, $this->hasher::class));
        }

        $hash = $this->hasher->hash($value, $blindIndex->getNormalizer());

        return null === $hash ? [] : [$hash];
    }

    /**
     * @param class-string $className
     *
     * @return array<string, BlindIndexField>
     */
    private function getBlindIndexFields(string $className): array
    {
        $manager = $this->registry->getManagerForClass($className);

        if (!$manager instanceof ObjectManager) {
            throw new EncryptException(sprintf('"%s" is not managed by any Doctrine manager.', $className));
        }

        $classMetadata = $manager->getClassMetadata($className);

        if (!$classMetadata instanceof ClassMetadata) {
            throw new EncryptException(sprintf('"%s" is not mapped by the Doctrine ORM.', $className));
        }

        return $this->metadataProvider->getForClassMetadata($classMetadata);
    }
}
