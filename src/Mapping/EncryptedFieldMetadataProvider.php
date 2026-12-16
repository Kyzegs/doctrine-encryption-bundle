<?php

declare(strict_types=1);

namespace Kyzegs\DoctrineEncryptionBundle\Mapping;

use Doctrine\DBAL\Types\Type;
use Doctrine\ORM\Mapping\ClassMetadata;
use Doctrine\ORM\Mapping\ClassMetadataFactory;
use Kyzegs\DoctrineEncryptionBundle\Attribute\Encrypted;
use Kyzegs\DoctrineEncryptionBundle\Exception\EncryptException;
use Kyzegs\DoctrineEncryptionBundle\Types\EncryptedType;

final readonly class EncryptedFieldMetadataProvider
{
    public const OPTION_NAME = 'encrypted';
    public const KEY_OPTION_NAME = 'encrypted_key';
    public const BIND_OPTION_NAME = 'encrypted_bind';

    /** @param list<class-string> $attributeClasses */
    public function __construct(private array $attributeClasses)
    {
    }

    /**
     * @param ClassMetadata<object>     $classMetadata
     * @param ClassMetadataFactory|null $metadataFactory required by fields bound to their table or row
     *
     * @return array<string, EncryptedField>
     */
    public function getForClassMetadata(ClassMetadata $classMetadata, ?ClassMetadataFactory $metadataFactory = null): array
    {
        $encryptedFields = [];

        foreach ($classMetadata->getFieldNames() as $fieldName) {
            $mapping = $classMetadata->getFieldMapping($fieldName);
            $attributeProperty = $this->getOriginalProperty($classMetadata, $fieldName, $mapping);

            $attribute = $attributeProperty instanceof \ReflectionProperty ? $this->getAttribute($attributeProperty) : null;
            $mappingFormat = $this->getMappingFormat($mapping);
            $mappingKey = $this->getMappingKey($classMetadata, $fieldName, $mapping);
            $mappingBind = $this->getMappingBind($classMetadata, $fieldName, $mapping);

            if (!$attribute instanceof Encrypted && null === $mappingFormat) {
                if (null !== $mappingKey || null !== $mappingBind) {
                    throw new EncryptException(sprintf('Field "%s:%s" maps "%s" or "%s" without being encrypted.', $classMetadata->getName(), $fieldName, self::KEY_OPTION_NAME, self::BIND_OPTION_NAME));
                }

                continue;
            }

            $type = (string) $this->getMappingValue($mapping, 'type');
            if (Type::hasType($type) && Type::getType($type) instanceof EncryptedType) {
                throw new EncryptException(sprintf('Field "%s:%s" is encrypted, and so is its Doctrine type "%s", which would encrypt it twice. Remove one of the two.', $classMetadata->getName(), $fieldName, $type));
            }

            $format = $this->resolve($classMetadata, $fieldName, 'formats', $attribute?->format, $mappingFormat);
            if (Encrypted::FORMAT_JSON === $format && 'json' !== $type) {
                throw new EncryptException(sprintf('Encrypted JSON field "%s:%s" must use Doctrine type "json".', $classMetadata->getName(), $fieldName));
            }

            $key = $this->resolve($classMetadata, $fieldName, 'keys', $attribute?->key, $mappingKey);
            $bind = $this->resolve($classMetadata, $fieldName, 'bindings', $attribute?->bind, $mappingBind) ?? Encrypted::BIND_FIELD;

            $accessor = $this->getAccessor($classMetadata, $fieldName);
            if (null === $accessor || !is_callable([$accessor, 'getValue']) || !is_callable([$accessor, 'setValue'])) {
                continue;
            }

            $encryptedFields[$fieldName] = new EncryptedField(
                $accessor->getValue(...),
                $accessor->setValue(...),
                $format ?? Encrypted::FORMAT_SCALAR,
                $key,
                $this->getAssociatedData($classMetadata, $fieldName, $bind, $metadataFactory),
                Encrypted::BIND_ROW === $bind,
            );
        }

        return $encryptedFields;
    }

    public function hasEncryptedAttribute(\ReflectionProperty $property): bool
    {
        return $this->getAttribute($property) instanceof Encrypted;
    }

    /**
     * The metadata of the table that physically holds the column of a field: under joined table inheritance the
     * entity declaring it, otherwise the entity itself, whose table single table inheritance shares with its root.
     *
     * @param ClassMetadata<object> $classMetadata
     *
     * @return ClassMetadata<object>
     */
    public function getTableMetadata(ClassMetadata $classMetadata, string $fieldName, ClassMetadataFactory $metadataFactory): ClassMetadata
    {
        $mapping = $classMetadata->getFieldMapping($fieldName);
        /** @var class-string|null $declaringClass */
        $declaringClass = $this->getMappingValue($mapping, 'inherited') ?? $this->getMappingValue($mapping, 'declared');
        $declaringMetadata = null === $declaringClass ? null : $metadataFactory->getMetadataFor($declaringClass);

        return $declaringMetadata instanceof ClassMetadata && !$declaringMetadata->isMappedSuperclass ? $declaringMetadata : $classMetadata;
    }

    /**
     * The unquoted name of that table, with its schema when one is mapped, which reads alike on every platform.
     *
     * @param ClassMetadata<object> $classMetadata
     */
    public function getTableName(ClassMetadata $classMetadata, string $fieldName, ClassMetadataFactory $metadataFactory): string
    {
        $tableMetadata = $this->getTableMetadata($classMetadata, $fieldName, $metadataFactory);
        $schema = $tableMetadata->getSchemaName();

        return (null === $schema || '' === $schema ? '' : $schema.'.').$tableMetadata->getTableName();
    }

    /** @param ClassMetadata<object> $classMetadata */
    private function getAssociatedData(ClassMetadata $classMetadata, string $fieldName, string $bind, ?ClassMetadataFactory $metadataFactory): string
    {
        if (Encrypted::BIND_FIELD === $bind) {
            return $fieldName;
        }

        if (!$metadataFactory instanceof ClassMetadataFactory) {
            throw new EncryptException(sprintf('Encrypted field "%s:%s" is bound to its %s, so its metadata must be read with the metadata factory.', $classMetadata->getName(), $fieldName, $bind));
        }

        if (Encrypted::BIND_ROW === $bind) {
            // The listener encrypts during onFlush, before the INSERT that generates such an identifier.
            foreach ($classMetadata->getIdentifierFieldNames() as $identifier) {
                if (!$classMetadata->hasField($identifier)) {
                    throw new EncryptException(sprintf('Encrypted field "%s:%s" cannot be bound to its row, because the row is identified by the association "%s". Use Encrypted::BIND_TABLE.', $classMetadata->getName(), $fieldName, $identifier));
                }
            }

            if ($classMetadata->idGenerator->isPostInsertGenerator()) {
                throw new EncryptException(sprintf('Encrypted field "%s:%s" cannot be bound to its row, because the INSERT generates its identifier, after the value is encrypted. Use a UUID or ULID, a sequence, or Encrypted::BIND_TABLE.', $classMetadata->getName(), $fieldName));
            }
        }

        return $this->getTableName($classMetadata, $fieldName, $metadataFactory).'.'.$fieldName;
    }

    /**
     * @template T
     *
     * @param ClassMetadata<object> $classMetadata
     * @param T|null                $attributeValue
     * @param T|null                $mappingValue
     *
     * @return T|null
     */
    private function resolve(ClassMetadata $classMetadata, string $fieldName, string $label, mixed $attributeValue, mixed $mappingValue): mixed
    {
        if (null !== $attributeValue && null !== $mappingValue && $attributeValue !== $mappingValue) {
            throw new EncryptException(sprintf('Encrypted field "%s:%s" declares conflicting %s "%s" and "%s".', $classMetadata->getName(), $fieldName, $label, $attributeValue, $mappingValue));
        }

        return $attributeValue ?? $mappingValue;
    }

    /** @param ClassMetadata<object> $classMetadata */
    private function getOriginalProperty(ClassMetadata $classMetadata, string $fieldName, mixed $mapping): ?\ReflectionProperty
    {
        /** @var class-string $originalClass */
        $originalClass = $this->getMappingValue($mapping, 'originalClass')
            ?? $this->getMappingValue($mapping, 'declared')
            ?? $this->getMappingValue($mapping, 'inherited')
            ?? $classMetadata->getName();
        $originalField = $this->getMappingValue($mapping, 'originalField') ?? $fieldName;

        return ReflectionPropertyResolver::find($originalClass, $originalField);
    }

    /** @param ClassMetadata<object> $classMetadata */
    private function getAccessor(ClassMetadata $classMetadata, string $fieldName): ?object
    {
        $accessor = $this->getModernAccessor($classMetadata, $fieldName);
        if (null !== $accessor) {
            return $accessor;
        }

        return $classMetadata->getReflectionProperty($fieldName);
    }

    private function getModernAccessor(object $classMetadata, string $fieldName): ?object
    {
        if (!method_exists($classMetadata, 'getPropertyAccessor')) {
            return null;
        }

        $accessor = $classMetadata->getPropertyAccessor($fieldName);

        return is_object($accessor) ? $accessor : null;
    }

    private function getMappingValue(mixed $mapping, string $key): mixed
    {
        return is_array($mapping) ? ($mapping[$key] ?? null) : ($mapping->$key ?? null);
    }

    private function getAttribute(\ReflectionProperty $property): ?Encrypted
    {
        foreach ($property->getAttributes() as $attribute) {
            if (!in_array($attribute->getName(), $this->attributeClasses, true)) {
                continue;
            }

            $instance = $attribute->newInstance();

            return $instance instanceof Encrypted ? $instance : new Encrypted();
        }

        return null;
    }

    private function getMappingFormat(mixed $mapping): ?string
    {
        $options = $this->getMappingOptions($mapping);
        if (!array_key_exists(self::OPTION_NAME, $options)) {
            return null;
        }

        $value = $options[self::OPTION_NAME] ?? false;

        if (in_array($value, [true, 1, '1'], true) || (is_string($value) && 'true' === strtolower($value))) {
            return Encrypted::FORMAT_SCALAR;
        }

        if (is_string($value) && Encrypted::FORMAT_JSON === strtolower($value)) {
            return Encrypted::FORMAT_JSON;
        }

        if (in_array($value, [false, null, 0, '0'], true) || (is_string($value) && 'false' === strtolower($value))) {
            return null;
        }

        $description = is_scalar($value) ? var_export($value, true) : get_debug_type($value);

        throw new EncryptException(sprintf('Unsupported encrypted field mapping format %s.', $description));
    }

    /** @param ClassMetadata<object> $classMetadata */
    private function getMappingKey(ClassMetadata $classMetadata, string $fieldName, mixed $mapping): ?string
    {
        $key = $this->getMappingOptions($mapping)[self::KEY_OPTION_NAME] ?? null;
        if (null !== $key && (!is_string($key) || '' === $key)) {
            throw new EncryptException(sprintf('Field "%s:%s" maps "%s" to something other than a key name.', $classMetadata->getName(), $fieldName, self::KEY_OPTION_NAME));
        }

        return $key;
    }

    /** @param ClassMetadata<object> $classMetadata */
    private function getMappingBind(ClassMetadata $classMetadata, string $fieldName, mixed $mapping): ?string
    {
        $bind = $this->getMappingOptions($mapping)[self::BIND_OPTION_NAME] ?? null;
        if (null === $bind) {
            return null;
        }

        $bind = is_string($bind) ? strtolower($bind) : $bind;
        if (!in_array($bind, Encrypted::BINDINGS, true)) {
            throw new EncryptException(sprintf('Field "%s:%s" maps an unsupported "%s". Use one of "%s".', $classMetadata->getName(), $fieldName, self::BIND_OPTION_NAME, implode('", "', Encrypted::BINDINGS)));
        }

        return $bind;
    }

    /** @return array<string, mixed> */
    private function getMappingOptions(mixed $mapping): array
    {
        return (is_array($mapping) ? ($mapping['options'] ?? null) : ($mapping->options ?? null)) ?? [];
    }
}
