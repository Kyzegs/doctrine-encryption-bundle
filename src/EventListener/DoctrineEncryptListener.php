<?php

declare(strict_types=1);

namespace Kyzegs\DoctrineEncryptionBundle\EventListener;

use Doctrine\ORM\EntityManagerInterface;
use Doctrine\ORM\Event\OnClearEventArgs;
use Doctrine\ORM\Event\OnFlushEventArgs;
use Doctrine\Persistence\Event\LifecycleEventArgs;
use Kyzegs\DoctrineEncryptionBundle\Attribute\Encrypted;
use Kyzegs\DoctrineEncryptionBundle\BlindIndex\BlindIndexMetadataProvider;
use Kyzegs\DoctrineEncryptionBundle\BlindIndex\BlindIndexUpdater;
use Kyzegs\DoctrineEncryptionBundle\Encryptors\EncryptedJsonCodec;
use Kyzegs\DoctrineEncryptionBundle\Encryptors\EncryptorInterface;
use Kyzegs\DoctrineEncryptionBundle\Encryptors\EncryptorRegistry;
use Kyzegs\DoctrineEncryptionBundle\Exception\EncryptException;
use Kyzegs\DoctrineEncryptionBundle\Mapping\EncryptedField;
use Kyzegs\DoctrineEncryptionBundle\Mapping\EncryptedFieldMetadataProvider;
use Kyzegs\DoctrineEncryptionBundle\Mapping\RowIdentifier;

class DoctrineEncryptListener implements DoctrineEncryptListenerInterface
{
    public const ENCRYPTOR_INTERFACE_NS = EncryptorInterface::class;

    /** @var array<class-string, array<string, EncryptedField>> */
    protected array $encryptedFieldCache = [];

    /**
     * The value of each field before onFlush encrypted it, the ciphertext it wrote in its place, and the field.
     *
     * @var \WeakMap<object, array<string, array{mixed, mixed, EncryptedField}>>
     */
    private \WeakMap $rawValues;

    /**
     * Entities loaded while the listener was disabled, which hold the ciphertext of their encrypted fields.
     *
     * @var \WeakMap<object, true>
     */
    private \WeakMap $loadedWhileDisabled;

    private readonly EncryptedJsonCodec $encryptedJsonCodec;

    private readonly EncryptorRegistry $encryptorRegistry;

    public function __construct(
        private readonly EncryptorInterface $encryptor,
        private bool $isDisabled,
        private readonly BlindIndexMetadataProvider $blindIndexMetadataProvider,
        private readonly BlindIndexUpdater $blindIndexUpdater,
        private readonly EncryptedFieldMetadataProvider $encryptedFieldMetadataProvider,
        ?EncryptedJsonCodec $encryptedJsonCodec = null,
        ?EncryptorRegistry $encryptorRegistry = null,
    ) {
        $this->encryptedJsonCodec = $encryptedJsonCodec ?? new EncryptedJsonCodec($encryptor);
        $this->encryptorRegistry = $encryptorRegistry ?? new EncryptorRegistry($encryptor);
        $this->rawValues = new \WeakMap();
        $this->loadedWhileDisabled = new \WeakMap();
    }

    public function getEncryptor(): EncryptorInterface
    {
        return $this->encryptor;
    }

    public function setIsDisabled(?bool $isDisabled = true): DoctrineEncryptListenerInterface
    {
        $this->isDisabled = $isDisabled ?? false;

        return $this;
    }

    public function onFlush(OnFlushEventArgs $args): void
    {
        if ($this->isDisabled) {
            return;
        }

        $objectManager = $args->getObjectManager();
        $unitOfWork = $objectManager->getUnitOfWork();

        foreach ($unitOfWork->getScheduledEntityInsertions() as $entity) {
            $this->processFields($objectManager, $entity, true);
        }

        foreach ($unitOfWork->getScheduledEntityUpdates() as $entity) {
            $this->processFields($objectManager, $entity, true);
        }
    }

    /** @param LifecycleEventArgs<EntityManagerInterface> $args */
    public function postLoad(LifecycleEventArgs $args): void
    {
        // Decrypting while onFlush is disabled would hand plaintext back to Doctrine and persist it in the clear.
        if ($this->isDisabled) {
            $this->loadedWhileDisabled[$args->getObject()] = true;

            return;
        }

        $this->processFields($args->getObjectManager(), $args->getObject(), false);
    }

    /** @param LifecycleEventArgs<EntityManagerInterface> $args */
    public function postUpdate(LifecycleEventArgs $args): void
    {
        $this->restoreRawValues($args);
    }

    /** @param LifecycleEventArgs<EntityManagerInterface> $args */
    public function postPersist(LifecycleEventArgs $args): void
    {
        $this->restoreRawValues($args);
    }

    /**
     * A flush that fails after onFlush closes the entity manager, which clears it, and leaves the ciphertext in the
     * entities. Copying it from there onto another entity would encrypt it again, so a field still holding exactly what
     * was written gets its value back. The remembered values stay: a clear() during a flush or of another entity manager
     * must not keep postPersist and postUpdate from restoring.
     */
    public function onClear(OnClearEventArgs $args): void
    {
        foreach ($this->rawValues as $entity => $rawValues) {
            foreach ($rawValues as [$rawValue, $encryptedValue, $property]) {
                if ($property->getValue($entity) === $encryptedValue) {
                    $property->setValue($entity, $rawValue);
                }
            }
        }
    }

    public function decryptValue(?string $value, ?string $columnName): ?string
    {
        return $this->encryptor->decrypt($value, $columnName);
    }

    /** @param list<\ReflectionProperty> $allProperties
     * @return list<\ReflectionProperty>
     */
    public function getEncryptionableProperties(array $allProperties): array
    {
        return array_values(array_filter(
            $allProperties,
            $this->encryptedFieldMetadataProvider->hasEncryptedAttribute(...),
        ));
    }

    protected function processFields(EntityManagerInterface $objectManager, object $entity, bool $encrypt): bool
    {
        $properties = $this->getEncryptedFields($objectManager, $entity);
        $blindIndexes = $this->blindIndexMetadataProvider->getForEntity($objectManager, $entity);

        if ([] === $properties && [] === $blindIndexes) {
            return false;
        }

        $unitOfWork = $objectManager->getUnitOfWork();
        $objectId = spl_object_id($entity);
        $metadata = $objectManager->getClassMetadata($entity::class);
        $changeSet = $unitOfWork->getEntityChangeSet($entity);
        $blindIndexesUpdated = false;
        $rowId = null;

        if ($encrypt) {
            // Before the blind indexes, which have to hash the plaintext as well.
            $this->restoreRawValuesOfFailedFlush($entity, $changeSet);

            if ([] !== $blindIndexes) {
                // A source that did not change only fills a missing index, unless it may hold ciphertext.
                $blindIndexesUpdated = $this->blindIndexUpdater->update($entity, $blindIndexes, $changeSet, !isset($this->loadedWhileDisabled[$entity]));
            }
        }

        $encryptedFieldsUpdated = false;

        foreach ($properties as $field => $property) {
            $value = $property->getValue($entity);

            if ($encrypt && !array_key_exists($field, $changeSet)) {
                continue;
            }

            if (null === $value) {
                $encryptedFieldsUpdated = $encryptedFieldsUpdated || $encrypt;
                continue;
            }

            if (Encrypted::FORMAT_JSON !== $property->getFormat() && (is_object($value) || is_array($value) || is_resource($value))) {
                throw new EncryptException(sprintf('Cannot encrypt a non-scalar value at %s:%s. Map it to a typed "encrypted_*" column, such as "encrypted_date_immutable", instead.', $entity::class, $field));
            }

            if ($property->isRowBound()) {
                $rowId ??= RowIdentifier::fromEntity($metadata, $entity, $objectManager->getConnection());
            }
            $associatedData = $property->getAssociatedData($rowId) ?? $field;
            $encryptor = $this->getFieldEncryptor($property);

            if (Encrypted::FORMAT_JSON === $property->getFormat()) {
                $codec = $encryptor === $this->encryptor ? $this->encryptedJsonCodec : $this->encryptedJsonCodec->withEncryptor($encryptor);
                $context = $entity::class.':'.$field;

                if ($encrypt) {
                    $encryptedValue = $codec->encrypt($value, $associatedData, $context);
                    $property->setValue($entity, $encryptedValue);
                    $this->rememberRawValue($entity, $field, $property, $value, $encryptedValue);
                    $encryptedFieldsUpdated = true;
                    continue;
                }

                $decryptedValue = $codec->decrypt($value, $associatedData, $context);
                $property->setValue($entity, $decryptedValue);
                $unitOfWork->setOriginalEntityProperty($objectId, $field, $decryptedValue);

                continue;
            }

            if ($encrypt) {
                $encryptedValue = $encryptor->encrypt((string) $value, $associatedData);
                $property->setValue($entity, $encryptedValue);
                $this->rememberRawValue($entity, $field, $property, $value, $encryptedValue);
                $encryptedFieldsUpdated = true;
                continue;
            }

            $decryptedValue = $this->decryptValue((string) $value, $associatedData);
            $property->setValue($entity, $decryptedValue);
            $unitOfWork->setOriginalEntityProperty($objectId, $field, $decryptedValue);
        }

        if ($encrypt && ($encryptedFieldsUpdated || $blindIndexesUpdated)) {
            $unitOfWork->recomputeSingleEntityChangeSet($metadata, $entity);
        }

        return true;
    }

    /** @return array<string, EncryptedField> */
    protected function getEncryptedFields(EntityManagerInterface $objectManager, object $entity): array
    {
        $metadata = $objectManager->getClassMetadata($entity::class);
        $className = $metadata->getName();

        return $this->encryptedFieldCache[$className]
            ??= $this->encryptedFieldMetadataProvider->getForClassMetadata($metadata, $objectManager->getMetadataFactory());
    }

    private function getFieldEncryptor(EncryptedField $field): EncryptorInterface
    {
        $key = $field->getKey();

        return null === $key ? $this->encryptor : $this->encryptorRegistry->get($key);
    }

    /** @param LifecycleEventArgs<EntityManagerInterface> $args */
    private function restoreRawValues(LifecycleEventArgs $args): void
    {
        $entity = $args->getObject();
        if (!isset($this->rawValues[$entity])) {
            return;
        }

        $objectManager = $args->getObjectManager();
        $unitOfWork = $objectManager->getUnitOfWork();
        $objectId = spl_object_id($entity);

        foreach ($this->rawValues[$entity] as $field => [$rawValue, , $property]) {
            $property->setValue($entity, $rawValue);
            // Without this the unit of work keeps the ciphertext it just wrote, so the next flush sees the
            // restored plaintext as a change and rewrites every encrypted column.
            $unitOfWork->setOriginalEntityProperty($objectId, $field, $rawValue);
        }

        unset($this->rawValues[$entity]);
    }

    private function rememberRawValue(object $entity, string $field, EncryptedField $property, mixed $value, mixed $encryptedValue): void
    {
        $rawValues = $this->rawValues[$entity] ?? [];
        $rawValues[$field] = [$value, $encryptedValue, $property];
        $this->rawValues[$entity] = $rawValues;
    }

    /**
     * A flush that fails in onFlush, here or in another listener, leaves the entity manager open and the ciphertext in
     * the entity, so flushing it again would encrypt the ciphertext. A field still holding exactly what was written gets
     * its value back; one the application changed since keeps the new value.
     *
     * @param array<string, mixed> $changeSet
     */
    private function restoreRawValuesOfFailedFlush(object $entity, array $changeSet): void
    {
        if (!isset($this->rawValues[$entity])) {
            return;
        }

        $rawValues = $this->rawValues[$entity];
        foreach ($rawValues as $field => [$rawValue, $encryptedValue, $property]) {
            if ($property->getValue($entity) !== $encryptedValue) {
                unset($rawValues[$field]);
            } elseif (array_key_exists($field, $changeSet)) {
                $property->setValue($entity, $rawValue);
            }
        }
        $this->rawValues[$entity] = $rawValues;
    }
}
