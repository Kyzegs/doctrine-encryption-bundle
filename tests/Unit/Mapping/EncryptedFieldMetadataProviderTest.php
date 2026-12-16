<?php

declare(strict_types=1);

namespace Kyzegs\DoctrineEncryptionBundle\Tests\Unit\Mapping;

use Doctrine\ORM\Id\AbstractIdGenerator;
use Doctrine\ORM\Id\AssignedGenerator;
use Doctrine\ORM\Id\IdentityGenerator;
use Doctrine\ORM\Mapping\ClassMetadata;
use Doctrine\ORM\Mapping\ClassMetadataFactory;
use Doctrine\Persistence\Mapping\RuntimeReflectionService;
use Kyzegs\DoctrineEncryptionBundle\Annotations\Encrypted;
use Kyzegs\DoctrineEncryptionBundle\Attribute\Encrypted as EncryptedAttribute;
use Kyzegs\DoctrineEncryptionBundle\Encryptors\EncryptorInterface;
use Kyzegs\DoctrineEncryptionBundle\Encryptors\EncryptorRegistry;
use Kyzegs\DoctrineEncryptionBundle\Exception\EncryptException;
use Kyzegs\DoctrineEncryptionBundle\Mapping\EncryptedFieldMetadataProvider;
use Kyzegs\DoctrineEncryptionBundle\Types\EncryptedType;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

final class EncryptedFieldMetadataProviderTest extends TestCase
{
    public function testFindsAttributeMapping(): void
    {
        $metadata = $this->metadata([
            'attributeField' => [],
            'plainField' => [],
        ]);

        $fields = (new EncryptedFieldMetadataProvider([Encrypted::class]))->getForClassMetadata($metadata);

        self::assertSame(['attributeField'], array_keys($fields));
        self::assertSame(EncryptedAttribute::FORMAT_SCALAR, $fields['attributeField']->getFormat());
    }

    public function testFindsExternalMappingOption(): void
    {
        $metadata = $this->metadata([
            'externalField' => ['options' => ['encrypted' => true]],
            'plainField' => [],
        ]);

        $fields = (new EncryptedFieldMetadataProvider([Encrypted::class]))->getForClassMetadata($metadata);

        self::assertSame(['externalField'], array_keys($fields));
        self::assertSame(EncryptedAttribute::FORMAT_SCALAR, $fields['externalField']->getFormat());
    }

    public function testAcceptsBooleanValueSerializedByExternalMappingDriver(): void
    {
        $metadata = $this->metadata([
            'externalField' => ['options' => ['encrypted' => 'true']],
        ]);

        $fields = (new EncryptedFieldMetadataProvider([Encrypted::class]))->getForClassMetadata($metadata);

        self::assertSame(['externalField'], array_keys($fields));
    }

    public function testFindsJsonAttributeAndExternalMappingFormats(): void
    {
        $metadata = $this->metadata([
            'jsonAttributeField' => ['type' => 'json'],
            'externalJsonField' => ['type' => 'json', 'options' => ['encrypted' => 'json']],
        ]);

        $fields = (new EncryptedFieldMetadataProvider([Encrypted::class]))->getForClassMetadata($metadata);

        self::assertSame(EncryptedAttribute::FORMAT_JSON, $fields['jsonAttributeField']->getFormat());
        self::assertSame(EncryptedAttribute::FORMAT_JSON, $fields['externalJsonField']->getFormat());
    }

    public function testRejectsAFieldEncryptedByItsTypeAsWell(): void
    {
        EncryptedType::register(new EncryptorRegistry($this->createStub(EncryptorInterface::class)), []);
        $metadata = $this->metadata(['attributeField' => ['type' => 'encrypted_string']]);

        try {
            $this->expectException(EncryptException::class);
            $this->expectExceptionMessage('is encrypted, and so is its Doctrine type "encrypted_string", which would encrypt it twice');

            (new EncryptedFieldMetadataProvider([Encrypted::class]))->getForClassMetadata($metadata);
        } finally {
            EncryptedType::unsetEncryptors();
        }
    }

    public function testRejectsJsonFormatOnNonJsonDoctrineField(): void
    {
        $metadata = $this->metadata(['jsonAttributeField' => ['type' => 'string']]);

        $this->expectException(EncryptException::class);
        $this->expectExceptionMessage('must use Doctrine type "json"');

        (new EncryptedFieldMetadataProvider([Encrypted::class]))->getForClassMetadata($metadata);
    }

    public function testRejectsConflictingAttributeAndMappingFormats(): void
    {
        $metadata = $this->metadata([
            'attributeField' => ['type' => 'json', 'options' => ['encrypted' => 'json']],
        ]);

        $this->expectException(EncryptException::class);
        $this->expectExceptionMessage('declares conflicting formats');

        (new EncryptedFieldMetadataProvider([Encrypted::class]))->getForClassMetadata($metadata);
    }

    public function testAttributeRejectsUnknownFormat(): void
    {
        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('Unsupported encrypted field format "xml"');

        new EncryptedAttribute('xml');
    }

    public function testRejectsUnknownExternalMappingFormat(): void
    {
        $metadata = $this->metadata([
            'externalJsonField' => ['type' => 'json', 'options' => ['encrypted' => 'xml']],
        ]);

        $this->expectException(EncryptException::class);
        $this->expectExceptionMessage('Unsupported encrypted field mapping format');

        (new EncryptedFieldMetadataProvider([Encrypted::class]))->getForClassMetadata($metadata);
    }

    public function testFindsAttributeOnPrivatePropertyDeclaredInParent(): void
    {
        $metadata = new ClassMetadata(EncryptedFieldMetadataProviderTestEntity::class);
        $metadata->initializeReflection(new RuntimeReflectionService());
        $metadata->mapField([
            'fieldName' => 'inheritedField',
            'type' => 'string',
            'columnName' => 'inherited_field',
            'declared' => EncryptedFieldMetadataProviderTestParentEntity::class,
        ]);
        $metadata->wakeupReflection(new RuntimeReflectionService());

        $fields = (new EncryptedFieldMetadataProvider([Encrypted::class]))->getForClassMetadata($metadata);

        self::assertSame(['inheritedField'], array_keys($fields));
    }

    public function testExternalMappingOptionsNameTheKeyAndBinding(): void
    {
        $metadata = $this->metadata([
            'externalField' => ['options' => ['encrypted' => true, 'encrypted_key' => 'archive', 'encrypted_bind' => 'TABLE']],
            'attributeField' => [],
        ]);

        $fields = (new EncryptedFieldMetadataProvider([Encrypted::class]))->getForClassMetadata($metadata, $this->createStub(ClassMetadataFactory::class));

        self::assertSame('archive', $fields['externalField']->getKey());
        self::assertSame('things.externalField', $fields['externalField']->getAssociatedData());
        self::assertNull($fields['attributeField']->getKey());
        self::assertSame('attributeField', $fields['attributeField']->getAssociatedData());
    }

    public function testAnAttributeWithoutABindingTakesTheMappingOption(): void
    {
        $metadata = $this->metadata([
            'attributeField' => ['options' => ['encrypted_bind' => 'table']],
            'customAttributeField' => ['options' => ['encrypted_bind' => 'table']],
        ]);

        $fields = (new EncryptedFieldMetadataProvider([Encrypted::class, EncryptedFieldMetadataProviderTestCustomAttribute::class]))->getForClassMetadata($metadata, $this->createStub(ClassMetadataFactory::class));

        self::assertSame('things.attributeField', $fields['attributeField']->getAssociatedData());
        self::assertSame('things.customAttributeField', $fields['customAttributeField']->getAssociatedData());
    }

    public function testRowBindingAppendsTheRowIdentifier(): void
    {
        $metadata = $this->metadata(['externalField' => ['options' => ['encrypted' => true, 'encrypted_bind' => 'row']]], new AssignedGenerator());

        $field = (new EncryptedFieldMetadataProvider([Encrypted::class]))->getForClassMetadata($metadata, $this->createStub(ClassMetadataFactory::class))['externalField'];

        self::assertTrue($field->isRowBound());
        self::assertSame('things.externalField#7', $field->getAssociatedData('7'));
        $this->expectException(EncryptException::class);
        $this->expectExceptionMessage('"things.externalField" is bound to its row, whose identifier is not known yet');
        $field->getAssociatedData();
    }

    public function testRowBindingRefusesAnIdentifierTheInsertGenerates(): void
    {
        $metadata = $this->metadata(['externalField' => ['options' => ['encrypted' => true, 'encrypted_bind' => 'row']]], new IdentityGenerator());

        $this->expectException(EncryptException::class);
        $this->expectExceptionMessage('Use a UUID or ULID, a sequence, or Encrypted::BIND_TABLE.');

        (new EncryptedFieldMetadataProvider([Encrypted::class]))->getForClassMetadata($metadata, $this->createStub(ClassMetadataFactory::class));
    }

    public function testRowBindingRefusesAnAssociationIdentifier(): void
    {
        $metadata = $this->metadata(['externalField' => ['options' => ['encrypted' => true, 'encrypted_bind' => 'row']]], new AssignedGenerator());
        $metadata->setIdentifier(['owner']);

        $this->expectException(EncryptException::class);
        $this->expectExceptionMessage('identified by the association "owner"');

        (new EncryptedFieldMetadataProvider([Encrypted::class]))->getForClassMetadata($metadata, $this->createStub(ClassMetadataFactory::class));
    }

    public function testTableBindingNeedsTheMetadataFactory(): void
    {
        $metadata = $this->metadata(['externalField' => ['options' => ['encrypted' => true, 'encrypted_bind' => 'table']]]);

        $this->expectException(EncryptException::class);
        $this->expectExceptionMessage('must be read with the metadata factory');

        (new EncryptedFieldMetadataProvider([Encrypted::class]))->getForClassMetadata($metadata);
    }

    /** @param array<string, mixed> $options */
    #[DataProvider('invalidMappingOptions')]
    public function testRejectsInvalidMappingOptions(string $field, array $options, string $message): void
    {
        $metadata = $this->metadata([$field => ['options' => $options]]);

        $this->expectException(EncryptException::class);
        $this->expectExceptionMessage($message);

        (new EncryptedFieldMetadataProvider([Encrypted::class]))->getForClassMetadata($metadata, $this->createStub(ClassMetadataFactory::class));
    }

    /** @return iterable<string, array{string, array<string, mixed>, string}> */
    public static function invalidMappingOptions(): iterable
    {
        yield 'key without encryption' => ['plainField', ['encrypted_key' => 'archive'], 'without being encrypted'];
        yield 'binding without encryption' => ['plainField', ['encrypted' => false, 'encrypted_bind' => 'row'], 'without being encrypted'];
        yield 'empty key' => ['externalField', ['encrypted' => true, 'encrypted_key' => ''], 'other than a key name'];
        yield 'unknown binding' => ['externalField', ['encrypted' => true, 'encrypted_bind' => 'column'], 'unsupported "encrypted_bind"'];
        yield 'binding conflicting with the attribute' => ['fieldBoundField', ['encrypted_bind' => 'row'], 'declares conflicting bindings "field" and "row"'];
    }

    public function testAttributeRejectsUnknownBindingAndEmptyKey(): void
    {
        try {
            new EncryptedAttribute(bind: 'column');
            self::fail('An unknown binding must be refused.');
        } catch (\InvalidArgumentException $exception) {
            self::assertStringContainsString('Unsupported encrypted field binding "column"', $exception->getMessage());
        }

        $this->expectException(\InvalidArgumentException::class);
        new EncryptedAttribute(key: '');
    }

    /**
     * @param array<string, array<string, mixed>> $fields
     *
     * @return ClassMetadata<object>
     */
    private function metadata(array $fields, ?AbstractIdGenerator $idGenerator = null): ClassMetadata
    {
        $metadata = new ClassMetadata(EncryptedFieldMetadataProviderTestEntity::class);
        $metadata->initializeReflection(new RuntimeReflectionService());

        $metadata->setPrimaryTable(['name' => 'things']);
        $metadata->mapField(['fieldName' => 'id', 'type' => 'string', 'id' => true]);
        $metadata->setIdGenerator($idGenerator ?? new AssignedGenerator());

        foreach ($fields as $fieldName => $mapping) {
            $metadata->mapField($mapping + [
                'fieldName' => $fieldName,
                'type' => 'string',
                'columnName' => $fieldName,
            ]);
        }

        $metadata->wakeupReflection(new RuntimeReflectionService());

        return $metadata;
    }
}

abstract class EncryptedFieldMetadataProviderTestParentEntity
{
    #[Encrypted]
    private string $inheritedField;

    public function getInheritedField(): string
    {
        return $this->inheritedField;
    }

    public function setInheritedField(string $inheritedField): void
    {
        $this->inheritedField = $inheritedField;
    }
}

final class EncryptedFieldMetadataProviderTestEntity
{
    public string $id;

    #[Encrypted]
    public string $attributeField;

    public string $externalField;

    #[Encrypted(bind: Encrypted::BIND_FIELD)]
    public string $fieldBoundField;

    #[EncryptedFieldMetadataProviderTestCustomAttribute]
    public string $customAttributeField;

    /** @var array<mixed> */
    #[Encrypted(format: Encrypted::FORMAT_JSON)]
    public array $jsonAttributeField;

    /** @var array<mixed> */
    public array $externalJsonField;

    public string $plainField;
}

/** An application's own attribute, configured under "annotation_classes". */
#[\Attribute(\Attribute::TARGET_PROPERTY)]
final class EncryptedFieldMetadataProviderTestCustomAttribute
{
}
