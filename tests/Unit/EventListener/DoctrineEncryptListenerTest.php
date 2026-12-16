<?php

declare(strict_types=1);

namespace Kyzegs\DoctrineEncryptionBundle\Tests\Unit\EventListener;

use Doctrine\DBAL\Connection;
use Doctrine\DBAL\Platforms\AbstractPlatform;
use Doctrine\ORM\EntityManagerInterface;
use Doctrine\ORM\Id\AssignedGenerator;
use Doctrine\ORM\Mapping\ClassMetadata;
use Doctrine\ORM\Mapping\ClassMetadataFactory;
use Doctrine\ORM\UnitOfWork;
use Doctrine\Persistence\Event\LifecycleEventArgs;
use Doctrine\Persistence\Mapping\RuntimeReflectionService;
use Kyzegs\DoctrineEncryptionBundle\Annotations\Encrypted;
use Kyzegs\DoctrineEncryptionBundle\BlindIndex\BlindIndexMetadataProvider;
use Kyzegs\DoctrineEncryptionBundle\BlindIndex\BlindIndexUpdater;
use Kyzegs\DoctrineEncryptionBundle\Encryptors\AesGcmEncryptor;
use Kyzegs\DoctrineEncryptionBundle\Encryptors\CiphertextEnvelope;
use Kyzegs\DoctrineEncryptionBundle\Encryptors\EncryptedJsonCodec;
use Kyzegs\DoctrineEncryptionBundle\Encryptors\EncryptorInterface;
use Kyzegs\DoctrineEncryptionBundle\Encryptors\EncryptorRegistry;
use Kyzegs\DoctrineEncryptionBundle\EventListener\DoctrineEncryptListener;
use Kyzegs\DoctrineEncryptionBundle\Exception\EncryptException;
use Kyzegs\DoctrineEncryptionBundle\Hashers\BlindIndexHasherInterface;
use Kyzegs\DoctrineEncryptionBundle\Key\StaticKeyProvider;
use Kyzegs\DoctrineEncryptionBundle\Mapping\EncryptedFieldMetadataProvider;
use PHPUnit\Framework\TestCase;
use Symfony\Component\EventDispatcher\EventDispatcher;

class DoctrineEncryptListenerTest extends TestCase
{
    public function testEncryptsChangedEmbeddedField(): void
    {
        $entity = new EntityWithEncryptedEmbeddable(new EncryptedAddress('plain-secret'));
        $meta = $this->createEntityMetadata();

        $unitOfWork = $this->createMock(UnitOfWork::class);
        $unitOfWork->method('getEntityChangeSet')->willReturn([
            'address.secret' => ['old-secret', 'plain-secret'],
        ]);
        $unitOfWork
            ->expects($this->once())
            ->method('recomputeSingleEntityChangeSet')
            ->with($meta, $entity);

        $objectManager = $this->createObjectManager($meta, $unitOfWork);
        $encryptor = new RecordingEncryptor();
        $listener = $this->createListener($encryptor);

        self::assertTrue($listener->process($objectManager, $entity, true));
        self::assertSame('encrypted[address.secret]:plain-secret', $entity->address->secret);
        self::assertSame([['plain-secret', 'address.secret']], $encryptor->encryptCalls);
    }

    public function testDecryptsEmbeddedFieldAndUpdatesOriginalEntityProperty(): void
    {
        $entity = new EntityWithEncryptedEmbeddable(new EncryptedAddress('encrypted[address.secret]:plain-secret'));
        $meta = $this->createEntityMetadata();

        $unitOfWork = $this->createMock(UnitOfWork::class);
        $unitOfWork
            ->expects($this->once())
            ->method('setOriginalEntityProperty')
            ->with(spl_object_id($entity), 'address.secret', 'plain-secret');

        $objectManager = $this->createObjectManager($meta, $unitOfWork);
        $encryptor = new RecordingEncryptor();
        $listener = $this->createListener($encryptor);

        self::assertTrue($listener->process($objectManager, $entity, false));
        self::assertSame('plain-secret', $entity->address->secret);
        self::assertSame([['encrypted[address.secret]:plain-secret', 'address.secret']], $encryptor->decryptCalls);
    }

    public function testDisabledListenerLeavesLoadedCiphertextAlone(): void
    {
        $entity = new EntityWithEncryptedEmbeddable(new EncryptedAddress('encrypted[address.secret]:plain-secret'));
        $meta = $this->createEntityMetadata();

        $unitOfWork = $this->createMock(UnitOfWork::class);
        $unitOfWork->expects($this->never())->method('setOriginalEntityProperty');

        $objectManager = $this->createObjectManager($meta, $unitOfWork);
        $encryptor = new RecordingEncryptor();
        $listener = $this->createListener($encryptor, true);

        $args = new LifecycleEventArgs($entity, $objectManager);
        $listener->postLoad($args);

        // Decrypting here would hand plaintext to Doctrine, which onFlush no longer re-encrypts.
        self::assertSame('encrypted[address.secret]:plain-secret', $entity->address->secret);
        self::assertSame([], $encryptor->decryptCalls);
    }

    public function testEncryptsWithTheNamedKeyOfAField(): void
    {
        $entity = new EntityWithNamedKey('plain-secret', ['plain' => true]);
        $meta = $this->createFlatMetadata(EntityWithNamedKey::class, ['secret' => 'string', 'data' => 'json']);
        $unitOfWork = $this->createStub(UnitOfWork::class);
        $unitOfWork->method('getEntityChangeSet')->willReturn(['secret' => [null, 'plain-secret'], 'data' => [null, ['plain' => true]]]);
        $objectManager = $this->createStub(EntityManagerInterface::class);
        $objectManager->method('getClassMetadata')->willReturn($meta);
        $objectManager->method('getUnitOfWork')->willReturn($unitOfWork);

        $encryptor = new AesGcmEncryptor(new EventDispatcher());
        $encryptor->setKeyProvider(new StaticKeyProvider(base64_encode(str_repeat('a', 32)), 'main', ['archive-id' => base64_encode(str_repeat('b', 32))]));
        $listener = new TestableDoctrineEncryptListener(
            $encryptor,
            false,
            new BlindIndexMetadataProvider(),
            new BlindIndexUpdater($this->createStub(BlindIndexHasherInterface::class)),
            new EncryptedFieldMetadataProvider([Encrypted::class]),
            new EncryptedJsonCodec($encryptor),
            new EncryptorRegistry($encryptor, ['archive' => 'archive-id']),
        );

        self::assertTrue($listener->process($objectManager, $entity, true));
        self::assertIsString($entity->secret);
        self::assertSame('archive-id', CiphertextEnvelope::decodeValue($entity->secret)?->keyId);
        self::assertIsArray($entity->data);
        self::assertSame('archive-id', CiphertextEnvelope::decodeValue($entity->data[EncryptedJsonCodec::WRAPPER_KEY]['ciphertext'])?->keyId);
    }

    public function testRefusesToBindAValueToARowWithoutIdentifier(): void
    {
        $entity = new RowBoundEntity('plain-secret');
        $meta = $this->createFlatMetadata(RowBoundEntity::class, ['secret' => 'string'], true);
        $unitOfWork = $this->createStub(UnitOfWork::class);
        $unitOfWork->method('getEntityChangeSet')->willReturn(['secret' => [null, 'plain-secret']]);
        $objectManager = $this->createStub(EntityManagerInterface::class);
        $objectManager->method('getClassMetadata')->willReturn($meta);
        $objectManager->method('getUnitOfWork')->willReturn($unitOfWork);
        $objectManager->method('getMetadataFactory')->willReturn($this->createStub(ClassMetadataFactory::class));
        $connection = $this->createStub(Connection::class);
        $connection->method('getDatabasePlatform')->willReturn($this->createStub(AbstractPlatform::class));
        $objectManager->method('getConnection')->willReturn($connection);

        $this->expectException(EncryptException::class);
        $this->expectExceptionMessage('"row_bound.secret" is bound to its row, whose identifier is not known yet');
        $this->createListener(new RecordingEncryptor())->process($objectManager, $entity, true);
    }

    public function testNamesATypedColumnForANonScalarValue(): void
    {
        $entity = new EntityWithNamedKey(new \DateTimeImmutable(), null);
        $meta = $this->createFlatMetadata(EntityWithNamedKey::class, ['secret' => 'string', 'data' => 'json']);
        $unitOfWork = $this->createStub(UnitOfWork::class);
        $unitOfWork->method('getEntityChangeSet')->willReturn(['secret' => [null, $entity->secret]]);
        $objectManager = $this->createStub(EntityManagerInterface::class);
        $objectManager->method('getClassMetadata')->willReturn($meta);
        $objectManager->method('getUnitOfWork')->willReturn($unitOfWork);

        $this->expectException(EncryptException::class);
        $this->expectExceptionMessage('Map it to a typed "encrypted_*" column');
        $this->createListener(new RecordingEncryptor())->process($objectManager, $entity, true);
    }

    /**
     * @param class-string          $className
     * @param array<string, string> $fields    Doctrine types indexed by field
     *
     * @return ClassMetadata<object>
     */
    private function createFlatMetadata(string $className, array $fields, bool $withIdentifier = false): ClassMetadata
    {
        $meta = new ClassMetadata($className);
        if ($withIdentifier) {
            $meta->setPrimaryTable(['name' => 'row_bound']);
            $meta->mapField(['fieldName' => 'id', 'type' => 'string', 'id' => true]);
            $meta->setIdGenerator(new AssignedGenerator());
        }
        foreach ($fields as $field => $type) {
            $meta->mapField(['fieldName' => $field, 'type' => $type, 'columnName' => $field]);
        }
        $meta->wakeupReflection(new RuntimeReflectionService());

        return $meta;
    }

    /** @param ClassMetadata<object> $meta */
    private function createObjectManager(ClassMetadata $meta, UnitOfWork $unitOfWork): EntityManagerInterface
    {
        $objectManager = $this->createMock(EntityManagerInterface::class);
        $objectManager
            ->method('getClassMetadata')
            ->with(EntityWithEncryptedEmbeddable::class)
            ->willReturn($meta);
        $objectManager
            ->method('getUnitOfWork')
            ->willReturn($unitOfWork);

        return $objectManager;
    }

    private function createListener(EncryptorInterface $encryptor, bool $isDisabled = false): TestableDoctrineEncryptListener
    {
        return new TestableDoctrineEncryptListener(
            $encryptor,
            $isDisabled,
            new BlindIndexMetadataProvider(),
            new BlindIndexUpdater($this->createStub(BlindIndexHasherInterface::class)),
            new EncryptedFieldMetadataProvider([Encrypted::class]),
            new EncryptedJsonCodec($encryptor),
        );
    }

    /** @return ClassMetadata<object> */
    private function createEntityMetadata(): ClassMetadata
    {
        $reflectionService = new RuntimeReflectionService();

        $addressMeta = new ClassMetadata(EncryptedAddress::class);
        $addressMeta->mapField([
            'fieldName' => 'secret',
            'type' => 'string',
            'columnName' => 'secret',
        ]);
        $addressMeta->wakeupReflection($reflectionService);

        $entityMeta = new ClassMetadata(EntityWithEncryptedEmbeddable::class);
        $entityMeta->mapEmbedded([
            'fieldName' => 'address',
            'class' => EncryptedAddress::class,
        ]);
        $entityMeta->wakeupReflection($reflectionService);
        $entityMeta->inlineEmbeddable('address', $addressMeta);
        $entityMeta->wakeupReflection($reflectionService);

        return $entityMeta;
    }
}

class TestableDoctrineEncryptListener extends DoctrineEncryptListener
{
    public function process(EntityManagerInterface $objectManager, object $entity, bool $isEncryptOperation): bool
    {
        return $this->processFields($objectManager, $entity, $isEncryptOperation);
    }
}

class RecordingEncryptor implements EncryptorInterface
{
    /** @var list<array{string|null, string|null}> */
    public array $encryptCalls = [];

    /** @var list<array{string|null, string|null}> */
    public array $decryptCalls = [];

    public function setSecretKey(string $key): void
    {
    }

    public function encrypt(?string $data, ?string $columnName = null): ?string
    {
        $this->encryptCalls[] = [$data, $columnName];

        return null === $data ? null : sprintf('encrypted[%s]:%s', $columnName, $data);
    }

    public function decrypt(?string $data, ?string $columnName = null): ?string
    {
        $this->decryptCalls[] = [$data, $columnName];

        return null === $data ? null : str_replace(sprintf('encrypted[%s]:', $columnName), '', $data);
    }
}

class EntityWithEncryptedEmbeddable
{
    public function __construct(public EncryptedAddress $address)
    {
    }
}

class EncryptedAddress
{
    public function __construct(
        #[Encrypted]
        public ?string $secret,
    ) {
    }
}

class EntityWithNamedKey
{
    /** @param array<mixed>|mixed $data */
    public function __construct(
        #[Encrypted(key: 'archive')]
        public mixed $secret,
        #[Encrypted(format: Encrypted::FORMAT_JSON, key: 'archive')]
        public mixed $data,
    ) {
    }
}

class RowBoundEntity
{
    public ?string $id = null;

    public function __construct(
        #[Encrypted(bind: Encrypted::BIND_ROW)]
        public mixed $secret,
    ) {
    }
}
