<?php

declare(strict_types=1);

namespace Kyzegs\DoctrineEncryptionBundle\Tests\Integration;

use Doctrine\Common\EventManager;
use Doctrine\DBAL\Connection;
use Doctrine\DBAL\Platforms\PostgreSQLPlatform;
use Doctrine\DBAL\Platforms\SQLitePlatform;
use Doctrine\DBAL\Types\StringType;
use Doctrine\DBAL\Types\Type;
use Doctrine\DBAL\Types\Types;
use Doctrine\ORM\EntityManager;
use Doctrine\ORM\EntityManagerInterface;
use Doctrine\ORM\Tools\SchemaTool;
use Doctrine\Persistence\ManagerRegistry;
use Kyzegs\DoctrineEncryptionBundle\BlindIndex\BlindIndexQueryHelper;
use Kyzegs\DoctrineEncryptionBundle\Encryptors\AesCbcEncryptor;
use Kyzegs\DoctrineEncryptionBundle\Encryptors\AesGcmEncryptor;
use Kyzegs\DoctrineEncryptionBundle\Encryptors\CiphertextEnvelope;
use Kyzegs\DoctrineEncryptionBundle\Encryptors\EncryptorRegistry;
use Kyzegs\DoctrineEncryptionBundle\Exception\EncryptException;
use Kyzegs\DoctrineEncryptionBundle\Key\StaticKeyProvider;
use Kyzegs\DoctrineEncryptionBundle\Tests\Integration\Fixture\Suit;
use Kyzegs\DoctrineEncryptionBundle\Tests\Integration\Fixture\TypedEntry;
use Kyzegs\DoctrineEncryptionBundle\Tests\Integration\Fixture\TypedProfile;
use Kyzegs\DoctrineEncryptionBundle\Tests\Integration\Fixture\TypedSecret;
use Kyzegs\DoctrineEncryptionBundle\Tests\Integration\Fixture\TypedValues;
use Kyzegs\DoctrineEncryptionBundle\Types\EncryptedTextType;
use Kyzegs\DoctrineEncryptionBundle\Types\EncryptedType;
use PHPUnit\Framework\Attributes\DataProvider;
use Symfony\Bundle\FrameworkBundle\Console\Application;
use Symfony\Bundle\FrameworkBundle\Test\KernelTestCase;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Tester\CommandTester;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Definition;
use Symfony\Component\DependencyInjection\Reference;
use Symfony\Component\HttpKernel\KernelInterface;

final class EncryptedTypeTest extends KernelTestCase
{
    private EntityManagerInterface $entityManager;

    private Connection $connection;

    protected function setUp(): void
    {
        $registry = self::bootKernel()->getContainer()->get('doctrine');
        self::assertInstanceOf(ManagerRegistry::class, $registry);
        $entityManager = $registry->getManager();
        self::assertInstanceOf(EntityManagerInterface::class, $entityManager);
        $this->entityManager = $entityManager;
        $this->connection = $entityManager->getConnection();
        (new SchemaTool($entityManager))->createSchema($entityManager->getMetadataFactory()->getAllMetadata());
    }

    protected function tearDown(): void
    {
        $this->entityManager->close();
        parent::tearDown();
        restore_exception_handler();
    }

    /** @param array{environment?: string, debug?: bool, encryption?: array<string, mixed>, register?: \Closure(ContainerBuilder): void} $options */
    protected static function createKernel(array $options = []): KernelInterface
    {
        return new IntegrationKernel($options['environment'] ?? 'test', false, encryptionConfig: $options['encryption'] ?? [], registerServices: $options['register'] ?? null);
    }

    public function testEveryColumnRoundTripsAsCiphertext(): void
    {
        $id = $this->persist($this->values());

        $raw = $this->raw($id);
        foreach ($raw as $column => $value) {
            if (!in_array($column, ['id', 'name_lookup', 'count_lookup'], true)) {
                self::assertIsString($value, $column);
                self::assertStringStartsWith('iban' === $column ? 'SSEB1:gcm:financial:' : 'SSEB1:gcm:integration:', $value, $column);
            }
        }
        self::assertSame('type:date_immutable', CiphertextEnvelope::decodeValue($raw['day'])?->associatedData);
        self::assertSame('user.iban', CiphertextEnvelope::decodeValue($raw['iban'])?->associatedData);

        $this->assertLoadsValues($id);
    }

    /** An empty simple_array is written as SQL NULL, and read as the parent reads it, into a non-nullable property. */
    public function testNullsAndAnEmptyArrayAreStoredAsSqlNull(): void
    {
        $id = $this->persist(new TypedValues());

        self::assertSame([], array_filter(array_diff_key($this->raw($id), ['id' => true]), static fn (mixed $value): bool => null !== $value));
        $loaded = $this->fresh()->find(TypedValues::class, $id);
        self::assertInstanceOf(TypedValues::class, $loaded);
        self::assertSame([], $loaded->tags);
        self::assertEquals(new TypedValues(), $this->withoutId($loaded));
    }

    /**
     * Array and scalar hydration never construct a managed entity, so only the type converts them. A field selected
     * on its own is the exception: ORM hands getScalarResult() its raw column, as for encrypted_text.
     */
    public function testDqlHydrationIsDecrypted(): void
    {
        $this->persist($this->values());

        $rows = $this->entityManager->createQuery('SELECT t FROM '.TypedValues::class.' t')->getArrayResult();
        self::assertEquals(new \DateTimeImmutable('2026-01-02'), $rows[0]['day']);
        self::assertSame([42, 'NL91ABNA0417164300', Suit::Spades], [$rows[0]['count'], $rows[0]['iban'], $rows[0]['suit']]);

        $fields = $this->entityManager->createQuery('SELECT t.count, t.ratio, t.data FROM '.TypedValues::class.' t')->getArrayResult();
        self::assertSame([['count' => 42, 'ratio' => 0.1 + 0.2, 'data' => ['nested' => [true, null]]]], $fields);

        $scalars = $this->entityManager->createQuery('SELECT t FROM '.TypedValues::class.' t')->getScalarResult();
        self::assertSame([42, 'NL91ABNA0417164300'], [$scalars[0]['t_count'], $scalars[0]['t_iban']]);

        $partial = $this->entityManager->createQuery('SELECT PARTIAL t.{id, moment, amount} FROM '.TypedValues::class.' t')->getSingleResult();
        self::assertInstanceOf(TypedValues::class, $partial);
        self::assertEquals([new \DateTimeImmutable('2026-01-02 03:04:05'), '1234.56'], [$partial->moment, $partial->amount]);
    }

    public function testACiphertextCopiedToAnotherTypeOrContextIsRefused(): void
    {
        $id = $this->persist($this->values());
        $raw = $this->raw($id);

        foreach ([['iban', 'name'], ['big', 'count']] as [$target, $source]) {
            $this->connection->update('typed_values', [$target => $raw[$source]], ['id' => $id]);
            try {
                $this->fresh()->find(TypedValues::class, $id);
                self::fail(sprintf('The value of "%s" should not read as "%s".', $source, $target));
            } catch (EncryptException $exception) {
                self::assertStringContainsString('is bound to', $exception->getMessage());
            }
            $this->connection->update('typed_values', [$target => $raw[$target]], ['id' => $id]);
        }
    }

    /** Ciphertext is randomized, so any UPDATE would change the stored values. */
    public function testAnUnchangedEntityIsNotWritten(): void
    {
        $id = $this->persist($this->values());
        $raw = $this->raw($id);

        $entityManager = $this->fresh();
        $loaded = $entityManager->find(TypedValues::class, $id);
        self::assertInstanceOf(TypedValues::class, $loaded);
        $entityManager->flush();

        self::assertSame($raw, $this->raw($id));
    }

    public function testBlindIndexesOfEncryptedTypedSourcesFindTheRow(): void
    {
        $id = $this->persist($this->values());
        $helper = self::getContainer()->get(BlindIndexQueryHelper::class);
        self::assertInstanceOf(BlindIndexQueryHelper::class, $helper);
        $repository = $this->fresh()->getRepository(TypedValues::class);

        self::assertSame($id, $repository->findOneBy($helper->criteria(TypedValues::class, 'name', 'ADA lovelace'))?->id);
        self::assertSame($id, $repository->findOneBy($helper->criteria(TypedValues::class, 'count', '42'))?->id);
        self::assertNull($repository->findOneBy($helper->criteria(TypedValues::class, 'count', '43')));
    }

    public function testTheSchemaHasNoChangesLeft(): void
    {
        $sql = (new SchemaTool($this->entityManager))->getUpdateSchemaSql($this->entityManager->getMetadataFactory()->getAllMetadata());
        // SQLite reads back the unique index of a one-to-one identifier differently, whatever the columns' types.
        $sql = $this->connection->getDatabasePlatform() instanceof SQLitePlatform ? array_filter($sql, static fn (string $statement): bool => !str_contains($statement, 'typed_profile')) : $sql;
        self::assertSame([], array_values($sql));
    }

    /** Values stored in the parent's own format, as before encryption or after "decrypt", are encrypted where they are. */
    public function testEncryptDatabaseDecryptsAndEncryptsTypedColumns(): void
    {
        $id = $this->persist($this->values());
        $secret = new TypedSecret();
        $secret->secret = 'Typed Secret';
        $secretId = $this->persist($secret);

        $this->encryptDatabase('decrypt');
        $raw = $this->raw($id);
        self::assertSame(['2026-01-02', '42', '1', '{"nested":[true,null]}', 'NL91ABNA0417164300'], [$raw['day'], $raw['count'], $raw['active'], $raw['data'], $raw['iban']]);
        self::assertSame('Typed Secret', $this->connection->fetchOne('SELECT secret FROM typed_secret WHERE id = ?', [$secretId]));
        $this->assertLoadsValues($id);

        $this->encryptDatabase('encrypt');
        self::assertStringStartsWith('SSEB1:gcm:integration:', $this->raw($id)['day']);
        self::assertStringStartsWith('SSEB1:gcm:financial:', $this->raw($id)['iban']);
        self::assertStringStartsWith('SSEB1:gcm:integration:', (string) $this->connection->fetchOne('SELECT secret FROM typed_secret WHERE id = ?', [$secretId]));
        $this->assertLoadsValues($id);
        self::assertSame('Typed Secret', $this->fresh()->find(TypedSecret::class, $secretId)?->secret);

        self::assertMatchesRegularExpression('/typed_values\s+iban\s+gcm\s+financial\s+1\s/', $this->encryptDatabase('status'));
        self::assertStringContainsString('0 changed', $this->encryptDatabase('rotate'));
    }

    public function testDecryptLeavesABinaryValueEncrypted(): void
    {
        $file = fopen('php://memory', 'r+');
        self::assertIsResource($file);
        fwrite($file, "%PDF\0\xff");
        rewind($file);
        $values = new TypedValues();
        $values->file = $file;
        $id = $this->persist($values);

        self::assertInstanceOf(KernelInterface::class, self::$kernel);
        $tester = new CommandTester((new Application(self::$kernel))->find('encrypt:database'));
        try {
            $tester->execute(['direction' => 'decrypt', '--force' => true]);
            self::fail('Decrypting a binary value should have failed.');
        } catch (EncryptException $exception) {
            self::assertStringContainsString('The decrypted value of "typed_values.file" is binary', $exception->getMessage());
        }
        self::assertStringStartsWith('SSEB1:gcm:integration:', $this->raw($id)['file']);
    }

    /** PostgreSQL would cut the value off at its NUL byte; elsewhere a text column holds it as it did before. */
    public function testDecryptRefusesANulByteOnlyOnPostgreSql(): void
    {
        $secret = new TypedSecret();
        $secret->secret = "caf\xe9\0latin1";
        $id = $this->persist($secret);

        if (!$this->connection->getDatabasePlatform() instanceof PostgreSQLPlatform) {
            $this->encryptDatabase('decrypt');
            self::assertSame("caf\xe9\0latin1", $this->connection->fetchOne('SELECT secret FROM typed_secret WHERE id = ?', [$id]));

            return;
        }

        $this->expectException(EncryptException::class);
        $this->expectExceptionMessage('The decrypted value of "typed_secret.secret" is binary');
        $this->encryptDatabase('decrypt');
    }

    public function testEntitiesIdentifiedByAnAssociationAreEncryptedAndRotated(): void
    {
        $id = $this->persist($this->values());
        $this->connection->insert('typed_profile', ['owner_id' => $id, 'note' => 'profile note']);
        foreach ([1, 2] as $number) {
            $this->connection->insert('typed_entry', ['owner_id' => $id, 'number' => $number, 'note' => 'note '.$number, 'memo' => 'memo '.$number]);
        }

        $this->encryptDatabase('encrypt');
        self::assertStringStartsWith('SSEB1:gcm:integration:', (string) $this->connection->fetchOne('SELECT note FROM typed_profile'));
        foreach ($this->connection->fetchAllNumeric('SELECT note, memo FROM typed_entry') as $row) {
            self::assertStringStartsWith('SSEB1:gcm:integration:', (string) $row[0]);
            self::assertStringStartsWith('SSEB1:gcm:integration:', (string) $row[1]);
        }
        $entityManager = $this->fresh();
        self::assertSame('profile note', $entityManager->find(TypedProfile::class, ['owner' => $id])?->note);
        self::assertSame(['note 2', 'memo 2'], [$entityManager->find(TypedEntry::class, ['owner' => $id, 'number' => 2])?->note, $entityManager->find(TypedEntry::class, ['owner' => $id, 'number' => 2])?->memo]);

        // Written under another key, so rotation has to update the row through its join column.
        $encryptors = self::getContainer()->get(EncryptorRegistry::class);
        self::assertInstanceOf(EncryptorRegistry::class, $encryptors);
        $this->connection->update('typed_profile', ['note' => $encryptors->get('financial')->encrypt('rotated note', 'type:string')], ['owner_id' => $id]);
        self::assertStringContainsString('1 changed', $this->encryptDatabase('rotate'));
        self::assertStringStartsWith('SSEB1:gcm:integration:', (string) $this->connection->fetchOne('SELECT note FROM typed_profile'));
        self::assertSame('rotated note', $this->fresh()->find(TypedProfile::class, ['owner' => $id])?->note);
    }

    public function testATypeNamedLikeOneTheApplicationDeclaresIsRefused(): void
    {
        self::ensureKernelShutdown();

        $this->expectException(\InvalidArgumentException::class);
        $this->expectExceptionMessage('The encrypted type "user_iban" is declared under "doctrine.dbal.types" as well');
        self::bootKernel(['register' => static function (ContainerBuilder $container): void {
            $container->loadFromExtension('doctrine', ['dbal' => ['types' => ['user_iban' => StringType::class]]]);
        }]);
    }

    /** @return iterable<string, array{array<string, mixed>, \Closure(ContainerBuilder): void, non-empty-string}> */
    public static function encryptorConfigurations(): iterable
    {
        yield 'encryptor_service' => [['encryptor_service' => 'app.encryptor'], static function (ContainerBuilder $container): void {
            $container->register('app.encryptor', AesGcmEncryptor::class)
                ->setArguments([new Reference('event_dispatcher')])
                ->addMethodCall('setKeyProvider', [new Definition(StaticKeyProvider::class, [IntegrationKernel::FINANCIAL_KEY, 'service'])]);
        }, 'SSEB1:gcm:service:'];
        yield 'key_provider_service' => [['key_provider_service' => 'app.key_provider'], static function (ContainerBuilder $container): void {
            $container->register('app.key_provider', StaticKeyProvider::class)
                ->setArguments([IntegrationKernel::FINANCIAL_KEY, 'provided', ['financial' => IntegrationKernel::FINANCIAL_KEY]]);
        }, 'SSEB1:gcm:provided:'];
        yield 'encryptor_class' => [['encryptor_class' => AesCbcEncryptor::class, 'allow_legacy_cbc' => true], static function (): void {
        }, 'SSEB1:cbc:integration:'];
    }

    /**
     * @param array<string, mixed>             $config
     * @param \Closure(ContainerBuilder): void $register
     * @param non-empty-string                 $prefix
     */
    #[DataProvider('encryptorConfigurations')]
    public function testTheTypesUseTheConfiguredEncryptor(array $config, \Closure $register, string $prefix): void
    {
        self::ensureKernelShutdown();
        $registry = self::bootKernel(['encryption' => $config, 'register' => $register])->getContainer()->get('doctrine');
        self::assertInstanceOf(ManagerRegistry::class, $registry);
        $entityManager = $registry->getManager();
        self::assertInstanceOf(EntityManagerInterface::class, $entityManager);
        (new SchemaTool($entityManager))->createSchema([$entityManager->getClassMetadata(TypedSecret::class), $entityManager->getClassMetadata(TypedValues::class)]);

        $secret = new TypedSecret();
        $secret->secret = 'Typed Secret';
        $values = new TypedValues();
        $values->count = 42;
        $entityManager->persist($secret);
        $entityManager->persist($values);
        $entityManager->flush();
        $entityManager->clear();

        $connection = $entityManager->getConnection();
        self::assertStringStartsWith($prefix, (string) $connection->fetchOne('SELECT secret FROM typed_secret'));
        self::assertStringStartsWith($prefix, (string) $connection->fetchOne('SELECT count FROM typed_values'));
        self::assertSame('Typed Secret', $entityManager->find(TypedSecret::class, $secret->id)?->secret);
        self::assertSame(42, $entityManager->find(TypedValues::class, $values->id)?->count);
        $entityManager->close();
    }

    /** @return iterable<string, array{string}> */
    public static function builtInTypes(): iterable
    {
        foreach ((new \ReflectionClass(Types::class))->getConstants() as $type) {
            if (is_string($type) && EncryptedTextType::NAME !== EncryptedType::PREFIX.$type) {
                yield $type => [$type];
            }
        }
    }

    /** Compared with what the parent type itself makes of the value, which may differ per platform. */
    #[DataProvider('builtInTypes')]
    public function testEveryBuiltInTypeRoundTripsThroughTheDatabase(string $parent): void
    {
        $samples = self::samples();
        self::assertArrayHasKey($parent, $samples, sprintf('Add a sample value for the "%s" type.', $parent));
        $sample = $samples[$parent];
        if (null === $sample) {
            self::markTestSkipped(sprintf('The "%s" type needs an extension this PHP lacks.', $parent));
        }
        $name = EncryptedType::PREFIX.$parent;
        $platform = $this->connection->getDatabasePlatform();

        $this->connection->executeStatement('CREATE TABLE typed_round_trip (value TEXT)');
        $this->connection->insert('typed_round_trip', ['value' => $sample], ['value' => $name]);
        // After the insert, which leaves a stream where it was, while the parent may read it to its end.
        $expected = Type::getType($parent)->convertToPHPValue(Type::getType($parent)->convertToDatabaseValue($sample, $platform), $platform);
        $raw = $this->connection->fetchOne('SELECT value FROM typed_round_trip');

        self::assertIsString($raw);
        self::assertSame('type:'.$parent, CiphertextEnvelope::decodeValue($raw)?->associatedData);
        self::assertEquals(self::contents($expected), self::contents($this->connection->convertToPHPValue($raw, $name)));
    }

    /** @return array<string, mixed> a value per type, or null for a type that needs a missing extension */
    private static function samples(): array
    {
        $stream = static function (): mixed {
            $stream = fopen('php://memory', 'r+') ?: throw new \LogicException('No memory stream.');
            fwrite($stream, "\0binary\xff");
            rewind($stream);

            return $stream;
        };

        return [
            'array' => ['list' => [1, 2]],
            'ascii_string' => 'ascii',
            'bigint' => \PHP_INT_MAX,
            'binary' => $stream(),
            'blob' => $stream(),
            'boolean' => false,
            'date' => new \DateTime('2026-01-02'),
            'date_immutable' => new \DateTimeImmutable('2026-01-02'),
            'dateinterval' => new \DateInterval('P1DT2H'),
            'datetime' => new \DateTime('2026-01-02 03:04:05'),
            'datetime_immutable' => new \DateTimeImmutable('2026-01-02 03:04:05'),
            'datetime_utc' => new \DateTime('2026-01-02 03:04:05', new \DateTimeZone('UTC')),
            'datetime_utc_immutable' => new \DateTimeImmutable('2026-01-02 03:04:05', new \DateTimeZone('UTC')),
            'datetimetz' => new \DateTime('2026-01-02 03:04:05+02:00'),
            'datetimetz_immutable' => new \DateTimeImmutable('2026-01-02 03:04:05+02:00'),
            'decimal' => '1234.56',
            'enum' => 'hearts',
            'float' => 0.1 + 0.2,
            'guid' => '0b9c3c8e-4f6a-4d1e-9a51-2f7d8c1e0a01',
            'integer' => -42,
            'json' => ['nested' => [true, null], 'text' => 'Ünïcode'],
            'json_object' => (object) ['nested' => [true, null]],
            'jsonb' => ['nested' => [true, null]],
            'jsonb_object' => (object) ['nested' => [true, null]],
            'number' => class_exists(\BcMath\Number::class) ? new \BcMath\Number('1234.56') : null,
            'object' => (object) ['nested' => [true, null]],
            'simple_array' => ['a', 'b'],
            'smallfloat' => 1.5,
            'smallint' => 7,
            'string' => 'Ünïcode',
            'time' => new \DateTime('1970-01-01 03:04:05'),
            'time_immutable' => new \DateTimeImmutable('1970-01-01 03:04:05'),
        ];
    }

    private static function contents(mixed $value): mixed
    {
        return is_resource($value) ? stream_get_contents($value, -1, 0) : $value;
    }

    private function values(): TypedValues
    {
        $file = fopen('php://memory', 'r+');
        self::assertIsResource($file);
        fwrite($file, '%PDF-1.7 Ünïcode');
        rewind($file);

        $values = new TypedValues();
        $values->day = new \DateTimeImmutable('2026-01-02');
        $values->moment = new \DateTimeImmutable('2026-01-02 03:04:05');
        $values->count = 42;
        $values->big = \PHP_INT_MAX;
        $values->amount = '1234.56';
        $values->ratio = 0.1 + 0.2;
        $values->active = true;
        $values->data = ['nested' => [true, null]];
        $values->tags = ['a', 'b'];
        $values->file = $file;
        $values->suit = Suit::Spades;
        $values->name = 'Ada Lovelace';
        $values->iban = 'NL91ABNA0417164300';

        return $values;
    }

    private function assertLoadsValues(int $id): void
    {
        $loaded = $this->fresh()->find(TypedValues::class, $id);
        self::assertInstanceOf(TypedValues::class, $loaded);
        self::assertIsResource($loaded->file);
        self::assertSame('%PDF-1.7 Ünïcode', stream_get_contents($loaded->file));

        // DBAL 3 reads a bigint as a string.
        self::assertSame((string) \PHP_INT_MAX, (string) $loaded->big);
        $expected = $this->values();
        $expected->big = $loaded->big;
        $expected->file = $loaded->file;
        self::assertEquals($expected, $this->withoutId($loaded));
        self::assertSame(0.1 + 0.2, $loaded->ratio);
    }

    private function persist(TypedValues|TypedSecret $entity): int
    {
        $this->entityManager->persist($entity);
        $this->entityManager->flush();
        $this->entityManager->clear();
        self::assertIsInt($entity->id);

        return $entity->id;
    }

    /** @return array<string, mixed> */
    private function raw(int $id): array
    {
        $row = $this->connection->fetchAssociative('SELECT * FROM typed_values WHERE id = ?', [$id]);
        self::assertIsArray($row);

        return $row;
    }

    private function fresh(): EntityManagerInterface
    {
        $eventManager = $this->entityManager->getEventManager();
        self::assertInstanceOf(EventManager::class, $eventManager);

        return new EntityManager($this->connection, $this->entityManager->getConfiguration(), $eventManager);
    }

    private function withoutId(TypedValues $values): TypedValues
    {
        $copy = clone $values;
        $copy->id = null;
        $copy->nameLookup = null;
        $copy->countLookup = null;

        return $copy;
    }

    private function encryptDatabase(string $direction): string
    {
        self::assertInstanceOf(KernelInterface::class, self::$kernel);
        $tester = new CommandTester((new Application(self::$kernel))->find('encrypt:database'));
        self::assertSame(Command::SUCCESS, $tester->execute(['direction' => $direction, '--force' => true]));

        return $tester->getDisplay();
    }
}
