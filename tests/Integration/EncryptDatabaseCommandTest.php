<?php

declare(strict_types=1);

namespace Kyzegs\DoctrineEncryptionBundle\Tests\Integration;

use Doctrine\Common\EventManager;
use Doctrine\DBAL\Configuration as DbalConfiguration;
use Doctrine\DBAL\Connection;
use Doctrine\DBAL\DriverManager;
use Doctrine\DBAL\Exception\LockWaitTimeoutException;
use Doctrine\DBAL\Types\TypeProvider;
use Doctrine\DBAL\Types\TypeRegistry;
use Doctrine\ORM\EntityManager;
use Doctrine\ORM\EntityManagerInterface;
use Doctrine\ORM\Mapping\Driver\AttributeDriver;
use Doctrine\ORM\Tools\SchemaTool;
use Doctrine\Persistence\ManagerRegistry;
use Kyzegs\DoctrineEncryptionBundle\Attribute\Encrypted;
use Kyzegs\DoctrineEncryptionBundle\Command\EncryptDatabaseCommand;
use Kyzegs\DoctrineEncryptionBundle\Encryptors\AesGcmEncryptor;
use Kyzegs\DoctrineEncryptionBundle\Encryptors\EncryptedJsonCodec;
use Kyzegs\DoctrineEncryptionBundle\Encryptors\EncryptorInterface;
use Kyzegs\DoctrineEncryptionBundle\Exception\EncryptException;
use Kyzegs\DoctrineEncryptionBundle\Key\StaticKeyProvider;
use Kyzegs\DoctrineEncryptionBundle\Mapping\EncryptedFieldMetadataProvider;
use Kyzegs\DoctrineEncryptionBundle\Tests\Integration\ConnectionTypeFixture\AppCodeType;
use Kyzegs\DoctrineEncryptionBundle\Tests\Integration\ConnectionTypeFixture\ConnectionTypedRecord;
use Kyzegs\DoctrineEncryptionBundle\Tests\Integration\ConnectionTypeFixture\OtherEncryptedStringType;
use Kyzegs\DoctrineEncryptionBundle\Tests\Integration\Fixture\EncryptedContact;
use Kyzegs\DoctrineEncryptionBundle\Tests\Integration\Fixture\EncryptedRecord;
use Kyzegs\DoctrineEncryptionBundle\Tests\Integration\MixedTableFixture\PublicDocument;
use Kyzegs\DoctrineEncryptionBundle\Tests\Integration\MixedTableFixture\SecretDocument;
use Kyzegs\DoctrineEncryptionBundle\Tests\Integration\SharedTableFixture\SharedSecret;
use Symfony\Bundle\FrameworkBundle\Test\KernelTestCase;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Tester\CommandTester;
use Symfony\Component\EventDispatcher\EventDispatcher;
use Symfony\Component\HttpKernel\KernelInterface;

final class EncryptDatabaseCommandTest extends KernelTestCase
{
    private const KEY = 'YBmNcBGfrZoayB+V254wdYa/abvxSUWJsjCtlMc1tRI=';
    private const NEW_KEY = 'k1m7c9QkTrZpN5u3l2l9Rr0b1JmM2y7zq0x8u6w4v2s=';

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

    /** @param array{environment?: string, debug?: bool} $options */
    protected static function createKernel(array $options = []): KernelInterface
    {
        return new IntegrationKernel($options['environment'] ?? 'test', false);
    }

    public function testRowsDeletedBetweenBatchesDoNotShiftTheRestOutOfTheRun(): void
    {
        foreach (['first', 'second', 'third', 'fourth'] as $secret) {
            $this->connection->insert('simple_secret', ['secret' => $secret]);
        }
        $firstId = $this->connection->fetchOne('SELECT MIN(id) FROM simple_secret');

        // An offset past the first batch would now skip the third row.
        $encryptor = new SideEffectEncryptor($this->encryptor(), function (string $data) use ($firstId): void {
            if ('second' === $data) {
                $this->connection->delete('simple_secret', ['id' => $firstId]);
            }
        });
        self::assertSame(Command::SUCCESS, $this->tester($encryptor)->execute(['direction' => 'encrypt', '--force' => true, '--batch-size' => 2]));

        $secrets = $this->connection->fetchFirstColumn('SELECT secret FROM simple_secret');
        self::assertCount(3, $secrets);
        foreach ($secrets as $secret) {
            self::assertIsString($secret);
            self::assertStringStartsWith('SSEB1:gcm:integration:', $secret);
        }
    }

    public function testABatchIsReadInTheTransactionThatWritesIt(): void
    {
        $path = tempnam(sys_get_temp_dir(), 'kyzegs-encrypt-database-');
        self::assertIsString($path);
        $connection = DriverManager::getConnection(['driver' => 'pdo_sqlite', 'path' => $path], $this->connection->getConfiguration());
        // Fails at once instead of waiting on the lock the command holds.
        $concurrent = DriverManager::getConnection(['driver' => 'pdo_sqlite', 'path' => $path, 'driverOptions' => [\PDO::ATTR_TIMEOUT => 0]]);

        try {
            foreach ((new SchemaTool($this->entityManager))->getCreateSchemaSql($this->entityManager->getMetadataFactory()->getAllMetadata()) as $sql) {
                $connection->executeStatement($sql);
            }
            $connection->insert('simple_secret', ['secret' => 'first']);
            $connection->insert('simple_secret', ['secret' => 'second']);

            // A write the application commits after the batch was read would be overwritten with the value read.
            $blocked = null;
            $encryptor = new SideEffectEncryptor($this->encryptor(), static function (string $data) use ($concurrent, &$blocked): void {
                try {
                    if ('first' === $data) {
                        $concurrent->executeStatement("UPDATE simple_secret SET secret = 'concurrent' WHERE secret = 'second'");
                    }
                } catch (LockWaitTimeoutException $exception) {
                    $blocked = $exception;
                }
            });
            $entityManager = $this->createStub(EntityManagerInterface::class);
            $entityManager->method('getMetadataFactory')->willReturn($this->entityManager->getMetadataFactory());
            $entityManager->method('getConnection')->willReturn($connection);
            $entityManager->method('getConfiguration')->willReturn($this->entityManager->getConfiguration());
            $entityManager->method('getClassMetadata')->willReturnCallback($this->entityManager->getClassMetadata(...));
            $registry = $this->createStub(ManagerRegistry::class);
            $registry->method('getManager')->willReturn($entityManager);

            $command = new EncryptDatabaseCommand($encryptor, $registry, new EncryptedFieldMetadataProvider([Encrypted::class]));
            self::assertSame(Command::SUCCESS, (new CommandTester($command))->execute(['direction' => 'encrypt', '--force' => true]));

            self::assertInstanceOf(LockWaitTimeoutException::class, $blocked);
            self::assertSame(['first', 'second'], array_map(
                fn (mixed $secret): ?string => $this->encryptor()->decrypt(is_string($secret) ? $secret : null, 'secret'),
                $connection->fetchFirstColumn('SELECT secret FROM simple_secret ORDER BY id'),
            ));
        } finally {
            $connection->close();
            $concurrent->close();
            unlink($path);
        }
    }

    public function testADryRunHoldsNoTransactionOrLockTheApplicationWouldWaitOn(): void
    {
        $this->connection->insert('simple_secret', ['secret' => 'plain']);
        $inTransaction = null;
        $encryptor = new SideEffectEncryptor($this->encryptor(), function () use (&$inTransaction): void {
            $inTransaction = $this->connection->isTransactionActive();
        });

        self::assertSame(Command::SUCCESS, $this->tester($encryptor)->execute(['direction' => 'encrypt', '--dry-run' => true]));

        self::assertFalse($inTransaction);
        self::assertSame('plain', $this->connection->fetchOne('SELECT secret FROM simple_secret'));
    }

    public function testAColumnEncryptedByOneClassButNotByAnotherOfItsTableIsNotWritten(): void
    {
        $entityManager = $this->entityManagerFor(__DIR__.'/MixedTableFixture');
        $document = new PublicDocument();
        $document->title = 'Title';
        $document->body = 'press release';
        $entityManager->persist($document);
        $entityManager->flush();
        $tester = new CommandTester(new EncryptDatabaseCommand($this->encryptor(), $this->registryOf($entityManager), new EncryptedFieldMetadataProvider([Encrypted::class])));

        foreach (['encrypt', 'decrypt', 'rotate'] as $direction) {
            try {
                $tester->execute(['direction' => $direction, '--force' => true]);
                self::fail('The column is not encrypted for every row.');
            } catch (EncryptException $exception) {
                self::assertSame(sprintf('Column "mixed_document.body" is encrypted by %s but not by %s, which shares its table in one inheritance hierarchy. Map it alike in both before running "encrypt:database %s".', SecretDocument::class, PublicDocument::class, $direction), $exception->getMessage());
            }
        }

        self::assertSame('press release', $entityManager->getConnection()->fetchOne('SELECT body FROM mixed_document'));
        self::assertSame(Command::SUCCESS, $tester->execute(['direction' => 'status']));
        self::assertMatchesRegularExpression('/mixed_document\s+body\s+plaintext\s+-\s+1\s/', $tester->getDisplay());
    }

    public function testAnUnrelatedEntityMappingTheColumnUnencryptedDoesNotBlockEncryption(): void
    {
        $configuration = clone $this->entityManager->getConfiguration();
        $configuration->setMetadataDriverImpl(new AttributeDriver([__DIR__.'/SharedTableFixture']));
        $entityManager = new EntityManager($this->connection, $configuration);
        (new SchemaTool($entityManager))->createSchema([$entityManager->getClassMetadata(SharedSecret::class)]);
        $this->connection->insert('shared_secret', ['id' => 1, 'secret' => 'shared']);
        $tester = new CommandTester(new EncryptDatabaseCommand($this->encryptor(), $this->registryOf($entityManager), new EncryptedFieldMetadataProvider([Encrypted::class])));

        foreach (['encrypt', 'rotate'] as $direction) {
            self::assertSame(Command::SUCCESS, $tester->execute(['direction' => $direction, '--force' => true]));
        }

        self::assertSame('shared', $this->encryptor()->decrypt((string) $this->connection->fetchOne('SELECT secret FROM shared_secret'), 'secret'));
    }

    /** DBAL 4.6 resolves types per connection, and DoctrineBundle 3.4 registers a type tagged "doctrine.dbal.type" there. */
    public function testTypesAreResolvedThroughTheConnectionAndAnotherLibrarysTypeIsLeftAlone(): void
    {
        // @phpstan-ignore function.alreadyNarrowedType (DBAL < 4.6)
        if (!method_exists(DbalConfiguration::class, 'getTypeProvider')) {
            self::markTestSkipped('This DBAL resolves every type through the global registry.');
        }

        $entityManager = $this->entityManagerFor(__DIR__.'/ConnectionTypeFixture', new TypeRegistry([
            'app_code' => new AppCodeType(),
            'encrypted_string' => new OtherEncryptedStringType(),
        ]));
        // Binding the field to its row reads the identifier, of a type only the connection knows.
        $entityManager->persist(new ConnectionTypedRecord('a1', 'Row Secret', 'label', 'their ciphertext'));
        $entityManager->flush();
        $entityManager->clear();
        $tester = new CommandTester(new EncryptDatabaseCommand($this->encryptor(), $this->registryOf($entityManager), new EncryptedFieldMetadataProvider([Encrypted::class])));

        foreach (['decrypt', 'encrypt', 'rotate'] as $direction) {
            self::assertSame(Command::SUCCESS, $tester->execute(['direction' => $direction, '--force' => true]));
            self::assertSame('their ciphertext', $entityManager->getConnection()->fetchOne('SELECT other_value FROM connection_typed_record'), $direction);
        }
        self::assertSame(Command::SUCCESS, $tester->execute(['direction' => 'status']));
        self::assertStringNotContainsString('other_value', $tester->getDisplay());
        self::assertSame('Row Secret', $entityManager->find(ConnectionTypedRecord::class, 'a1')?->secret);
    }

    public function testRotationRewritesOnlyValuesNotYetCurrent(): void
    {
        $this->persistRecord('Rotated Secret', ['rotated' => true]);
        $connection = $this->connection;
        $before = $connection->fetchAssociative('SELECT * FROM encrypted_record');
        self::assertIsArray($before);

        $tester = $this->tester($this->encryptor());
        self::assertSame(Command::SUCCESS, $tester->execute(['direction' => 'rotate', '--force' => true]));
        self::assertStringContainsString('1 row(s) processed, 0 changed', $tester->getDisplay());
        self::assertSame($before, $connection->fetchAssociative('SELECT * FROM encrypted_record'));

        // One column already moved to the new key, as an interrupted rotation leaves it.
        $rotating = $this->encryptor(self::NEW_KEY, 'next');
        $movedSecret = $rotating->encrypt('Mapped Secret', 'mappedSecret');
        $connection->update('encrypted_record', ['mapped_secret' => $movedSecret], ['id' => $before['id']]);

        $tester = $this->tester($rotating);
        self::assertSame(Command::SUCCESS, $tester->execute(['direction' => 'rotate', '--dry-run' => true]));
        self::assertStringContainsString('1 row(s) processed, 1 would change', $tester->getDisplay());
        self::assertSame($movedSecret, $connection->fetchOne('SELECT mapped_secret FROM encrypted_record'));
        self::assertSame($before['secret_value'], $connection->fetchOne('SELECT secret_value FROM encrypted_record'));

        self::assertSame(Command::SUCCESS, $tester->execute(['direction' => 'rotate', '--force' => true]));
        self::assertStringContainsString('1 row(s) processed, 1 changed', $tester->getDisplay());
        $after = $connection->fetchAssociative('SELECT * FROM encrypted_record');
        self::assertSame($movedSecret, $after['mapped_secret']);
        foreach (['secret_value', 'contact_token'] as $column) {
            self::assertIsString($after[$column]);
            self::assertStringStartsWith('SSEB1:gcm:next:', $after[$column]);
        }
        self::assertStringContainsString('SSEB1:gcm:next:', $after['metadata']);

        self::assertSame(Command::SUCCESS, $tester->execute(['direction' => 'rotate', '--force' => true]));
        self::assertStringContainsString('1 row(s) processed, 0 changed', $tester->getDisplay());

        // Without isCurrent() there is no telling, so every value is rewritten.
        $tester = $this->tester(new SideEffectEncryptor($rotating, static function (): void {}));
        self::assertSame(Command::SUCCESS, $tester->execute(['direction' => 'rotate', '--force' => true]));
        self::assertStringContainsString('1 row(s) processed, 1 changed', $tester->getDisplay());
        self::assertNotSame($movedSecret, $connection->fetchOne('SELECT mapped_secret FROM encrypted_record'));
    }

    public function testStrictDecryptionLeavesPlaintextAlone(): void
    {
        $this->persistRecord('Strict Secret', ['strict' => true]);
        $this->connection->executeStatement("UPDATE encrypted_record SET mapped_secret = 'Already Plain', mapped_metadata = '{\"plain\":true}'");

        $strict = $this->encryptor();
        $strict->setPlaintextAllowed(false);
        $registry = self::getContainer()->get('doctrine');
        self::assertInstanceOf(ManagerRegistry::class, $registry);
        $command = new EncryptDatabaseCommand($strict, $registry, new EncryptedFieldMetadataProvider([Encrypted::class]), new EncryptedJsonCodec($strict, false));
        self::assertSame(Command::SUCCESS, (new CommandTester($command))->execute(['direction' => 'decrypt', '--force' => true]));

        self::assertSame(
            ['secret_value' => 'Strict Secret', 'mapped_secret' => 'Already Plain', 'metadata' => '{"strict":true}', 'mapped_metadata' => '{"plain":true}'],
            $this->connection->fetchAssociative('SELECT secret_value, mapped_secret, metadata, mapped_metadata FROM encrypted_record'),
        );
    }

    public function testStatusCountsValuesPerAlgorithmAndKeyWithoutDecrypting(): void
    {
        $this->persistRecord('Current Secret', ['current' => true]);
        $this->persistRecord('Retired Secret', null);
        $this->persistRecord('Plain Secret', null);
        $this->persistRecord('Malformed Secret', null);
        $ids = $this->connection->fetchFirstColumn('SELECT id FROM encrypted_record ORDER BY id');
        $this->connection->update('encrypted_record', ['secret_value' => $this->encryptor(self::NEW_KEY, 'retired')->encrypt('Retired Secret', 'secret'), 'metadata' => 'not json'], ['id' => $ids[1]]);
        $this->connection->update('encrypted_record', ['secret_value' => 'Plain Secret', 'metadata' => '{"plain":true}'], ['id' => $ids[2]]);
        $this->connection->update('encrypted_record', ['secret_value' => 'SSEB1:gcm:integration:!:!<ENC>'], ['id' => $ids[3]]);
        $before = $this->connection->fetchAllAssociative('SELECT * FROM encrypted_record');

        // Strict mode and a wrong key make no difference, since nothing is decrypted.
        $strict = $this->encryptor(self::NEW_KEY, 'unrelated');
        $strict->setPlaintextAllowed(false);
        $tester = $this->tester($strict);
        self::assertSame(Command::SUCCESS, $tester->execute(['direction' => 'status']));

        $display = $tester->getDisplay();
        self::assertMatchesRegularExpression('/encrypted_record\s+secret_value\s+gcm\s+integration\s+1\s/', $display);
        self::assertMatchesRegularExpression('/encrypted_record\s+secret_value\s+gcm\s+retired\s+1\s/', $display);
        self::assertMatchesRegularExpression('/encrypted_record\s+secret_value\s+plaintext\s+-\s+1\s/', $display);
        self::assertMatchesRegularExpression('/encrypted_record\s+secret_value\s+malformed\s+-\s+1\s/', $display);
        self::assertMatchesRegularExpression('/encrypted_record\s+mapped_secret\s+gcm\s+integration\s+4\s/', $display);
        self::assertMatchesRegularExpression('/encrypted_record\s+metadata\s+gcm\s+integration\s+1\s/', $display);
        self::assertMatchesRegularExpression('/encrypted_record\s+metadata\s+plaintext\s+-\s+1\s/', $display);
        self::assertMatchesRegularExpression('/encrypted_record\s+metadata\s+malformed\s+-\s+1\s/', $display);
        // NULLs are not counted, and a column without values is listed all the same.
        self::assertMatchesRegularExpression('/encrypted_record\s+mapped_metadata\s+-\s+-\s+0\s/', $display);
        self::assertMatchesRegularExpression('/simple_secret\s+secret\s+-\s+-\s+0\s/', $display);
        self::assertSame($before, $this->connection->fetchAllAssociative('SELECT * FROM encrypted_record'));
    }

    /** @param array<mixed>|null $metadata */
    private function persistRecord(string $secret, ?array $metadata): void
    {
        $record = new EncryptedRecord();
        $record->secret = $secret;
        $record->mappedSecret = 'Mapped Secret';
        $record->contact = new EncryptedContact('Embedded Secret');
        $record->metadata = $metadata;
        $this->entityManager->persist($record);
        $this->entityManager->flush();
        $this->entityManager->clear();
    }

    private function tester(EncryptorInterface $encryptor): CommandTester
    {
        $registry = self::getContainer()->get('doctrine');
        self::assertInstanceOf(ManagerRegistry::class, $registry);

        return new CommandTester(new EncryptDatabaseCommand($encryptor, $registry, new EncryptedFieldMetadataProvider([Encrypted::class])));
    }

    /** The entities of one directory, on a database of their own, with the bundle's listener. */
    private function entityManagerFor(string $directory, ?TypeProvider $types = null): EntityManagerInterface
    {
        $configuration = clone $this->entityManager->getConfiguration();
        $configuration->setMetadataDriverImpl(new AttributeDriver([$directory]));
        $connectionConfiguration = new DbalConfiguration();
        if ($types instanceof TypeProvider) {
            $connectionConfiguration->setTypeProvider($types);
        }
        $eventManager = $this->entityManager->getEventManager();
        self::assertInstanceOf(EventManager::class, $eventManager);
        $entityManager = new EntityManager(DriverManager::getConnection(['driver' => 'pdo_sqlite', 'memory' => true], $connectionConfiguration), $configuration, $eventManager);
        (new SchemaTool($entityManager))->createSchema($entityManager->getMetadataFactory()->getAllMetadata());

        return $entityManager;
    }

    private function registryOf(EntityManagerInterface $entityManager): ManagerRegistry
    {
        $registry = $this->createStub(ManagerRegistry::class);
        $registry->method('getManager')->willReturn($entityManager);

        return $registry;
    }

    /** Encrypts with the given key, and reads values written with the integration key as well. */
    private function encryptor(string $key = self::KEY, string $keyId = 'integration'): AesGcmEncryptor
    {
        $encryptor = new AesGcmEncryptor(new EventDispatcher());
        $encryptor->setKeyProvider(new StaticKeyProvider($key, $keyId, self::KEY === $key ? [] : ['integration' => self::KEY]));

        return $encryptor;
    }
}

/** Runs a callback before encrypting, and offers no isCurrent(). */
final readonly class SideEffectEncryptor implements EncryptorInterface
{
    /** @param \Closure(string): void $sideEffect */
    public function __construct(
        private EncryptorInterface $encryptor,
        private \Closure $sideEffect,
    ) {
    }

    public function setSecretKey(#[\SensitiveParameter] string $key): void
    {
    }

    public function encrypt(#[\SensitiveParameter] ?string $data, ?string $columnName = null): ?string
    {
        if (null !== $data) {
            ($this->sideEffect)($data);
        }

        return $this->encryptor->encrypt($data, $columnName);
    }

    public function decrypt(?string $data, ?string $columnName = null): ?string
    {
        return $this->encryptor->decrypt($data, $columnName);
    }
}
