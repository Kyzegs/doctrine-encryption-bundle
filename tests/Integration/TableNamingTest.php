<?php

declare(strict_types=1);

namespace Kyzegs\DoctrineEncryptionBundle\Tests\Integration;

use Doctrine\DBAL\Connection;
use Doctrine\ORM\EntityManager;
use Doctrine\ORM\EntityManagerInterface;
use Doctrine\ORM\Mapping\Driver\AttributeDriver;
use Doctrine\ORM\Tools\SchemaTool;
use Doctrine\Persistence\ManagerRegistry;
use Kyzegs\DoctrineEncryptionBundle\Attribute\Encrypted;
use Kyzegs\DoctrineEncryptionBundle\Command\EncryptDatabaseCommand;
use Kyzegs\DoctrineEncryptionBundle\Encryptors\AesGcmEncryptor;
use Kyzegs\DoctrineEncryptionBundle\Encryptors\CiphertextEnvelope;
use Kyzegs\DoctrineEncryptionBundle\Key\StaticKeyProvider;
use Kyzegs\DoctrineEncryptionBundle\Mapping\EncryptedFieldMetadataProvider;
use Symfony\Bundle\FrameworkBundle\Test\KernelTestCase;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Tester\CommandTester;
use Symfony\Component\EventDispatcher\EventDispatcher;
use Symfony\Component\HttpKernel\KernelInterface;

/** encrypt:database names tables and columns the way the ORM's own queries do. */
final class TableNamingTest extends KernelTestCase
{
    private EntityManagerInterface $entityManager;

    private Connection $connection;

    private AesGcmEncryptor $encryptor;

    protected function setUp(): void
    {
        $registry = self::bootKernel()->getContainer()->get('doctrine');
        self::assertInstanceOf(ManagerRegistry::class, $registry);
        $kernelEntityManager = $registry->getManager();
        self::assertInstanceOf(EntityManagerInterface::class, $kernelEntityManager);

        $configuration = clone $kernelEntityManager->getConfiguration();
        $configuration->setMetadataDriverImpl(new AttributeDriver([__DIR__.'/SchemaFixture']));
        $this->connection = $kernelEntityManager->getConnection();
        $this->connection->executeStatement("ATTACH DATABASE ':memory:' AS b");
        $this->entityManager = new EntityManager($this->connection, $configuration);
        (new SchemaTool($this->entityManager))->createSchema($this->entityManager->getMetadataFactory()->getAllMetadata());

        $this->encryptor = new AesGcmEncryptor(new EventDispatcher());
        $this->encryptor->setKeyProvider(new StaticKeyProvider('YBmNcBGfrZoayB+V254wdYa/abvxSUWJsjCtlMc1tRI=', 'integration'));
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

    public function testTablesOfOneNameInTwoSchemasAndQuotedNamesAreProcessedSeparately(): void
    {
        $platform = $this->connection->getDatabasePlatform();
        $quoteStrategy = $this->entityManager->getConfiguration()->getQuoteStrategy();
        $tables = [];
        foreach ($this->entityManager->getMetadataFactory()->getAllMetadata() as $metadata) {
            $table = $quoteStrategy->getTableName($metadata, $platform);
            // Unquoted and with its schema, whatever the SQL name; ORM 2 writes "b.person" as "b__person" on SQLite.
            $associatedData = (null === $metadata->getSchemaName() ? '' : $metadata->getSchemaName().'.').$metadata->getTableName().'.secret';
            $tables[$table] = [$quoteStrategy->getColumnName('id', $metadata, $platform), $quoteStrategy->getColumnName('secret', $metadata, $platform), $associatedData];
            $this->connection->executeStatement(sprintf('INSERT INTO %s (%s, %s) VALUES (1, ?), (2, ?)', $table, $tables[$table][0], $tables[$table][1]), [$table.' first', $table.' second']);
        }

        $tester = new CommandTester(new EncryptDatabaseCommand($this->encryptor, $this->registry(), new EncryptedFieldMetadataProvider([Encrypted::class])));
        self::assertSame(Command::SUCCESS, $tester->execute(['direction' => 'encrypt', '--force' => true]));
        self::assertStringContainsString('8 row(s) processed, 8 changed', $tester->getDisplay());
        self::assertStringContainsString('Processed b.person (2 rows, 2 changed)', $tester->getDisplay());

        self::assertEqualsCanonicalizing(['person.secret', 'b.person.secret', 'order.secret', 'UserAccount.secret'], array_column($tables, 2));
        foreach ($tables as $table => [$id, $column, $associatedData]) {
            $values = $this->connection->fetchFirstColumn(sprintf('SELECT %s FROM %s ORDER BY %s', $column, $table, $id));
            self::assertSame($associatedData, CiphertextEnvelope::decodeValue((string) $values[0])?->associatedData, $table);
            self::assertSame([$table.' first', $table.' second'], array_map(fn (mixed $value): ?string => $this->encryptor->decrypt((string) $value, $associatedData), $values));
        }

        self::assertSame(Command::SUCCESS, $tester->execute(['direction' => 'status']));
        self::assertMatchesRegularExpression('/b\.person\s+secret\s+gcm\s+integration\s+2\s/', $tester->getDisplay());
        self::assertMatchesRegularExpression('/order\s+group\s+gcm\s+integration\s+2\s/', $tester->getDisplay());
    }

    private function registry(): ManagerRegistry
    {
        $registry = $this->createStub(ManagerRegistry::class);
        $registry->method('getManager')->willReturn($this->entityManager);

        return $registry;
    }
}
