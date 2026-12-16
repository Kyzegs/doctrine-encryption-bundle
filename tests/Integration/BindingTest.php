<?php

declare(strict_types=1);

namespace Kyzegs\DoctrineEncryptionBundle\Tests\Integration;

use Doctrine\DBAL\Connection;
use Doctrine\ORM\EntityManagerInterface;
use Doctrine\ORM\Tools\SchemaTool;
use Doctrine\Persistence\ManagerRegistry;
use Kyzegs\DoctrineEncryptionBundle\Attribute\Encrypted;
use Kyzegs\DoctrineEncryptionBundle\Command\EncryptDatabaseCommand;
use Kyzegs\DoctrineEncryptionBundle\Encryptors\AesGcmEncryptor;
use Kyzegs\DoctrineEncryptionBundle\Encryptors\CiphertextEnvelope;
use Kyzegs\DoctrineEncryptionBundle\Encryptors\EncryptedJsonCodec;
use Kyzegs\DoctrineEncryptionBundle\Exception\EncryptException;
use Kyzegs\DoctrineEncryptionBundle\Key\StaticKeyProvider;
use Kyzegs\DoctrineEncryptionBundle\Mapping\EncryptedFieldMetadataProvider;
use Kyzegs\DoctrineEncryptionBundle\Tests\Integration\Fixture\BoundAnimal;
use Kyzegs\DoctrineEncryptionBundle\Tests\Integration\Fixture\BoundCar;
use Kyzegs\DoctrineEncryptionBundle\Tests\Integration\Fixture\BoundCat;
use Kyzegs\DoctrineEncryptionBundle\Tests\Integration\Fixture\BoundDog;
use Kyzegs\DoctrineEncryptionBundle\Tests\Integration\Fixture\BoundSecret;
use Kyzegs\DoctrineEncryptionBundle\Tests\Integration\Fixture\CompositeBoundSecret;
use Symfony\Bundle\FrameworkBundle\Test\KernelTestCase;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Tester\CommandTester;
use Symfony\Component\EventDispatcher\EventDispatcher;
use Symfony\Component\HttpKernel\KernelInterface;

final class BindingTest extends KernelTestCase
{
    private const FIRST_ID = '0b9c3c8e-4f6a-4d1e-9a51-2f7d8c1e0a01';
    private const SECOND_ID = '0b9c3c8e-4f6a-4d1e-9a51-2f7d8c1e0a02';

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

    public function testValuesAreBoundToTheirTableAndRow(): void
    {
        $this->entityManager->persist(new BoundSecret(self::FIRST_ID, 'First Secret', 'First Note', ['first' => true]));
        $this->entityManager->flush();

        $row = $this->connection->fetchAssociative('SELECT secret, note, data FROM bound_secret');
        self::assertIsArray($row);
        self::assertSame('bound_secret.secret#'.self::FIRST_ID, $this->associatedData($row['secret']));
        self::assertSame('bound_secret.note', $this->associatedData($row['note']));
        self::assertSame('bound_secret.data#'.self::FIRST_ID, $this->associatedData(json_decode($row['data'], true, 512, \JSON_THROW_ON_ERROR)['__doctrine_encrypted']['ciphertext']));

        $this->entityManager->clear();
        $loaded = $this->entityManager->find(BoundSecret::class, self::FIRST_ID);
        self::assertInstanceOf(BoundSecret::class, $loaded);
        self::assertSame(['First Secret', 'First Note', ['first' => true]], [$loaded->secret, $loaded->note, $loaded->data]);
    }

    public function testCiphertextCopiedToAnotherRowDoesNotDecrypt(): void
    {
        $this->entityManager->persist(new BoundSecret(self::FIRST_ID, 'First Secret', 'First Note'));
        $this->entityManager->persist(new BoundSecret(self::SECOND_ID, 'Second Secret', 'Second Note'));
        $this->entityManager->flush();
        $this->entityManager->clear();

        // Bound to the table alone, a note reads from any row of it.
        $this->connection->executeStatement('UPDATE bound_secret SET note = (SELECT note FROM bound_secret WHERE id = ?) WHERE id = ?', [self::FIRST_ID, self::SECOND_ID]);
        self::assertSame('First Note', $this->entityManager->find(BoundSecret::class, self::SECOND_ID)?->note);
        $this->entityManager->clear();

        $this->connection->executeStatement('UPDATE bound_secret SET secret = (SELECT secret FROM bound_secret WHERE id = ?) WHERE id = ?', [self::FIRST_ID, self::SECOND_ID]);

        $this->expectException(EncryptException::class);
        $this->expectExceptionMessage('is bound to "bound_secret.secret#'.self::FIRST_ID.'"');
        $this->entityManager->find(BoundSecret::class, self::SECOND_ID);
    }

    public function testCiphertextCopiedToAnotherTableDoesNotDecrypt(): void
    {
        $this->entityManager->persist(new BoundSecret(self::FIRST_ID, 'Secret', 'Note'));
        $this->entityManager->persist(new CompositeBoundSecret('tenant', 1, 'Secret', 'Other Note'));
        $this->entityManager->flush();
        $this->entityManager->clear();

        // Both fields are named "note", which alone would let the value read from either table.
        $this->connection->executeStatement('UPDATE composite_bound_secret SET note = (SELECT note FROM bound_secret)');

        $this->expectException(EncryptException::class);
        $this->expectExceptionMessage('is bound to "bound_secret.note"');
        $this->entityManager->find(CompositeBoundSecret::class, ['tenant' => 'tenant', 'number' => 1]);
    }

    public function testEveryPartOfACompositeIdentifierIsBound(): void
    {
        // Encoding each part keeps ("a,1", 2) apart from ("a", "1,2").
        $this->entityManager->persist(new CompositeBoundSecret('a,1', 2, 'First Secret'));
        $this->entityManager->persist(new CompositeBoundSecret('a,1', 3, 'Second Secret'));
        $this->entityManager->flush();
        $this->entityManager->clear();

        $secret = $this->connection->fetchOne('SELECT secret FROM composite_bound_secret WHERE number = 2');
        self::assertIsString($secret);
        self::assertSame('composite_bound_secret.secret#a%2C1,2', $this->associatedData($secret));
        self::assertSame('First Secret', $this->entityManager->find(CompositeBoundSecret::class, ['tenant' => 'a,1', 'number' => 2])?->secret);
        $this->entityManager->clear();

        $this->connection->executeStatement('UPDATE composite_bound_secret SET secret = ? WHERE number = 3', [$secret]);

        $this->expectException(EncryptException::class);
        $this->entityManager->find(CompositeBoundSecret::class, ['tenant' => 'a,1', 'number' => 3]);
    }

    public function testEncryptDatabasePagesThroughACompositeIdentifier(): void
    {
        foreach ([['a', 10], ['b', 1], ['a', 2], ['a,1', 2]] as [$tenant, $number]) {
            $this->entityManager->persist(new CompositeBoundSecret($tenant, $number, $tenant.'/'.$number));
        }
        $this->entityManager->flush();
        $this->entityManager->clear();

        $command = self::getContainer()->get(EncryptDatabaseCommand::class);
        self::assertInstanceOf(EncryptDatabaseCommand::class, $command);
        $tester = new CommandTester($command);
        self::assertSame(Command::SUCCESS, $tester->execute(['direction' => 'decrypt', '--force' => true, '--batch-size' => 1]));
        self::assertStringContainsString('Processed composite_bound_secret (4 rows, 4 changed)', $tester->getDisplay());
        self::assertSame(['a/2', 'a/10', 'a,1/2', 'b/1'], $this->connection->fetchFirstColumn('SELECT secret FROM composite_bound_secret ORDER BY tenant, number'));

        self::assertSame(Command::SUCCESS, $tester->execute(['direction' => 'encrypt', '--force' => true, '--batch-size' => 1]));
        self::assertSame('a,1/2', $this->entityManager->find(CompositeBoundSecret::class, ['tenant' => 'a,1', 'number' => 2])?->secret);
    }

    public function testAUuidIdentifierIsBoundRegardlessOfCase(): void
    {
        $this->entityManager->persist(new BoundSecret(strtoupper(self::FIRST_ID), 'Secret', 'Note'));
        $this->entityManager->flush();
        $this->entityManager->clear();

        $secret = $this->connection->fetchOne('SELECT secret FROM bound_secret');
        self::assertIsString($secret);
        self::assertSame('bound_secret.secret#'.self::FIRST_ID, $this->associatedData($secret));

        // As SQL Server returns a GUID it was given in lower case.
        $this->connection->executeStatement('UPDATE bound_secret SET id = ?', [self::FIRST_ID]);
        self::assertSame('Secret', $this->entityManager->find(BoundSecret::class, self::FIRST_ID)?->secret);
    }

    public function testInheritedFieldsAreBoundToTheTableHoldingTheirColumn(): void
    {
        $dog = new BoundDog(self::FIRST_ID, 'Rex');
        $dog->note = 'Good dog';
        $cat = new BoundCat(self::SECOND_ID, 'Tom');
        $cat->note = 'Aloof cat';
        $car = new BoundCar(self::FIRST_ID, 'AB-123');
        $car->vin = 'VIN123';
        $this->entityManager->persist($dog);
        $this->entityManager->persist($cat);
        $this->entityManager->persist($car);
        $this->entityManager->flush();

        $animals = $this->connection->fetchAllAssociativeIndexed('SELECT id, name, dog_note, cat_note FROM bound_animal');
        self::assertSame('bound_animal.name#'.self::FIRST_ID, $this->associatedData($animals[self::FIRST_ID]['name']));
        self::assertSame('bound_animal.note', $this->associatedData($animals[self::FIRST_ID]['dog_note']));
        self::assertSame('bound_animal.note', $this->associatedData($animals[self::SECOND_ID]['cat_note']));
        self::assertSame('bound_vehicle.plate#'.self::FIRST_ID, $this->associatedData((string) $this->connection->fetchOne('SELECT plate FROM bound_vehicle')));
        self::assertSame('bound_car.vin', $this->associatedData((string) $this->connection->fetchOne('SELECT vin FROM bound_car')));

        // encrypt:database finds the same associated data from the rows, and each of the two note columns.
        $command = self::getContainer()->get(EncryptDatabaseCommand::class);
        self::assertInstanceOf(EncryptDatabaseCommand::class, $command);
        $tester = new CommandTester($command);
        self::assertSame(Command::SUCCESS, $tester->execute(['direction' => 'decrypt', '--force' => true]));
        self::assertSame(
            [self::FIRST_ID => ['name' => 'Rex', 'dog_note' => 'Good dog', 'cat_note' => null], self::SECOND_ID => ['name' => 'Tom', 'dog_note' => null, 'cat_note' => 'Aloof cat']],
            $this->connection->fetchAllAssociativeIndexed('SELECT id, name, dog_note, cat_note FROM bound_animal ORDER BY id'),
        );
        self::assertSame(['AB-123', 'VIN123'], $this->connection->fetchNumeric('SELECT plate, vin FROM bound_vehicle JOIN bound_car USING (id)'));
        self::assertSame(Command::SUCCESS, $tester->execute(['direction' => 'encrypt', '--force' => true]));

        $this->entityManager->clear();
        $loadedDog = $this->entityManager->find(BoundAnimal::class, self::FIRST_ID);
        self::assertInstanceOf(BoundDog::class, $loadedDog);
        self::assertSame(['Rex', 'Good dog'], [$loadedDog->name, $loadedDog->note]);
        $loadedCat = $this->entityManager->find(BoundCat::class, self::SECOND_ID);
        self::assertSame(['Tom', 'Aloof cat'], [$loadedCat?->name, $loadedCat?->note]);
        $loadedCar = $this->entityManager->find(BoundCar::class, self::FIRST_ID);
        self::assertSame(['AB-123', 'VIN123'], [$loadedCar?->plate, $loadedCar?->vin]);
    }

    public function testSwitchingTheBindingRotatesLikeARename(): void
    {
        $this->entityManager->persist(new BoundSecret(self::FIRST_ID, 'Secret', 'Note', ['data' => true]));
        $this->entityManager->flush();
        $this->entityManager->clear();

        // What the columns held while the fields were bound to their name alone.
        $encryptor = $this->encryptor();
        $this->connection->update('bound_secret', [
            'secret' => $encryptor->encrypt('Secret', 'secret'),
            'note' => $encryptor->encrypt('Note', 'note'),
            'data' => json_encode((new EncryptedJsonCodec($encryptor))->encrypt(['data' => true], 'data', 'data'), \JSON_THROW_ON_ERROR),
        ], ['id' => self::FIRST_ID]);

        try {
            $this->entityManager->find(BoundSecret::class, self::FIRST_ID);
            self::fail('A value bound to the field name alone must not read as bound to the row.');
        } catch (EncryptException $exception) {
            self::assertStringContainsString('verify_associated_data', $exception->getMessage());
        }
        $this->entityManager->clear();

        $migrating = $this->encryptor();
        $migrating->setAssociatedDataVerified(false);
        $registry = self::getContainer()->get('doctrine');
        self::assertInstanceOf(ManagerRegistry::class, $registry);
        $command = new EncryptDatabaseCommand($migrating, $registry, new EncryptedFieldMetadataProvider([Encrypted::class]));
        $tester = new CommandTester($command);
        self::assertSame(Command::SUCCESS, $tester->execute(['direction' => 'rotate', '--force' => true]));
        self::assertStringContainsString('1 row(s) processed, 1 changed', $tester->getDisplay());

        $loaded = $this->entityManager->find(BoundSecret::class, self::FIRST_ID);
        self::assertInstanceOf(BoundSecret::class, $loaded);
        self::assertSame(['Secret', 'Note', ['data' => true]], [$loaded->secret, $loaded->note, $loaded->data]);
    }

    private function associatedData(string $ciphertext): string
    {
        $envelope = CiphertextEnvelope::decodeValue($ciphertext);
        self::assertNotNull($envelope);

        return $envelope->associatedData;
    }

    private function encryptor(): AesGcmEncryptor
    {
        $encryptor = new AesGcmEncryptor(new EventDispatcher());
        $encryptor->setKeyProvider(new StaticKeyProvider('YBmNcBGfrZoayB+V254wdYa/abvxSUWJsjCtlMc1tRI=', 'integration'));

        return $encryptor;
    }
}
