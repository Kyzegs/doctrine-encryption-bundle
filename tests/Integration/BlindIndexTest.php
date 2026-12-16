<?php

declare(strict_types=1);

namespace Kyzegs\DoctrineEncryptionBundle\Tests\Integration;

use Doctrine\ORM\EntityManagerInterface;
use Doctrine\ORM\Tools\SchemaTool;
use Doctrine\Persistence\ManagerRegistry;
use Kyzegs\DoctrineEncryptionBundle\BlindIndex\BlindIndexMetadataProvider;
use Kyzegs\DoctrineEncryptionBundle\BlindIndex\BlindIndexQueryHelper;
use Kyzegs\DoctrineEncryptionBundle\Command\BlindIndexDatabaseCommand;
use Kyzegs\DoctrineEncryptionBundle\EventListener\DoctrineEncryptListener;
use Kyzegs\DoctrineEncryptionBundle\EventListener\DoctrineEncryptListenerInterface;
use Kyzegs\DoctrineEncryptionBundle\Hashers\HmacBlindIndexHasher;
use Kyzegs\DoctrineEncryptionBundle\Tests\Integration\Fixture\EncryptedContact;
use Kyzegs\DoctrineEncryptionBundle\Tests\Integration\Fixture\EncryptedRecord;
use Kyzegs\DoctrineEncryptionBundle\Tests\Integration\Fixture\IndexedEmployee;
use Kyzegs\DoctrineEncryptionBundle\Tests\Integration\Fixture\IndexedPerson;
use Kyzegs\DoctrineEncryptionBundle\Tests\Integration\Fixture\InheritedContact;
use Symfony\Bundle\FrameworkBundle\Test\KernelTestCase;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Tester\CommandTester;
use Symfony\Component\HttpKernel\KernelInterface;

/**
 * Runs with a retired blind index key configured, as an application does midway through a key rotation.
 */
final class BlindIndexTest extends KernelTestCase
{
    private const RETIRED_KEY = 'an-earlier-blind-index-test-key';

    private EntityManagerInterface $entityManager;

    protected function setUp(): void
    {
        $kernel = self::bootKernel();
        $registry = $kernel->getContainer()->get('doctrine');
        self::assertInstanceOf(ManagerRegistry::class, $registry);
        $entityManager = $registry->getManager();
        self::assertInstanceOf(EntityManagerInterface::class, $entityManager);
        $this->entityManager = $entityManager;
        // encrypt:blind-index walks every mapped entity, so every table has to exist.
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
        return new IntegrationKernel($options['environment'] ?? 'test', false, IntegrationKernel::BLIND_INDEX_KEY, [self::RETIRED_KEY]);
    }

    public function testRowsHashedUnderARetiredKeyStayFindableUntilRebuiltAndAfterwards(): void
    {
        $contact = new InheritedContact();
        $contact->setEmail('Rotated@Example.com');
        $this->entityManager->persist($contact);
        $this->entityManager->flush();
        $id = $contact->id;

        // What a row written before the key switch holds.
        $connection = $this->entityManager->getConnection();
        $connection->executeStatement('UPDATE inherited_contact SET email_lookup = ? WHERE id = ?', [hash_hmac('sha256', 'rotated@example.com', self::RETIRED_KEY), $id]);
        $this->entityManager->clear();

        $helper = self::getContainer()->get(BlindIndexQueryHelper::class);
        self::assertInstanceOf(BlindIndexQueryHelper::class, $helper);
        $current = hash_hmac('sha256', 'rotated@example.com', IntegrationKernel::BLIND_INDEX_KEY);

        $criteria = $helper->criteria(InheritedContact::class, 'email', 'ROTATED@example.com');
        self::assertSame(['emailLookup' => [$current, hash_hmac('sha256', 'rotated@example.com', self::RETIRED_KEY)]], $criteria);
        self::assertSame($id, $this->entityManager->getRepository(InheritedContact::class)->findOneBy($criteria)?->id);
        self::assertSame($current, $helper->hash(InheritedContact::class, 'emailLookup', 'rotated@example.com'));
        self::assertSame(['emailLookup' => null], $helper->criteria(InheritedContact::class, 'email', null));

        $found = $this->entityManager->createQueryBuilder()
            ->select('contact')->from(InheritedContact::class, 'contact')
            ->where('contact.emailLookup IN (:hashes)')
            ->setParameter('hashes', $helper->hashes(InheritedContact::class, 'emailLookup', 'rotated@example.com'))
            ->getQuery()->getResult();
        self::assertIsArray($found);
        self::assertCount(1, $found);
        $this->entityManager->clear();

        $this->runBlindIndexCommand();
        self::assertSame($current, $connection->fetchOne('SELECT email_lookup FROM inherited_contact WHERE id = ?', [$id]));

        // The configuration after the retired key is removed.
        $registry = self::getContainer()->get('doctrine');
        self::assertInstanceOf(ManagerRegistry::class, $registry);
        $metadataProvider = self::getContainer()->get(BlindIndexMetadataProvider::class);
        self::assertInstanceOf(BlindIndexMetadataProvider::class, $metadataProvider);
        $withoutRetiredKey = new BlindIndexQueryHelper($registry, $metadataProvider, new HmacBlindIndexHasher(IntegrationKernel::BLIND_INDEX_KEY));
        $criteria = $withoutRetiredKey->criteria(InheritedContact::class, 'email', 'rotated@example.com');
        self::assertSame(['emailLookup' => $current], $criteria);
        self::assertSame($id, $this->entityManager->getRepository(InheritedContact::class)->findOneBy($criteria)?->id);
    }

    public function testAFlushFillsAMissingHashButLeavesAnExistingOneToTheCommand(): void
    {
        $record = new EncryptedRecord();
        $record->secret = 'Repaired Secret';
        $record->mappedSecret = 'Mapped Secret';
        $record->contact = new EncryptedContact('Embedded Secret');
        $this->entityManager->persist($record);
        $this->entityManager->flush();
        $connection = $this->entityManager->getConnection();
        $current = hash_hmac('sha256', 'repaired secret', IntegrationKernel::BLIND_INDEX_KEY);

        // What a row written under a retired key, or before the index was mapped, holds.
        foreach ([['stale', 'stale'], [null, $current]] as [$stored, $expected]) {
            $connection->executeStatement('UPDATE encrypted_record SET secret_lookup = ? WHERE id = ?', [$stored, $record->id]);
            $this->entityManager->clear();
            $loaded = $this->entityManager->find(EncryptedRecord::class, $record->id);
            self::assertInstanceOf(EncryptedRecord::class, $loaded);
            // Changes a field the index does not read.
            $loaded->metadata = ['touched' => $stored];
            $this->entityManager->flush();

            self::assertSame($expected, $connection->fetchOne('SELECT secret_lookup FROM encrypted_record WHERE id = ?', [$record->id]));
        }

        $this->entityManager->clear();
        $this->runBlindIndexCommand();
        self::assertSame($current, $connection->fetchOne('SELECT secret_lookup FROM encrypted_record WHERE id = ?', [$record->id]));
    }

    public function testAnEntityLoadedWhileTheListenerWasDisabledKeepsItsHashes(): void
    {
        $record = new EncryptedRecord();
        $record->secret = 'Loaded Secret';
        $record->mappedSecret = 'Mapped Secret';
        $record->contact = new EncryptedContact('Embedded Secret');
        $this->entityManager->persist($record);
        $this->entityManager->flush();
        $connection = $this->entityManager->getConnection();
        $connection->executeStatement('UPDATE encrypted_record SET secret_lookup = NULL WHERE id = ?', [$record->id]);
        $this->entityManager->clear();

        $listener = self::getContainer()->get(DoctrineEncryptListenerInterface::class);
        self::assertInstanceOf(DoctrineEncryptListener::class, $listener);
        $listener->setIsDisabled(true);
        $loaded = $this->entityManager->find(EncryptedRecord::class, $record->id);
        $listener->setIsDisabled(false);
        self::assertInstanceOf(EncryptedRecord::class, $loaded);
        // It holds the ciphertext, whose hash would find nothing.
        $loaded->metadata = ['touched' => true];
        $this->entityManager->flush();

        self::assertNull($connection->fetchOne('SELECT secret_lookup FROM encrypted_record WHERE id = ?', [$record->id]));
    }

    public function testCommandWalksAnInheritanceHierarchyOnceAndFillsSubclassIndexes(): void
    {
        $person = new IndexedPerson();
        $person->email = 'Someone@Example.COM';
        $employee = new IndexedEmployee();
        $employee->email = 'Staff@BÜCHER.example';
        $this->entityManager->persist($person);
        $this->entityManager->persist($employee);
        $this->entityManager->flush();

        $connection = $this->entityManager->getConnection();
        $connection->executeStatement('UPDATE indexed_person SET email_lookup = NULL, domain_lookup = NULL');
        $this->entityManager->clear();

        self::assertStringContainsString('2 entity/entities processed', $this->runBlindIndexCommand());

        $domainKey = hash_hkdf('sha256', IntegrationKernel::BLIND_INDEX_KEY, 32, 'kyzegs/doctrine-encryption/blind-index/v1/employee_domain');
        self::assertSame(
            [
                ['email_lookup' => hash_hmac('sha256', 'Someone@example.com', IntegrationKernel::BLIND_INDEX_KEY), 'domain_lookup' => null],
                ['email_lookup' => hash_hmac('sha256', 'Staff@xn--bcher-kva.example', IntegrationKernel::BLIND_INDEX_KEY), 'domain_lookup' => hash_hmac('sha256', 'xn--bcher-kva.example', $domainKey)],
            ],
            $connection->fetchAllAssociative('SELECT email_lookup, domain_lookup FROM indexed_person ORDER BY id'),
        );

        $helper = self::getContainer()->get(BlindIndexQueryHelper::class);
        self::assertInstanceOf(BlindIndexQueryHelper::class, $helper);
        // A search on just the domain.
        $found = $this->entityManager->getRepository(IndexedEmployee::class)->findBy(['domainLookup' => $helper->hashes(IndexedEmployee::class, 'domainLookup', 'bücher.EXAMPLE')]);
        self::assertCount(1, $found);
        self::assertSame($employee->id, $found[0]->id);
    }

    private function runBlindIndexCommand(): string
    {
        $command = self::getContainer()->get(BlindIndexDatabaseCommand::class);
        self::assertInstanceOf(BlindIndexDatabaseCommand::class, $command);
        $tester = new CommandTester($command);
        self::assertSame(Command::SUCCESS, $tester->execute(['--force' => true, '--batch-size' => 1]));

        return $tester->getDisplay();
    }
}
