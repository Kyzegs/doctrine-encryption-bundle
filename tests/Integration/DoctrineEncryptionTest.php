<?php

declare(strict_types=1);

namespace Kyzegs\DoctrineEncryptionBundle\Tests\Integration;

use Doctrine\Common\EventManager;
use Doctrine\DBAL\Exception\UniqueConstraintViolationException;
use Doctrine\ORM\EntityManager;
use Doctrine\ORM\EntityManagerInterface;
use Doctrine\ORM\Events;
use Doctrine\ORM\Tools\SchemaTool;
use Doctrine\Persistence\ManagerRegistry;
use Kyzegs\DoctrineEncryptionBundle\Attribute\Encrypted;
use Kyzegs\DoctrineEncryptionBundle\BlindIndex\BlindIndexQueryHelper;
use Kyzegs\DoctrineEncryptionBundle\Command\EncryptDatabaseCommand;
use Kyzegs\DoctrineEncryptionBundle\Encryptors\AesGcmEncryptor;
use Kyzegs\DoctrineEncryptionBundle\Encryptors\EncryptedJsonCodec;
use Kyzegs\DoctrineEncryptionBundle\Exception\EncryptException;
use Kyzegs\DoctrineEncryptionBundle\Key\StaticKeyProvider;
use Kyzegs\DoctrineEncryptionBundle\Mapping\EncryptedFieldMetadataProvider;
use Kyzegs\DoctrineEncryptionBundle\Tests\Integration\Fixture\EncryptedContact;
use Kyzegs\DoctrineEncryptionBundle\Tests\Integration\Fixture\EncryptedRecord;
use Kyzegs\DoctrineEncryptionBundle\Tests\Integration\Fixture\InheritedContact;
use Kyzegs\DoctrineEncryptionBundle\Tests\Integration\Fixture\UniqueAccount;
use Kyzegs\DoctrineEncryptionBundle\Twig\EncryptExtension;
use Symfony\Bundle\FrameworkBundle\Test\KernelTestCase;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Tester\CommandTester;
use Symfony\Component\EventDispatcher\EventDispatcher;
use Symfony\Component\HttpKernel\KernelInterface;

final class DoctrineEncryptionTest extends KernelTestCase
{
    private EntityManagerInterface $entityManager;

    protected function setUp(): void
    {
        $kernel = self::bootKernel();
        $registry = $kernel->getContainer()->get('doctrine');
        self::assertInstanceOf(ManagerRegistry::class, $registry);
        $entityManager = $registry->getManager();
        self::assertInstanceOf(EntityManagerInterface::class, $entityManager);
        $this->entityManager = $entityManager;
        // encrypt:database walks every mapped entity, so every table has to exist.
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

    public function testInsertHydrateAndUpdateKeepPlaintextInEntityAndCiphertextInDatabase(): void
    {
        $record = new EncryptedRecord();
        $record->secret = 'First Secret';
        $record->mappedSecret = 'Mapped Secret';
        $record->contact = new EncryptedContact('Embedded Secret');
        $this->entityManager->persist($record);
        $this->entityManager->flush();

        self::assertSame('First Secret', $record->secret);
        self::assertSame(hash_hmac('sha256', 'first secret', 'a-distinct-blind-index-test-key'), $record->secretLookup);

        $raw = $this->entityManager->getConnection()->fetchAssociative('SELECT secret_value, mapped_secret, contact_token, secret_lookup FROM encrypted_record WHERE id = ?', [$record->id]);
        self::assertIsArray($raw);
        self::assertStringStartsWith('SSEB1:gcm:integration:', $raw['secret_value']);
        self::assertStringEndsWith('<ENC>', $raw['secret_value']);
        self::assertStringStartsWith('SSEB1:gcm:integration:', $raw['mapped_secret']);
        self::assertStringStartsWith('SSEB1:gcm:integration:', $raw['contact_token']);
        self::assertSame($record->secretLookup, $raw['secret_lookup']);

        $id = $record->id;
        $this->entityManager->clear();
        $loaded = $this->entityManager->find(EncryptedRecord::class, $id);
        self::assertInstanceOf(EncryptedRecord::class, $loaded);
        self::assertSame('First Secret', $loaded->secret);
        self::assertSame('Mapped Secret', $loaded->mappedSecret);
        self::assertSame('Embedded Secret', $loaded->contact->token);

        $loaded->secret = 'Second Secret';
        $this->entityManager->flush();
        self::assertSame('Second Secret', $loaded->secret);

        $updated = $this->entityManager->getConnection()->fetchOne('SELECT secret_value FROM encrypted_record WHERE id = ?', [$id]);
        self::assertIsString($updated);
        self::assertNotSame($raw['secret_value'], $updated);
    }

    public function testUnchangedEntityIsNotRewrittenOnASubsequentFlush(): void
    {
        $record = new EncryptedRecord();
        $record->secret = 'Stable Secret';
        $record->mappedSecret = 'Stable Mapped Secret';
        $record->contact = new EncryptedContact('Stable Embedded Secret');
        $record->metadata = ['stable' => true];
        $this->entityManager->persist($record);
        $this->entityManager->flush();

        $connection = $this->entityManager->getConnection();
        $afterInsert = $connection->fetchAssociative('SELECT secret_value, metadata FROM encrypted_record WHERE id = ?', [$record->id]);

        $this->entityManager->flush();
        $afterNoOpFlush = $connection->fetchAssociative('SELECT secret_value, metadata FROM encrypted_record WHERE id = ?', [$record->id]);

        self::assertSame($afterInsert, $afterNoOpFlush);
        self::assertSame('Stable Secret', $record->secret);
        self::assertSame(['stable' => true], $record->metadata);
    }

    public function testEmptyStringSurvivesAnOrmRoundTrip(): void
    {
        $record = new EncryptedRecord();
        $record->secret = '';
        $record->mappedSecret = 'Mapped Secret';
        $record->contact = new EncryptedContact('Embedded Secret');
        $this->entityManager->persist($record);
        $this->entityManager->flush();

        $id = $record->id;
        $this->entityManager->clear();

        $loaded = $this->entityManager->find(EncryptedRecord::class, $id);
        self::assertInstanceOf(EncryptedRecord::class, $loaded);
        self::assertSame('', $loaded->secret);
    }

    public function testBlindIndexIsBuiltForFieldsInheritedFromAMappedSuperclass(): void
    {
        $contact = new InheritedContact();
        $contact->setEmail('Person@Example.COM');
        $this->entityManager->persist($contact);
        $this->entityManager->flush();

        self::assertSame(
            hash_hmac('sha256', 'person@example.com', 'a-distinct-blind-index-test-key'),
            $contact->getEmailLookup(),
        );

        $raw = $this->entityManager->getConnection()->fetchAssociative('SELECT email, email_lookup FROM inherited_contact WHERE id = ?', [$contact->id]);
        self::assertIsArray($raw);
        self::assertIsString($raw['email']);
        self::assertStringStartsWith('SSEB1:gcm:integration:', $raw['email']);
        self::assertSame($contact->getEmailLookup(), $raw['email_lookup']);
    }

    public function testQueryHelperBuildsLookupsFromTheMapping(): void
    {
        $record = new EncryptedRecord();
        $record->secret = 'Findable Secret';
        $record->mappedSecret = 'Mapped Secret';
        $record->contact = new EncryptedContact('Embedded Secret');
        $this->entityManager->persist($record);
        $this->entityManager->flush();
        $id = $record->id;
        $this->entityManager->clear();

        $helper = self::getContainer()->get(BlindIndexQueryHelper::class);
        self::assertInstanceOf(BlindIndexQueryHelper::class, $helper);

        // The caller states the encrypted field it searches on and never repeats the normalizer.
        $criteria = $helper->criteria(EncryptedRecord::class, 'secret', '  findable SECRET  ');
        self::assertSame(['secretLookup' => hash_hmac('sha256', 'findable secret', 'a-distinct-blind-index-test-key')], $criteria);

        $found = $this->entityManager->getRepository(EncryptedRecord::class)->findOneBy($criteria);
        self::assertInstanceOf(EncryptedRecord::class, $found);
        self::assertSame($id, $found->id);
        self::assertSame('Findable Secret', $found->secret);

        self::assertSame($criteria['secretLookup'], $helper->hash(EncryptedRecord::class, 'secretLookup', 'Findable Secret'));
        self::assertNull($helper->hash(EncryptedRecord::class, 'secretLookup', null));
    }

    public function testQueryHelperRejectsFieldsThatAreNotBlindIndexes(): void
    {
        $helper = self::getContainer()->get(BlindIndexQueryHelper::class);
        self::assertInstanceOf(BlindIndexQueryHelper::class, $helper);

        $this->expectException(EncryptException::class);
        $this->expectExceptionMessage('No blind index on');
        $helper->criteria(EncryptedRecord::class, 'mappedSecret', 'anything');
    }

    public function testDatabaseCommandDecryptsAndEncryptsInBatches(): void
    {
        $record = new EncryptedRecord();
        $record->secret = 'Command Secret';
        $record->mappedSecret = 'Mapped Command Secret';
        $record->contact = new EncryptedContact('Embedded Command Secret');
        $this->entityManager->persist($record);
        $this->entityManager->flush();

        $command = self::getContainer()->get(EncryptDatabaseCommand::class);
        self::assertInstanceOf(EncryptDatabaseCommand::class, $command);
        $tester = new CommandTester($command);

        self::assertSame(Command::SUCCESS, $tester->execute([
            'direction' => 'decrypt',
            '--force' => true,
            '--batch-size' => 1,
        ]));
        self::assertSame('Command Secret', $this->entityManager->getConnection()->fetchOne('SELECT secret_value FROM encrypted_record'));
        self::assertSame('Embedded Command Secret', $this->entityManager->getConnection()->fetchOne('SELECT contact_token FROM encrypted_record'));

        self::assertSame(Command::SUCCESS, $tester->execute([
            'direction' => 'encrypt',
            '--force' => true,
            '--batch-size' => 1,
        ]));
        $encrypted = $this->entityManager->getConnection()->fetchOne('SELECT secret_value FROM encrypted_record');
        self::assertIsString($encrypted);
        self::assertStringStartsWith('SSEB1:gcm:integration:', $encrypted);
        $embeddedEncrypted = $this->entityManager->getConnection()->fetchOne('SELECT contact_token FROM encrypted_record');
        self::assertIsString($embeddedEncrypted);
        self::assertStringStartsWith('SSEB1:gcm:integration:', $embeddedEncrypted);
    }

    public function testDatabaseCommandEncryptLeavesExistingCiphertextUntouched(): void
    {
        $record = new EncryptedRecord();
        $record->secret = 'Already Encrypted';
        $record->mappedSecret = 'Mapped Secret';
        $record->contact = new EncryptedContact('Embedded Secret');
        $record->metadata = ['already' => 'encrypted'];
        $this->entityManager->persist($record);
        $this->entityManager->flush();

        $connection = $this->entityManager->getConnection();
        $before = $connection->fetchAssociative('SELECT * FROM encrypted_record WHERE id = ?', [$record->id]);

        $command = self::getContainer()->get(EncryptDatabaseCommand::class);
        self::assertInstanceOf(EncryptDatabaseCommand::class, $command);
        self::assertSame(Command::SUCCESS, (new CommandTester($command))->execute(['direction' => 'encrypt', '--force' => true]));

        self::assertSame($before, $connection->fetchAssociative('SELECT * FROM encrypted_record WHERE id = ?', [$record->id]));
    }

    public function testDatabaseCommandEncryptsPlaintextInStrictMode(): void
    {
        $record = new EncryptedRecord();
        $record->secret = 'Strict Secret';
        $record->mappedSecret = 'Strict Mapped Secret';
        $record->contact = new EncryptedContact('Strict Embedded Secret');
        $record->metadata = ['strict' => true];
        $this->entityManager->persist($record);
        $this->entityManager->flush();

        $command = self::getContainer()->get(EncryptDatabaseCommand::class);
        self::assertInstanceOf(EncryptDatabaseCommand::class, $command);
        self::assertSame(Command::SUCCESS, (new CommandTester($command))->execute(['direction' => 'decrypt', '--force' => true]));

        // One value stays encrypted, so the strict run meets both kinds.
        $strictEncryptor = $this->strictEncryptor();
        $encryptedMappedSecret = $strictEncryptor->encrypt('Strict Mapped Secret', 'mappedSecret');
        $connection = $this->entityManager->getConnection();
        $connection->update('encrypted_record', ['mapped_secret' => $encryptedMappedSecret], ['id' => $record->id]);

        $registry = self::getContainer()->get('doctrine');
        self::assertInstanceOf(ManagerRegistry::class, $registry);
        $strictCommand = new EncryptDatabaseCommand(
            $strictEncryptor,
            $registry,
            new EncryptedFieldMetadataProvider([Encrypted::class]),
            new EncryptedJsonCodec($strictEncryptor, false),
        );
        self::assertSame(Command::SUCCESS, (new CommandTester($strictCommand))->execute(['direction' => 'encrypt', '--force' => true]));

        $row = $connection->fetchAssociative('SELECT secret_value, mapped_secret, contact_token, metadata FROM encrypted_record WHERE id = ?', [$record->id]);
        self::assertIsArray($row);
        self::assertSame($encryptedMappedSecret, $row['mapped_secret']);
        self::assertSame('Strict Secret', $strictEncryptor->decrypt($row['secret_value'], 'secret'));
        self::assertSame('Strict Embedded Secret', $strictEncryptor->decrypt($row['contact_token'], 'contact.token'));
        self::assertSame(['strict' => true], (new EncryptedJsonCodec($strictEncryptor, false))->decrypt(json_decode($row['metadata'], true, 512, \JSON_THROW_ON_ERROR), 'metadata', 'metadata'));
    }

    public function testDatabaseCommandDryRunSurfacesUnreadableCiphertextWithoutWriting(): void
    {
        $record = new EncryptedRecord();
        $record->secret = 'Dry Run Secret';
        $record->mappedSecret = 'Dry Run Mapped Secret';
        $record->contact = new EncryptedContact('Dry Run Embedded Secret');
        $this->entityManager->persist($record);
        $this->entityManager->flush();

        // A value bound to another field is what a rename without rotation leaves behind.
        $connection = $this->entityManager->getConnection();
        $connection->executeStatement('UPDATE encrypted_record SET mapped_secret = secret_value WHERE id = ?', [$record->id]);
        $before = $connection->fetchAssociative('SELECT * FROM encrypted_record WHERE id = ?', [$record->id]);

        $command = self::getContainer()->get(EncryptDatabaseCommand::class);
        self::assertInstanceOf(EncryptDatabaseCommand::class, $command);

        try {
            (new CommandTester($command))->execute(['direction' => 'rotate', '--dry-run' => true]);
            self::fail('A dry run must read every value, so a misbound one has to fail it.');
        } catch (EncryptException $exception) {
            self::assertStringContainsString('verify_associated_data', $exception->getMessage());
        }

        self::assertSame($before, $connection->fetchAssociative('SELECT * FROM encrypted_record WHERE id = ?', [$record->id]));
    }

    public function testJsonArraysStayPlaintextInEntityAndEncryptedInDatabase(): void
    {
        $record = new EncryptedRecord();
        $record->secret = 'Secret';
        $record->mappedSecret = 'Mapped Secret';
        $record->contact = new EncryptedContact('Embedded Secret');
        $record->metadata = ['ticket' => 42, 'labels' => ['private', 'urgent']];
        $record->mappedMetadata = ['provider' => ['id' => 'abc']];
        $this->entityManager->persist($record);
        $this->entityManager->flush();

        self::assertSame(['ticket' => 42, 'labels' => ['private', 'urgent']], $record->metadata);
        self::assertSame(['provider' => ['id' => 'abc']], $record->mappedMetadata);

        $raw = $this->entityManager->getConnection()->fetchAssociative('SELECT metadata, mapped_metadata FROM encrypted_record WHERE id = ?', [$record->id]);
        self::assertIsArray($raw);
        self::assertIsString($raw['metadata']);
        self::assertIsString($raw['mapped_metadata']);
        $metadataWrapper = json_decode($raw['metadata'], true, 512, \JSON_THROW_ON_ERROR);
        $mappedWrapper = json_decode($raw['mapped_metadata'], true, 512, \JSON_THROW_ON_ERROR);
        self::assertSame(1, $metadataWrapper['__doctrine_encrypted']['version']);
        self::assertStringEndsWith('<ENC>', $metadataWrapper['__doctrine_encrypted']['ciphertext']);
        self::assertSame(1, $mappedWrapper['__doctrine_encrypted']['version']);

        $id = $record->id;
        $this->entityManager->clear();
        $loaded = $this->entityManager->find(EncryptedRecord::class, $id);
        self::assertInstanceOf(EncryptedRecord::class, $loaded);
        self::assertSame(['ticket' => 42, 'labels' => ['private', 'urgent']], $loaded->metadata);
        self::assertSame(['provider' => ['id' => 'abc']], $loaded->mappedMetadata);

        $loaded->metadata = ['updated' => true];
        $this->entityManager->flush();
        self::assertSame(['updated' => true], $loaded->metadata);
    }

    public function testPlaintextJsonRemainsReadableAndEncryptsAfterChange(): void
    {
        $record = new EncryptedRecord();
        $record->secret = 'Secret';
        $record->mappedSecret = 'Mapped Secret';
        $record->contact = new EncryptedContact('Embedded Secret');
        $this->entityManager->persist($record);
        $this->entityManager->flush();

        $this->entityManager->getConnection()->update('encrypted_record', ['metadata' => json_encode(['legacy' => true], \JSON_THROW_ON_ERROR)], ['id' => $record->id]);
        $id = $record->id;
        $this->entityManager->clear();

        $loaded = $this->entityManager->find(EncryptedRecord::class, $id);
        self::assertInstanceOf(EncryptedRecord::class, $loaded);
        self::assertSame(['legacy' => true], $loaded->metadata);

        $loaded->secret = 'Changed Secret';
        $this->entityManager->flush();
        self::assertSame(json_encode(['legacy' => true], \JSON_THROW_ON_ERROR), $this->entityManager->getConnection()->fetchOne('SELECT metadata FROM encrypted_record WHERE id = ?', [$id]));

        $loaded->metadata = ['legacy' => false];
        $this->entityManager->flush();
        $raw = $this->entityManager->getConnection()->fetchOne('SELECT metadata FROM encrypted_record WHERE id = ?', [$id]);
        self::assertIsString($raw);
        self::assertArrayHasKey('__doctrine_encrypted', json_decode($raw, true, 512, \JSON_THROW_ON_ERROR));
    }

    public function testDatabaseCommandTransformsJsonArrays(): void
    {
        $record = new EncryptedRecord();
        $record->secret = 'Secret';
        $record->mappedSecret = 'Mapped Secret';
        $record->contact = new EncryptedContact('Embedded Secret');
        $record->metadata = ['rotate' => ['me']];
        $this->entityManager->persist($record);
        $this->entityManager->flush();

        $command = self::getContainer()->get(EncryptDatabaseCommand::class);
        self::assertInstanceOf(EncryptDatabaseCommand::class, $command);
        $tester = new CommandTester($command);

        self::assertSame(Command::SUCCESS, $tester->execute(['direction' => 'decrypt', '--force' => true]));
        $plaintext = $this->entityManager->getConnection()->fetchOne('SELECT metadata FROM encrypted_record');
        self::assertIsString($plaintext);
        self::assertSame(['rotate' => ['me']], json_decode($plaintext, true, 512, \JSON_THROW_ON_ERROR));

        self::assertSame(Command::SUCCESS, $tester->execute(['direction' => 'encrypt', '--force' => true]));
        $encrypted = $this->entityManager->getConnection()->fetchOne('SELECT metadata FROM encrypted_record');
        self::assertIsString($encrypted);
        self::assertArrayHasKey('__doctrine_encrypted', json_decode($encrypted, true, 512, \JSON_THROW_ON_ERROR));

        self::assertSame(Command::SUCCESS, $tester->execute(['direction' => 'rotate', '--force' => true]));
        // Already written under the current key, so rotation reads it and leaves it alone.
        self::assertSame($encrypted, $this->entityManager->getConnection()->fetchOne('SELECT metadata FROM encrypted_record'));

        self::assertSame(Command::SUCCESS, $tester->execute(['direction' => 'decrypt', '--force' => true]));
        $decrypted = $this->entityManager->getConnection()->fetchOne('SELECT metadata FROM encrypted_record');
        self::assertIsString($decrypted);
        self::assertSame(['rotate' => ['me']], json_decode($decrypted, true, 512, \JSON_THROW_ON_ERROR));
    }

    public function testFlushRetriedAfterAFailureEncryptsThePlaintextOnce(): void
    {
        $this->entityManager->persist(new UniqueAccount('taken', 'First Secret'));
        $this->entityManager->flush();
        $this->entityManager->clear();

        $account = new UniqueAccount('taken', 'Retry Secret', ['retry' => true]);
        $this->entityManager->persist($account);

        try {
            $this->entityManager->flush();
            self::fail('The username is taken.');
        } catch (UniqueConstraintViolationException) {
        }

        // The failed flush closed the entity manager, which put the plaintext back.
        self::assertSame('Retry Secret', $account->secret);
        self::assertSame(['retry' => true], $account->data);
        $account->username = 'free';
        $registry = self::getContainer()->get('doctrine');
        self::assertInstanceOf(ManagerRegistry::class, $registry);
        $entityManager = $registry->resetManager();
        self::assertInstanceOf(EntityManagerInterface::class, $entityManager);
        $entityManager->persist($account);
        $entityManager->flush();

        self::assertSame('Retry Secret', $account->secret);
        self::assertSame(['retry' => true], $account->data);
        $helper = self::getContainer()->get(BlindIndexQueryHelper::class);
        self::assertInstanceOf(BlindIndexQueryHelper::class, $helper);
        self::assertSame($helper->hash(UniqueAccount::class, 'secretLookup', 'Retry Secret'), $account->secretLookup);

        $entityManager->clear();
        $loaded = $entityManager->find(UniqueAccount::class, $account->id);
        self::assertInstanceOf(UniqueAccount::class, $loaded);
        self::assertSame('Retry Secret', $loaded->secret);
        self::assertSame(['retry' => true], $loaded->data);
        self::assertSame($account->secretLookup, $loaded->secretLookup);

        $account = new UniqueAccount('taken', 'Stale Secret');
        $entityManager->persist($account);

        try {
            $entityManager->flush();
            self::fail('The username is taken.');
        } catch (UniqueConstraintViolationException) {
        }

        $account->username = 'other';
        $account->secret = 'Changed Secret';
        $entityManager = $registry->resetManager();
        self::assertInstanceOf(EntityManagerInterface::class, $entityManager);
        $entityManager->persist($account);
        $entityManager->flush();
        $entityManager->clear();

        self::assertSame('Changed Secret', $entityManager->find(UniqueAccount::class, $account->id)?->secret);
    }

    public function testValueCopiedFromAnEntityWhoseFlushFailedIsEncryptedOnce(): void
    {
        $this->entityManager->persist(new UniqueAccount('taken', 'First Secret'));
        $account = new UniqueAccount('mine', 'Old Secret');
        $this->entityManager->persist($account);
        $this->entityManager->flush();
        $this->entityManager->clear();

        $edited = $this->entityManager->find(UniqueAccount::class, $account->id);
        self::assertInstanceOf(UniqueAccount::class, $edited);
        $edited->secret = 'New Secret';
        $edited->data = ['new' => true];
        $edited->username = 'taken';

        try {
            $this->entityManager->flush();
            self::fail('The username is taken.');
        } catch (UniqueConstraintViolationException) {
        }

        // What a re-rendered form, a copy onto a freshly loaded entity or ORM 2's merge() does with the edited entity.
        $registry = self::getContainer()->get('doctrine');
        self::assertInstanceOf(ManagerRegistry::class, $registry);
        $entityManager = $registry->resetManager();
        self::assertInstanceOf(EntityManagerInterface::class, $entityManager);
        $fresh = $entityManager->find(UniqueAccount::class, $account->id);
        self::assertInstanceOf(UniqueAccount::class, $fresh);
        $fresh->secret = $edited->secret;
        $fresh->data = $edited->data;
        $entityManager->flush();
        $entityManager->clear();

        $loaded = $entityManager->find(UniqueAccount::class, $account->id);
        self::assertInstanceOf(UniqueAccount::class, $loaded);
        self::assertSame('New Secret', $loaded->secret);
        self::assertSame(['new' => true], $loaded->data);
    }

    public function testFlushRetriedAfterAnotherOnFlushListenerFailedEncryptsThePlaintextOnce(): void
    {
        $failOnce = new class {
            public bool $failed = false;

            public function onFlush(): void
            {
                if (!$this->failed) {
                    $this->failed = true;

                    throw new \RuntimeException('Failed in onFlush.');
                }
            }
        };
        // Runs after the bundle's listener, and an exception there leaves the entity manager open.
        $this->entityManager->getEventManager()->addEventListener(Events::onFlush, $failOnce);
        $account = new UniqueAccount('mine', 'Retry Secret', ['retry' => true]);
        $this->entityManager->persist($account);

        try {
            $this->entityManager->flush();
            self::fail('The listener throws.');
        } catch (\RuntimeException) {
        }

        self::assertTrue($this->entityManager->isOpen());
        $this->entityManager->flush();
        self::assertSame('Retry Secret', $account->secret);
        $this->entityManager->clear();

        $loaded = $this->entityManager->find(UniqueAccount::class, $account->id);
        self::assertInstanceOf(UniqueAccount::class, $loaded);
        self::assertSame('Retry Secret', $loaded->secret);
        self::assertSame(['retry' => true], $loaded->data);
    }

    public function testClearingAnotherEntityManagerDuringAFlushKeepsTheRestoredPlaintextUnchanged(): void
    {
        $entityManager = $this->entityManager;
        $eventManager = $entityManager->getEventManager();
        self::assertInstanceOf(EventManager::class, $eventManager);
        $other = new EntityManager($entityManager->getConnection(), $entityManager->getConfiguration(), $eventManager);
        $eventManager->addEventListener(Events::onFlush, new class($other) {
            public function __construct(private readonly EntityManagerInterface $other)
            {
            }

            public function onFlush(): void
            {
                $this->other->clear();
            }
        });
        $account = new UniqueAccount('mine', 'Secret', ['plain' => true]);
        $entityManager->persist($account);
        $entityManager->flush();

        self::assertSame('Secret', $account->secret);
        $unitOfWork = $entityManager->getUnitOfWork();
        $unitOfWork->computeChangeSets();
        // The unit of work knows the plaintext as well, so the next flush writes nothing.
        self::assertSame([], $unitOfWork->getEntityChangeSet($account));
    }

    public function testOptionalTwigExtensionIsRegistered(): void
    {
        $extension = self::getContainer()->get(EncryptExtension::class);

        self::assertInstanceOf(EncryptExtension::class, $extension);
        self::assertSame('plain text', $extension->decryptFilter('plain text'));
    }

    private function strictEncryptor(): AesGcmEncryptor
    {
        $encryptor = new AesGcmEncryptor(new EventDispatcher());
        $encryptor->setKeyProvider(new StaticKeyProvider('YBmNcBGfrZoayB+V254wdYa/abvxSUWJsjCtlMc1tRI=', 'integration'));
        $encryptor->setPlaintextAllowed(false);

        return $encryptor;
    }
}
