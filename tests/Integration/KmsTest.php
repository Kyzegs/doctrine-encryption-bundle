<?php

declare(strict_types=1);

namespace Kyzegs\DoctrineEncryptionBundle\Tests\Integration;

use Doctrine\ORM\EntityManagerInterface;
use Doctrine\ORM\Tools\SchemaTool;
use Doctrine\Persistence\ManagerRegistry;
use Kyzegs\DoctrineEncryptionBundle\BlindIndex\BlindIndexQueryHelper;
use Kyzegs\DoctrineEncryptionBundle\Tests\Integration\Fixture\IndexedPerson;
use Symfony\Bundle\FrameworkBundle\Test\KernelTestCase;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\HttpKernel\KernelInterface;
use Symfony\Component\KeyManagement\DataKeyGeneratorInterface;
use Symfony\Component\KeyManagement\Test\InMemoryKms;

/**
 * Runs with every key wrapped by a KMS master key, as configured with "kms".
 */
final class KmsTest extends KernelTestCase
{
    private const MASTER_KEY = 'alias/app-key';
    private const ENCRYPT_KEY = 'YBmNcBGfrZoayB+V254wdYa/abvxSUWJsjCtlMc1tRI=';
    private const RETIRED_KEY = 'an-earlier-blind-index-test-key';

    protected function setUp(): void
    {
        if (!interface_exists(DataKeyGeneratorInterface::class)) {
            self::markTestSkipped('Requires symfony/key-management.');
        }
    }

    protected function tearDown(): void
    {
        parent::tearDown();
        restore_exception_handler();
    }

    /** @param array{environment?: string, debug?: bool} $options */
    protected static function createKernel(array $options = []): KernelInterface
    {
        // The same name as the kernel's client, so it unwraps what this one wraps.
        $kms = new InMemoryKms('integration');
        $wrap = static fn (string $key): string => base64_encode($kms->wrapDataKey(self::MASTER_KEY, $key)->blob);

        return new IntegrationKernel($options['environment'] ?? 'test', false, null, [], [
            'kms' => ['client' => 'app.kms', 'key_id' => self::MASTER_KEY],
            'key_id' => 2026,
            'encrypt_key' => $wrap(base64_decode(self::ENCRYPT_KEY, true)),
            'blind_index_key' => $wrap(IntegrationKernel::BLIND_INDEX_KEY),
            'retired_blind_index_keys' => [$wrap(self::RETIRED_KEY)],
        ], static function (ContainerBuilder $container): void {
            // Public, so the test can count the calls it served.
            $container->register('app.kms', InMemoryKms::class)->setArguments(['integration'])->setPublic(true);
        });
    }

    public function testUnwrapsEachKeyOncePerProcessAndOnlyWhenUsed(): void
    {
        self::bootKernel();
        $kms = self::getContainer()->get('app.kms');
        self::assertInstanceOf(InMemoryKms::class, $kms);
        self::assertSame(0, $kms->calls);

        $registry = self::getContainer()->get('doctrine');
        self::assertInstanceOf(ManagerRegistry::class, $registry);
        $entityManager = $registry->getManager();
        self::assertInstanceOf(EntityManagerInterface::class, $entityManager);
        (new SchemaTool($entityManager))->createSchema([$entityManager->getClassMetadata(IndexedPerson::class)]);
        self::assertSame(0, $kms->calls);

        foreach (['First@Example.com', 'Second@Example.com'] as $email) {
            $person = new IndexedPerson();
            $person->email = $email;
            $entityManager->persist($person);
            $entityManager->flush();
        }
        $entityManager->clear();
        // The encryption key and the current blind index key.
        self::assertSame(2, $kms->calls);

        $connection = $entityManager->getConnection();
        self::assertStringStartsWith('SSEB1:gcm:2026:', (string) $connection->fetchOne('SELECT email FROM indexed_person WHERE id = ?', [$person->id]));
        self::assertSame(hash_hmac('sha256', 'Second@example.com', IntegrationKernel::BLIND_INDEX_KEY), $connection->fetchOne('SELECT email_lookup FROM indexed_person WHERE id = ?', [$person->id]));

        $helper = self::getContainer()->get(BlindIndexQueryHelper::class);
        self::assertInstanceOf(BlindIndexQueryHelper::class, $helper);
        for ($i = 0; $i < 2; ++$i) {
            $found = $entityManager->getRepository(IndexedPerson::class)->findOneBy($helper->criteria(IndexedPerson::class, 'email', 'Second@EXAMPLE.com'));
            self::assertInstanceOf(IndexedPerson::class, $found);
            self::assertSame('Second@Example.com', $found->email);
            $entityManager->clear();
        }

        // Lookups add the retired blind index key, once.
        self::assertSame(3, $kms->calls);
    }
}
