<?php

declare(strict_types=1);

namespace Kyzegs\DoctrineEncryptionBundle\Tests\Unit\DependencyInjection;

use Doctrine\ORM\Event\OnFlushEventArgs;
use Doctrine\Persistence\Event\LifecycleEventArgs;
use Kyzegs\DoctrineEncryptionBundle\DependencyInjection\DoctrineEncryptionExtension;
use Kyzegs\DoctrineEncryptionBundle\Encryptors\AesCbcEncryptor;
use Kyzegs\DoctrineEncryptionBundle\Encryptors\EncryptedJsonCodec;
use Kyzegs\DoctrineEncryptionBundle\Encryptors\EncryptorInterface;
use Kyzegs\DoctrineEncryptionBundle\Encryptors\EncryptorRegistry;
use Kyzegs\DoctrineEncryptionBundle\EventListener\DoctrineEncryptListener;
use Kyzegs\DoctrineEncryptionBundle\EventListener\DoctrineEncryptListenerInterface;
use Kyzegs\DoctrineEncryptionBundle\Exception\EncryptException;
use PHPUnit\Framework\TestCase;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\EventDispatcher\EventDispatcher;

final class DoctrineEncryptionExtensionTest extends TestCase
{
    private const ENCRYPT_KEY = 'YBmNcBGfrZoayB+V254wdYa/abvxSUWJsjCtlMc1tRI=';
    private const MEDICAL_KEY = 'TU1NTU1NTU1NTU1NTU1NTU1NTU1NTU1NTU1NTU1NTU0=';

    public function testRegistryEncryptsWithANamedKeyThatTheDefaultEncryptorDecrypts(): void
    {
        $registry = $this->service(EncryptorRegistry::class, [
            'keys' => ['medical' => ['encrypt_key' => self::MEDICAL_KEY, 'key_id' => 'medical-2026']],
        ]);

        $ciphertext = $registry->get('medical')->encrypt('diagnosis', 'notes');
        self::assertIsString($ciphertext);
        self::assertStringStartsWith('SSEB1:gcm:medical-2026:', $ciphertext);
        self::assertSame('diagnosis', $registry->get()->decrypt($ciphertext, 'notes'));
        self::assertStringStartsWith('SSEB1:gcm:2026:', (string) $registry->get()->encrypt('other', 'notes'));
    }

    public function testRegistryNamesTheConfiguredKeysForAnUnknownOne(): void
    {
        $registry = $this->service(EncryptorRegistry::class, [
            'keys' => ['medical' => ['encrypt_key' => self::MEDICAL_KEY, 'key_id' => 'medical-2026']],
        ]);

        $this->expectException(EncryptException::class);
        $this->expectExceptionMessage('No encryption key is named "billing". Configured names: "medical".');
        $registry->get('billing');
    }

    public function testRegistryRefusesANamedKeyForAnEncryptorWithoutKeyIds(): void
    {
        $registry = $this->service(EncryptorRegistry::class, [
            'encryptor_class' => AesCbcEncryptor::class,
            'keys' => ['medical' => ['encrypt_key' => self::MEDICAL_KEY, 'key_id' => 'medical-2026']],
        ]);

        self::assertInstanceOf(AesCbcEncryptor::class, $registry->get());

        $this->expectException(EncryptException::class);
        $this->expectExceptionMessage('has no withKeyId() method');
        $registry->get('medical');
    }

    public function testTheListenerEncryptsWithTheNamedKeys(): void
    {
        $listener = $this->service(DoctrineEncryptListenerInterface::class, [
            'keys' => ['medical' => ['encrypt_key' => self::MEDICAL_KEY, 'key_id' => 'medical-2026']],
        ]);

        // Autowired, so a custom listener_class receives it as well.
        $registry = (new \ReflectionProperty(DoctrineEncryptListener::class, 'encryptorRegistry'))->getValue($listener);
        self::assertInstanceOf(EncryptorRegistry::class, $registry);
        self::assertStringStartsWith('SSEB1:gcm:medical-2026:', (string) $registry->get('medical')->encrypt('diagnosis', 'notes'));
    }

    public function testStrictModeReachesTheEncryptorAndTheJsonCodec(): void
    {
        $encryptor = $this->service(EncryptorInterface::class, ['allow_plaintext' => false]);
        $codec = $this->service(EncryptedJsonCodec::class, ['allow_plaintext' => false]);

        try {
            $encryptor->decrypt('plain text');
            self::fail('Plaintext must be refused.');
        } catch (EncryptException) {
        }

        $this->expectException(EncryptException::class);
        $codec->decrypt(['plain' => 'array'], 'metadata', 'Record:metadata');
    }

    public function testDerivedValueKeysReachTheEncryptor(): void
    {
        $encryptor = $this->service(EncryptorInterface::class, ['derive_value_keys' => true]);

        self::assertStringStartsWith('SSEB1:gcm-hkdf:2026:', (string) $encryptor->encrypt('secret', 'notes'));
    }

    public function testIntegerKeyIdsWork(): void
    {
        $registry = $this->service(EncryptorRegistry::class, [
            'key_id' => 2026,
            'decryption_keys' => [2025 => self::MEDICAL_KEY],
            'keys' => ['medical' => ['encrypt_key' => self::MEDICAL_KEY, 'key_id' => 2027]],
        ]);

        self::assertStringStartsWith('SSEB1:gcm:2026:', (string) $registry->get()->encrypt('secret', 'notes'));
        self::assertStringStartsWith('SSEB1:gcm:2027:', (string) $registry->get('medical')->encrypt('secret', 'notes'));
    }

    public function testTheListenerHearsOnlyTheEventsItsClassHandles(): void
    {
        $events = static function (string $listenerClass): array {
            $container = new ContainerBuilder();
            (new DoctrineEncryptionExtension())->load([['encrypt_key' => self::ENCRYPT_KEY, 'enable_twig' => false, 'listener_class' => $listenerClass]], $container);

            return array_column($container->getDefinition(DoctrineEncryptListenerInterface::class)->getTag('doctrine.event_listener'), 'event');
        };

        self::assertSame(['postLoad', 'postUpdate', 'postPersist', 'onClear', 'onFlush'], $events(DoctrineEncryptListener::class));
        self::assertSame(['postLoad', 'postUpdate', 'onFlush'], $events(InterfaceOnlyListener::class));
    }

    /**
     * @template T of object
     *
     * @param class-string<T>      $id
     * @param array<string, mixed> $config
     *
     * @return T
     */
    private function service(string $id, array $config): object
    {
        $container = new ContainerBuilder();
        $container->register('event_dispatcher', EventDispatcher::class);
        $container->register('doctrine')->setSynthetic(true);
        (new DoctrineEncryptionExtension())->load([$config + ['encrypt_key' => self::ENCRYPT_KEY, 'key_id' => '2026', 'enable_twig' => false]], $container);
        $container->getDefinition($id)->setPublic(true);
        $container->compile();

        $service = $container->get($id);
        self::assertInstanceOf($id, $service);

        return $service;
    }
}

/** A listener_class written against the interface alone. */
final class InterfaceOnlyListener implements DoctrineEncryptListenerInterface
{
    public function onFlush(OnFlushEventArgs $args): void
    {
    }

    public function postUpdate(LifecycleEventArgs $args): void
    {
    }

    public function postLoad(LifecycleEventArgs $args): void
    {
    }
}
