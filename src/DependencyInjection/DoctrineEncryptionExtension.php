<?php

declare(strict_types=1);

namespace Kyzegs\DoctrineEncryptionBundle\DependencyInjection;

use Kyzegs\DoctrineEncryptionBundle\Encryptors\EncryptorInterface;
use Kyzegs\DoctrineEncryptionBundle\Event\EncryptEvents;
use Kyzegs\DoctrineEncryptionBundle\EventListener\DoctrineEncryptListener;
use Kyzegs\DoctrineEncryptionBundle\EventListener\DoctrineEncryptListenerInterface;
use Kyzegs\DoctrineEncryptionBundle\EventListener\EncryptEventListener;
use Kyzegs\DoctrineEncryptionBundle\Hashers\BlindIndexHasherInterface;
use Kyzegs\DoctrineEncryptionBundle\Key\KeyProviderInterface;
use Kyzegs\DoctrineEncryptionBundle\Key\KmsKeyProvider;
use Symfony\Component\Config\FileLocator;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\Definition;
use Symfony\Component\DependencyInjection\Extension\Extension;
use Symfony\Component\DependencyInjection\Loader\PhpFileLoader;
use Symfony\Component\DependencyInjection\Reference;

/**
 * This is the class that loads and manages your bundle configuration.
 *
 * @see http://symfony.com/doc/current/cookbook/bundles/extension.html
 */
final class DoctrineEncryptionExtension extends Extension
{
    public function load(array $configs, ContainerBuilder $container): void
    {
        $configuration = new Configuration();
        $config = $this->processConfiguration($configuration, $configs);

        self::loadProcessedConfig($config, $container);
    }

    /** @param array<string, mixed> $config */
    public static function loadProcessedConfig(array $config, ContainerBuilder $container): void
    {
        $loader = new PhpFileLoader($container, new FileLocator(__DIR__.'/../../config'));
        $loader->load('services.php');

        if ($container->hasParameter('encrypt_key')) {
            trigger_deprecation('DoctrineEncryptionBundle', 'v3.0.2', 'storing Doctrine Encryption Key in parameters is deprecated. Move to Config/Packages/doctrine_encryption.yaml');
            $encryptKey = $container->getParameter('encrypt_key');
        } else {
            $encryptKey = $config['encrypt_key'];
        }

        $container->setParameter('doctrine_encryption.encrypt_key', $encryptKey);
        $container->setParameter('doctrine_encryption.key_id', $config['key_id']);
        // Named keys are found by ID like retired ones, so the key provider holds them all in one map.
        $container->setParameter('doctrine_encryption.decryption_keys', $config['decryption_keys'] + array_column($config['keys'], 'encrypt_key', 'key_id'));
        $container->setParameter('doctrine_encryption.keys', array_map(static fn (array $key): string => $key['key_id'], $config['keys']));
        $container->setParameter('doctrine_encryption.types', $config['types']);
        $container->setParameter('doctrine_encryption.blind_index_key', $config['blind_index_key']);
        $container->setParameter('doctrine_encryption.retired_blind_index_keys', $config['retired_blind_index_keys']);
        $container->setParameter('doctrine_encryption.default_associated_data', $config['default_associated_data']);
        $container->setParameter('doctrine_encryption.allow_legacy_cbc', $config['allow_legacy_cbc']);
        $container->setParameter('doctrine_encryption.verify_associated_data', $config['verify_associated_data']);
        $container->setParameter('doctrine_encryption.allow_plaintext', $config['allow_plaintext']);
        $container->setParameter('doctrine_encryption.derive_value_keys', $config['derive_value_keys']);
        $container->setParameter('doctrine_encryption.listener_class', $config['listener_class']);
        $container->setParameter('doctrine_encryption.encryptor_class', $config['encryptor_class']);
        $container->setParameter('doctrine_encryption.annotation_classes', $config['annotation_classes']);
        $container->setParameter('doctrine_encryption.is_disabled', $config['is_disabled']);

        if (isset($config['kms'])) {
            $container->register(KeyProviderInterface::class, KmsKeyProvider::class)->setArguments([
                new Reference($config['kms']['client']),
                $config['kms']['key_id'],
                '%doctrine_encryption.encrypt_key%',
                '%doctrine_encryption.key_id%',
                '%doctrine_encryption.decryption_keys%',
            ]);

            // Blind index keys are no encryption keys, so they are unwrapped through closures the hasher calls on first use.
            $lazyKey = static fn (string $wrappedKey): Definition => (new Definition(\Closure::class, [$wrappedKey]))
                ->setFactory([new Reference(KeyProviderInterface::class), 'lazyKey']);
            $container->getDefinition(BlindIndexHasherInterface::class)->setArguments([
                empty($config['blind_index_key']) ? null : $lazyKey($config['blind_index_key']),
                array_map($lazyKey, $config['retired_blind_index_keys']),
            ]);
        }

        if (null !== $config['key_provider_service']) {
            $container->removeDefinition(KeyProviderInterface::class);
            $container->setAlias(KeyProviderInterface::class, $config['key_provider_service']);
        }

        if (null !== $config['encryptor_service']) {
            $container->removeDefinition(EncryptorInterface::class);
            // Public like the definition it replaces, which the bundle's boot() fetches for the DBAL types.
            $container->setAlias(EncryptorInterface::class, $config['encryptor_service'])->setPublic(true);
        }

        $doctrineListener = new Definition($config['listener_class']);
        $doctrineListener
            ->setAutowired(true)
            ->setArgument('$isDisabled', $config['is_disabled'])
        ;

        $listenerConstructor = (new \ReflectionClass($config['listener_class']))->getConstructor();
        foreach ($listenerConstructor?->getParameters() ?? [] as $parameter) {
            if ('annotationArray' === $parameter->getName()) {
                $doctrineListener->setArgument('$annotationArray', $config['annotation_classes']);
                break;
            }
        }

        $encryptEventListener = new Definition(EncryptEventListener::class);
        $encryptEventListener
            ->setAutowired(true)
            ->setArgument('$isDisabled', $config['is_disabled'])
        ;

        foreach ($config['connections'] as $connectionName) {
            $doctrineListener->addTag('doctrine.event_listener', [
                'event' => 'postLoad',
                'priority' => 500,
                'connection' => $connectionName,
            ]);

            $doctrineListener->addTag('doctrine.event_listener', [
                'event' => 'postUpdate',
                'priority' => 500,
                'connection' => $connectionName,
            ]);

            // A custom listener_class may implement only DoctrineEncryptListenerInterface.
            foreach (['postPersist', 'onClear'] as $event) {
                if (method_exists($config['listener_class'], $event)) {
                    $doctrineListener->addTag('doctrine.event_listener', [
                        'event' => $event,
                        'priority' => 500,
                        'connection' => $connectionName,
                    ]);
                }
            }

            $doctrineListener->addTag('doctrine.event_listener', [
                'event' => 'onFlush',
                'priority' => 500,
                'connection' => $connectionName,
            ]);
        }

        $encryptEventListener->addTag('kernel.event_listener', [
            'event' => EncryptEvents::ENCRYPT,
            'method' => 'encrypt',
        ]);
        $encryptEventListener->addTag('kernel.event_listener', [
            'event' => EncryptEvents::DECRYPT,
            'method' => 'decrypt',
        ]);
        $encryptEventListener->addTag('kernel.event_listener', [
            'event' => EncryptEvents::LEGACY_ENCRYPT,
            'method' => 'encrypt',
        ]);
        $encryptEventListener->addTag('kernel.event_listener', [
            'event' => EncryptEvents::LEGACY_DECRYPT,
            'method' => 'decrypt',
        ]);

        $container->addDefinitions([
            DoctrineEncryptListenerInterface::class => $doctrineListener,
            EncryptEventListener::class => $encryptEventListener,
        ]);
        $container->setAlias(DoctrineEncryptListener::class, DoctrineEncryptListenerInterface::class);

        // Check if Twig is available
        if ($config['enable_twig'] && class_exists(\Twig\Environment::class)) {
            $loader->load('twig_services.php');
        }
    }
}
