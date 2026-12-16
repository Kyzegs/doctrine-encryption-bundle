<?php

declare(strict_types=1);

namespace Kyzegs\DoctrineEncryptionBundle;

use Kyzegs\DoctrineEncryptionBundle\DependencyInjection\Configuration;
use Kyzegs\DoctrineEncryptionBundle\DependencyInjection\DoctrineEncryptionExtension;
use Kyzegs\DoctrineEncryptionBundle\Encryptors\EncryptorInterface;
use Kyzegs\DoctrineEncryptionBundle\Encryptors\EncryptorRegistry;
use Kyzegs\DoctrineEncryptionBundle\Types\EncryptedTextType;
use Kyzegs\DoctrineEncryptionBundle\Types\EncryptedType;
use Symfony\Component\Config\Definition\Configurator\DefinitionConfigurator;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\DependencyInjection\ContainerInterface;
use Symfony\Component\DependencyInjection\Loader\Configurator\ContainerConfigurator;
use Symfony\Component\HttpKernel\Bundle\AbstractBundle;

class DoctrineEncryptionBundle extends AbstractBundle
{
    public function configure(DefinitionConfigurator $definition): void
    {
        Configuration::configure($definition->rootNode());
    }

    /** @param array<string, mixed> $config */
    public function loadExtension(array $config, ContainerConfigurator $configurator, ContainerBuilder $container): void
    {
        DoctrineEncryptionExtension::loadProcessedConfig($config, $container);
    }

    public function prependExtension(ContainerConfigurator $configurator, ContainerBuilder $container): void
    {
        if (!$container->hasExtension('doctrine')) {
            return;
        }

        // Prepended rather than appended, so an application declaring the same type name keeps its own.
        $container->prependExtensionConfig('doctrine', [
            'dbal' => ['types' => [EncryptedTextType::NAME => EncryptedTextType::class]],
        ]);

        // Doctrine registers the types declared there when it first connects, which may follow boot(), so one named like
        // a configured encrypted type would silently replace it.
        $declared = array_merge(...array_map(static fn (array $config): array => array_keys($config['dbal']['types'] ?? []), $container->getExtensionConfig('doctrine')));
        $configured = array_merge(...array_map(static fn (array $config): array => array_keys($config['types'] ?? []), $container->getExtensionConfig('doctrine_encryption')));
        if ([] !== $clashes = array_intersect($configured, $declared)) {
            throw new \InvalidArgumentException(sprintf('The encrypted type "%s" is declared under "doctrine.dbal.types" as well. Choose another name under "doctrine_encryption.types".', reset($clashes)));
        }
    }

    public function boot(): void
    {
        parent::boot();

        if ($this->container instanceof ContainerInterface && $this->container->has(EncryptorInterface::class)) {
            $encryptor = $this->container->get(EncryptorInterface::class);
            EncryptedTextType::setEncryptor($encryptor instanceof EncryptorInterface ? $encryptor : null);
            $encryptors = $this->container->get(EncryptorRegistry::class);
            if ($encryptors instanceof EncryptorRegistry) {
                /** @var array<string, array{type: string, key: ?string, context: ?string}> $types */
                $types = $this->container->getParameter('doctrine_encryption.types');
                EncryptedType::register($encryptors, $types);
            }
        }
    }

    public function shutdown(): void
    {
        EncryptedTextType::setEncryptor(null);
        EncryptedType::unsetEncryptors();

        parent::shutdown();
    }
}
