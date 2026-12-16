<?php

declare(strict_types=1);

namespace Kyzegs\DoctrineEncryptionBundle\Tests\Integration;

use Doctrine\Bundle\DoctrineBundle\DoctrineBundle;
use Kyzegs\DoctrineEncryptionBundle\DoctrineEncryptionBundle;
use Symfony\Bundle\FrameworkBundle\FrameworkBundle;
use Symfony\Bundle\TwigBundle\TwigBundle;
use Symfony\Component\Config\Loader\LoaderInterface;
use Symfony\Component\DependencyInjection\ContainerBuilder;
use Symfony\Component\HttpKernel\Kernel;

final class IntegrationKernel extends Kernel
{
    public const BLIND_INDEX_KEY = 'a-distinct-blind-index-test-key';
    public const FINANCIAL_KEY = 'k1m7c9QkTrZpN5u3l2l9Rr0b1JmM2y7zq0x8u6w4v2s=';

    public function __construct(
        string $environment,
        bool $debug,
        private readonly ?string $blindIndexKey = self::BLIND_INDEX_KEY,
        /** @var list<string> */
        private readonly array $retiredBlindIndexKeys = [],
        /** @var array<string, mixed> Replaces the doctrine_encryption options it names */
        private readonly array $encryptionConfig = [],
        /** @var (\Closure(ContainerBuilder): void)|null Registers services the configuration refers to */
        private readonly ?\Closure $registerServices = null,
    ) {
        parent::__construct($environment, $debug);
    }

    public function registerBundles(): iterable
    {
        return [new FrameworkBundle(), new DoctrineBundle(), new TwigBundle(), new DoctrineEncryptionBundle()];
    }

    public function registerContainerConfiguration(LoaderInterface $loader): void
    {
        $blindIndexKey = $this->blindIndexKey;
        $retiredBlindIndexKeys = $this->retiredBlindIndexKeys;
        $encryptionConfig = $this->encryptionConfig;
        $registerServices = $this->registerServices;

        $loader->load(static function (ContainerBuilder $container) use ($blindIndexKey, $retiredBlindIndexKeys, $encryptionConfig, $registerServices): void {
            $container->loadFromExtension('framework', [
                'secret' => 'test',
                'test' => true,
            ]);
            $container->loadFromExtension('doctrine', [
                'dbal' => ['url' => 'sqlite:///:memory:'],
                'orm' => [
                    'auto_mapping' => false,
                    'mappings' => [
                        'DoctrineEncryptionBundleTests' => [
                            'type' => 'attribute',
                            'dir' => __DIR__.'/Fixture',
                            'prefix' => 'Kyzegs\\DoctrineEncryptionBundle\\Tests\\Integration\\Fixture',
                            'is_bundle' => false,
                        ],
                    ],
                ],
            ]);
            $container->loadFromExtension('doctrine_encryption', array_filter($encryptionConfig + [
                'encrypt_key' => 'YBmNcBGfrZoayB+V254wdYa/abvxSUWJsjCtlMc1tRI=',
                'blind_index_key' => $blindIndexKey,
                'retired_blind_index_keys' => $retiredBlindIndexKeys,
                'key_id' => 'integration',
                'keys' => ['financial' => ['encrypt_key' => self::FINANCIAL_KEY, 'key_id' => 'financial']],
                'types' => ['user_iban' => ['type' => 'string', 'key' => 'financial', 'context' => 'user.iban']],
            ], static fn (mixed $value): bool => null !== $value));

            if ($registerServices instanceof \Closure) {
                $registerServices($container);
            }
        });
    }

    public function getCacheDir(): string
    {
        // The kernel is not booted in debug mode, so nothing invalidates a compiled container on its own.
        $sources = array_merge(
            [__FILE__, __DIR__.'/../../config/services.php', __DIR__.'/../../config/twig_services.php', __DIR__.'/../../src/DoctrineEncryptionBundle.php'],
            glob(__DIR__.'/Fixture/*.php') ?: [],
        );
        $fingerprint = implode('', array_map(static fn (string $file): string => (string) md5_file($file), $sources));

        return sys_get_temp_dir().'/kyzegs-doctrine-encryption-bundle/cache-'.md5($fingerprint.($this->blindIndexKey ?? 'no-blind-index-key').implode(',', $this->retiredBlindIndexKeys).serialize($this->encryptionConfig).($this->registerServices instanceof \Closure ? new \ReflectionFunction($this->registerServices) : ''));
    }

    public function getLogDir(): string
    {
        return sys_get_temp_dir().'/kyzegs-doctrine-encryption-bundle/log';
    }
}
