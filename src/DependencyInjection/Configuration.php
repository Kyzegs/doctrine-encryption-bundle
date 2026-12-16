<?php

declare(strict_types=1);

namespace Kyzegs\DoctrineEncryptionBundle\DependencyInjection;

use Kyzegs\DoctrineEncryptionBundle\Annotations\Encrypted as LegacyEncrypted;
use Kyzegs\DoctrineEncryptionBundle\Attribute\Encrypted;
use Kyzegs\DoctrineEncryptionBundle\Encryptors\AesGcmEncryptor;
use Kyzegs\DoctrineEncryptionBundle\Encryptors\EncryptorInterface;
use Kyzegs\DoctrineEncryptionBundle\EventListener\DoctrineEncryptListener;
use Kyzegs\DoctrineEncryptionBundle\EventListener\DoctrineEncryptListenerInterface;
use Symfony\Component\Config\Definition\Builder\ArrayNodeDefinition;
use Symfony\Component\Config\Definition\Builder\TreeBuilder;
use Symfony\Component\Config\Definition\ConfigurationInterface;
use Symfony\Component\KeyManagement\DataKeyGeneratorInterface;

/**
 * This is the class that validates and merges configuration from your app/config files.
 *
 * To learn more see {@link http://symfony.com/doc/current/cookbook/bundles/configuration.html}
 */
final class Configuration implements ConfigurationInterface
{
    public function getConfigTreeBuilder(): TreeBuilder
    {
        $treeBuilder = new TreeBuilder('doctrine_encryption');

        self::configure($treeBuilder->getRootNode());

        return $treeBuilder;
    }

    public static function configure(ArrayNodeDefinition $rootNode): void
    {
        // YAML reads "key_id: 2026" as an integer, which the key provider's string key IDs would refuse.
        $stringKeyId = static fn (mixed $keyId): mixed => is_int($keyId) ? (string) $keyId : $keyId;

        $rootNode
            ->children()
                ->scalarNode('encrypt_key')->defaultNull()->end()
                ->scalarNode('key_provider_service')->defaultNull()->end()
                ->arrayNode('kms')
                    ->info('Unwrap encrypt_key, decryption_keys, keys.*.encrypt_key, blind_index_key and retired_blind_index_keys through symfony/key-management, each once per process on first use. Each value is the base64 "wrapped" output of "key-management:generate-data-key". To move a key already in use, wrap its current value instead (for example with DataKeyGeneratorInterface::wrapDataKey()): the 32 base64-decoded bytes of an encryption key, but the exact bytes of the configured blind_index_key string, so existing ciphertext and blind index hashes stay valid.')
                    ->children()
                        ->scalarNode('client')->isRequired()->cannotBeEmpty()->info('ID of a DataKeyGeneratorInterface service, such as "key_management.aws" for the key_management client named "aws".')->end()
                        ->scalarNode('key_id')->isRequired()->cannotBeEmpty()->info('The KMS master key that wrapped the configured keys, such as "alias/app-key".')->end()
                    ->end()
                    ->validate()
                        ->ifTrue(static fn (): bool => !interface_exists(DataKeyGeneratorInterface::class))
                        ->thenInvalid('The "kms" option requires the "symfony/key-management" package. Try running "composer require symfony/key-management".')
                    ->end()
                ->end()
                ->scalarNode('key_id')->defaultValue('default')->cannotBeEmpty()->beforeNormalization()->always($stringKeyId)->end()->end()
                ->arrayNode('decryption_keys')
                    ->useAttributeAsKey('id')
                    ->scalarPrototype()->cannotBeEmpty()->end()
                    ->defaultValue([])
                ->end()
                ->arrayNode('keys')
                    ->info('Further current keys, by name, for fields that encrypt with a key of their own. Decryption finds every key by its ID.')
                    ->useAttributeAsKey('name')
                    ->arrayPrototype()
                        ->children()
                            ->scalarNode('encrypt_key')->defaultNull()->info('Required unless "key_provider_service" resolves the key ID.')->end()
                            ->scalarNode('key_id')->isRequired()->cannotBeEmpty()->beforeNormalization()->always($stringKeyId)->end()->end()
                        ->end()
                    ->end()
                ->end()
                ->arrayNode('types')
                    ->info('Further encrypted Doctrine types, by name, for columns encrypted with a named key or bound to a context of their own. Every built-in type is available as "encrypted_<type>" already.')
                    ->useAttributeAsKey('name')
                    ->arrayPrototype()
                        ->children()
                            ->scalarNode('type')->isRequired()->cannotBeEmpty()->info('The Doctrine type of the plaintext, such as "string", "date_immutable" or a custom type.')->end()
                            ->scalarNode('key')->defaultNull()->info('The name of a key under "keys". The default key when omitted.')->end()
                            ->scalarNode('context')->defaultNull()->info('The associated data a value is bound to, so it cannot be read through another type. "type:<name>" when omitted.')->end()
                        ->end()
                    ->end()
                ->end()
                ->scalarNode('blind_index_key')
                    ->defaultValue(null)
                    ->info('Required only when an entity maps a blind index. Must differ from "encrypt_key".')
                ->end()
                ->arrayNode('retired_blind_index_keys')
                    ->info('Earlier blind index keys. Lookups still match rows hashed under them; remove one once encrypt:blind-index has run.')
                    ->scalarPrototype()->cannotBeEmpty()->end()
                    ->defaultValue([])
                ->end()
                ->scalarNode('default_associated_data')->defaultValue(null)->end()
                ->booleanNode('allow_legacy_cbc')
                    ->defaultFalse()
                    ->info('Permit reads of unauthenticated AES-CBC ciphertext while migrating. Rotate, then disable.')
                ->end()
                ->booleanNode('verify_associated_data')
                    ->defaultTrue()
                    ->info('Require a ciphertext to be read from the field it was written to. Disable only while renaming a field, then rotate.')
                ->end()
                ->booleanNode('allow_plaintext')
                    ->defaultTrue()
                    ->info('Read stored values that are not ciphertext as they are. Disable once "encrypt:database encrypt" has run, so planted plaintext is refused.')
                ->end()
                ->booleanNode('derive_value_keys')
                    ->defaultFalse()
                    ->info('Encrypt every value under its own HKDF-derived key, lifting the AES-GCM limit of about 2^32 values per key. Each value gets about 48 characters longer, so check fixed-length columns before rotating. Version 2.0 cannot read these values, so enable it only once every instance runs 2.1 or later.')
                ->end()
                ->scalarNode('listener_class')
                    ->defaultValue(DoctrineEncryptListener::class)
                    ->validate()
                        ->ifTrue(static fn (mixed $class): bool => !is_string($class) || !is_a($class, DoctrineEncryptListenerInterface::class, true))
                        ->thenInvalid('The listener class must implement '.DoctrineEncryptListenerInterface::class.'.')
                    ->end()
                ->end()
                ->scalarNode('encryptor_class')
                    ->defaultValue(AesGcmEncryptor::class)
                    ->validate()
                        ->ifTrue(static fn (mixed $class): bool => !is_string($class) || !is_a($class, EncryptorInterface::class, true))
                        ->thenInvalid('The encryptor class must implement '.EncryptorInterface::class.'.')
                    ->end()
                ->end()
                ->scalarNode('encryptor_service')->defaultNull()->end()
                ->booleanNode('is_disabled')->defaultFalse()->end()
                ->arrayNode('connections')
                ->treatNullLike([])
                ->prototype('scalar')->end()
                ->defaultValue([
                    'default',
                ])
                ->end()
                ->arrayNode('annotation_classes')
                ->treatNullLike([])
                ->prototype('scalar')->end()
                ->defaultValue([
                    Encrypted::class,
                    LegacyEncrypted::class,
                ])
                ->end()
                ->booleanNode('enable_twig')
                ->defaultTrue()
                ->info('Enable or disable Twig functionality')
                ->end()
            ->end()
            ->validate()
                ->ifTrue(static fn (array $config): bool => empty($config['encrypt_key']) && empty($config['key_provider_service']))
                ->thenInvalid('Configure either "encrypt_key" or "key_provider_service".')
            ->end()
            ->validate()
                ->ifTrue(static fn (array $config): bool => isset($config['kms'], $config['key_provider_service']))
                ->thenInvalid('Configure either "kms" or "key_provider_service", not both.')
            ->end()
            ->validate()
                ->ifTrue(static fn (array $config): bool => !empty($config['blind_index_key']) && in_array($config['blind_index_key'], [$config['encrypt_key'], ...array_column($config['keys'], 'encrypt_key')], true))
                ->thenInvalid('The "blind_index_key" must differ from "encrypt_key" and every named key. Reusing one key for AES and HMAC is unsafe.')
            ->end()
            ->validate()
                ->always(static function (array $config): array {
                    $keyIds = [$config['key_id'] => true] + $config['decryption_keys'];
                    foreach ($config['keys'] as $name => $key) {
                        if (isset($keyIds[$key['key_id']])) {
                            throw new \InvalidArgumentException(sprintf('The key ID "%s" of the named key "%s" is already used. Every key needs its own ID.', $key['key_id'], $name));
                        }
                        if (empty($key['encrypt_key']) && empty($config['key_provider_service'])) {
                            throw new \InvalidArgumentException(sprintf('The named key "%s" needs an "encrypt_key" unless "key_provider_service" is set.', $name));
                        }
                        $keyIds[$key['key_id']] = true;
                    }
                    foreach ($config['types'] as $name => $type) {
                        if (null !== $type['key'] && !isset($config['keys'][$type['key']])) {
                            throw new \InvalidArgumentException(sprintf('The encrypted type "%s" uses the key "%s", which is not configured under "keys".', $name, $type['key']));
                        }
                    }

                    return $config;
                })
            ->end()
            ->validate()
                ->ifTrue(static fn (array $config): bool => [] !== array_intersect($config['retired_blind_index_keys'], array_filter([$config['encrypt_key'], $config['blind_index_key'], ...array_column($config['keys'], 'encrypt_key')])))
                ->thenInvalid('A retired blind index key must differ from "encrypt_key", every named key and the current "blind_index_key".')
            ->end()
        ;
    }
}
