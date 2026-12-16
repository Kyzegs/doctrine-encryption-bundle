<?php

declare(strict_types=1);

namespace Kyzegs\DoctrineEncryptionBundle\Key;

use Kyzegs\DoctrineEncryptionBundle\Exception\EncryptException;
use Symfony\Component\KeyManagement\Ciphertext;
use Symfony\Component\KeyManagement\DataKeyGeneratorInterface;
use Symfony\Component\KeyManagement\Exception\ExceptionInterface;

/**
 * Holds keys wrapped by a KMS master key and unwraps each on first use, so a process makes one KMS call per key it
 * uses and none at all while it boots.
 */
final class KmsKeyProvider implements KeyProviderInterface
{
    /** @var array<string, string> Wrapped blobs indexed by key ID */
    private array $wrapped = [];

    /** @var array<string, string> */
    private array $keys = [];

    /**
     * @param array<array-key, string> $decryptionKeys Base64-encoded wrapped keys indexed by key ID
     */
    public function __construct(
        private readonly DataKeyGeneratorInterface $kms,
        private readonly string $masterKeyId,
        #[\SensitiveParameter] string $currentKey,
        private readonly string $currentKeyId = 'default',
        #[\SensitiveParameter] array $decryptionKeys = [],
    ) {
        StaticKeyProvider::assertKeyId($currentKeyId);

        $keys = $decryptionKeys;
        $keys[$currentKeyId] = $currentKey;

        foreach ($keys as $keyId => $key) {
            StaticKeyProvider::assertKeyId((string) $keyId);
            $this->wrapped[(string) $keyId] = $this->decode($key, sprintf('Encryption key "%s"', $keyId));
        }
    }

    public function currentKeyId(): string
    {
        return $this->currentKeyId;
    }

    public function currentKey(): string
    {
        return $this->key($this->currentKeyId);
    }

    public function key(string $keyId): string
    {
        if (!isset($this->wrapped[$keyId])) {
            throw new EncryptException(sprintf('No encryption key is configured for key ID "%s".', $keyId));
        }

        if (!isset($this->keys[$keyId])) {
            $key = $this->unwrap($this->wrapped[$keyId], sprintf('Encryption key "%s"', $keyId));
            $this->keys[$keyId] = 32 === strlen($key) ? $key : throw new EncryptException(sprintf('Encryption key "%s" must unwrap to a 256-bit key.', $keyId));
        }

        return $this->keys[$keyId];
    }

    /**
     * Returns a closure that unwraps a blind index key on its first call. Any length is accepted, because a key
     * moved to the KMS keeps the exact bytes of the string it was configured as.
     *
     * @return \Closure(): string
     */
    public function lazyKey(#[\SensitiveParameter] string $wrappedKey): \Closure
    {
        $blob = $this->decode($wrappedKey, 'A blind index key');
        $key = null;

        return function () use ($blob, &$key): string {
            return $key ??= $this->unwrap($blob, 'A blind index key');
        };
    }

    private function decode(#[\SensitiveParameter] string $wrappedKey, string $label): string
    {
        $blob = base64_decode($wrappedKey, true);

        if (false === $blob || '' === $blob) {
            throw new EncryptException(sprintf('%s must be the base64-encoded key that the KMS wrapped.', $label));
        }

        return $blob;
    }

    private function unwrap(#[\SensitiveParameter] string $blob, string $label): string
    {
        try {
            return $this->kms->unwrapDataKey(new Ciphertext($blob, $this->masterKeyId))
                ->use(static fn (#[\SensitiveParameter] string $key): string => $key);
        } catch (ExceptionInterface $e) {
            throw new EncryptException(sprintf('%s could not be unwrapped with the KMS master key "%s".', $label, $this->masterKeyId), previous: $e);
        }
    }
}
