<?php

declare(strict_types=1);

namespace Kyzegs\DoctrineEncryptionBundle\Encryptors;

use Kyzegs\DoctrineEncryptionBundle\Event\EncryptKeyEvent;
use Kyzegs\DoctrineEncryptionBundle\Event\EncryptKeyEvents;
use Kyzegs\DoctrineEncryptionBundle\EventListener\DoctrineEncryptListenerInterface;
use Kyzegs\DoctrineEncryptionBundle\Exception\EncryptException;
use Kyzegs\DoctrineEncryptionBundle\Key\KeyProviderInterface;
use Symfony\Component\EventDispatcher\EventDispatcherInterface;

class AesGcmEncryptor implements EncryptorInterface, KeyProviderAwareInterface, \Stringable
{
    public const METHOD = 'aes-256-gcm';
    private const ENVELOPE_ALGORITHM = 'gcm';
    private const DERIVED_ENVELOPE_ALGORITHM = 'gcm-hkdf';
    private const DERIVED_KEY_INFO = 'kyzegs/doctrine-encryption/value/v1';
    private const SALT_LENGTH = 32;
    private const TAG_LENGTH = 16;

    private ?string $secretKey = null;
    private ?KeyProviderInterface $keyProvider = null;
    private ?string $defaultAssociatedData = null;
    private bool $legacyCbcAllowed = false;
    private bool $associatedDataVerified = true;
    private bool $plaintextAllowed = true;
    private bool $valueKeysDerived = false;
    private ?string $keyId = null;

    public function __construct(private readonly EventDispatcherInterface $dispatcher)
    {
    }

    public function __toString(): string
    {
        return self::class.':'.self::METHOD;
    }

    /** @deprecated Inject a KeyProviderInterface and call setKeyProvider() instead. */
    public function setSecretKey(#[\SensitiveParameter] string $secretKey): void
    {
        $this->secretKey = $secretKey;
    }

    public function setKeyProvider(KeyProviderInterface $keyProvider): void
    {
        $this->keyProvider = $keyProvider;
    }

    public function setDefaultAssociatedData(?string $defaultAssociatedData): void
    {
        $this->defaultAssociatedData = $defaultAssociatedData;
    }

    /**
     * Unauthenticated AES-CBC reads are refused unless a migration explicitly opts in.
     *
     * Accepting CBC lets anyone able to write ciphertext strip authentication and probe a padding oracle.
     */
    public function setLegacyCbcAllowed(bool $legacyCbcAllowed): void
    {
        $this->legacyCbcAllowed = $legacyCbcAllowed;
    }

    /**
     * Turning verification off lets a ciphertext be read from a column other than the one it was written to,
     * which is what makes a field rename readable before the values are rotated.
     */
    public function setAssociatedDataVerified(bool $associatedDataVerified): void
    {
        $this->associatedDataVerified = $associatedDataVerified;
    }

    /**
     * Stored values that are not ciphertext are returned as they are, which is what lets a column be encrypted
     * after the fact. Refusing them stops anyone able to write to the database from planting plaintext.
     */
    public function setPlaintextAllowed(bool $plaintextAllowed): void
    {
        $this->plaintextAllowed = $plaintextAllowed;
    }

    /**
     * A random 96-bit IV limits one AES-GCM key to about 2^32 values. Deriving a key per value from a random
     * salt lifts that limit, but readers older than 2.1 cannot decrypt the result.
     */
    public function setValueKeysDerived(bool $valueKeysDerived): void
    {
        $this->valueKeysDerived = $valueKeysDerived;
    }

    /** Returns a copy that encrypts with another configured key. Decryption still finds every key by ID. */
    public function withKeyId(string $keyId): static
    {
        $encryptor = clone $this;
        $encryptor->keyId = $keyId;

        return $encryptor;
    }

    /** Whether encrypt() would write this value with the same algorithm, key ID and associated data. */
    public function isCurrent(string $ciphertext, ?string $associatedData): bool
    {
        try {
            $envelope = CiphertextEnvelope::decodeValue($ciphertext);
        } catch (EncryptException) {
            return false;
        }

        return $envelope instanceof DecodedCiphertextEnvelope
            && $this->envelopeAlgorithm() === $envelope->algorithm
            && $this->currentKeyId() === $envelope->keyId
            && ($associatedData ?? $this->defaultAssociatedData ?? '') === $envelope->associatedData;
    }

    public function encrypt(#[\SensitiveParameter] ?string $data, ?string $columnName = null): ?string
    {
        if (null === $data) {
            return null;
        }

        $keyId = $this->currentKeyId();
        $key = null === $this->keyId
            ? $this->validateKey($this->keyProvider?->currentKey() ?? $this->key($keyId))
            : $this->key($keyId);
        $algorithm = $this->envelopeAlgorithm();
        $associatedData = $columnName ?? $this->defaultAssociatedData ?? '';

        if (self::DERIVED_ENVELOPE_ALGORITHM === $algorithm) {
            $salt = random_bytes(self::SALT_LENGTH);

            return CiphertextEnvelope::encode($algorithm, $keyId, $associatedData, $salt.$this->encryptGcm(
                $data,
                $this->deriveValueKey($key, $salt),
                CiphertextEnvelope::header($algorithm, $keyId, $associatedData),
            ));
        }

        return CiphertextEnvelope::encode($algorithm, $keyId, $associatedData, $this->encryptGcm($data, $key, $associatedData));
    }

    public function decrypt(?string $data, ?string $columnName = null): ?string
    {
        if (null === $data) {
            return null;
        }

        if (!$this->plaintextAllowed && !CiphertextEnvelope::looksLikeCiphertext($data)) {
            throw new EncryptException('A stored value is not ciphertext and plaintext is refused. Run "encrypt:database encrypt", or set "allow_plaintext: true" while migrating.');
        }

        if (!str_ends_with($data, DoctrineEncryptListenerInterface::ENCRYPTED_SUFFIX)) {
            return $data;
        }

        if (DoctrineEncryptListenerInterface::ENCRYPTED_SUFFIX === $data) {
            return '';
        }

        $envelope = CiphertextEnvelope::decodeValue($data);
        if ($envelope instanceof DecodedCiphertextEnvelope) {
            return $this->decryptEnvelope($envelope, $columnName);
        }

        return $this->decryptLegacy($data, $columnName);
    }

    private function decryptEnvelope(DecodedCiphertextEnvelope $envelope, ?string $columnName): string
    {
        $key = $this->key($envelope->keyId);

        return match ($envelope->algorithm) {
            self::ENVELOPE_ALGORITHM => $this->decryptGcmPayload(
                $envelope->payload,
                $key,
                $this->assertAssociatedData($envelope->associatedData, $columnName),
            ),
            self::DERIVED_ENVELOPE_ALGORITHM => $this->decryptDerivedPayload($envelope, $key, $columnName),
            'cbc' => $this->decryptLegacyCbcPayload($envelope->payload, $key),
            default => throw new EncryptException(sprintf('Unsupported ciphertext algorithm "%s".', $envelope->algorithm)),
        };
    }

    /** The whole envelope header is authenticated, so the algorithm and key ID cannot be swapped either. */
    private function decryptDerivedPayload(DecodedCiphertextEnvelope $envelope, #[\SensitiveParameter] string $key, ?string $columnName): string
    {
        if (strlen($envelope->payload) < self::SALT_LENGTH) {
            throw new EncryptException('The AES-GCM ciphertext is truncated.');
        }

        return $this->decryptGcmPayload(
            substr($envelope->payload, self::SALT_LENGTH),
            $this->deriveValueKey($key, substr($envelope->payload, 0, self::SALT_LENGTH)),
            CiphertextEnvelope::header($envelope->algorithm, $envelope->keyId, $this->assertAssociatedData($envelope->associatedData, $columnName)),
        );
    }

    private function deriveValueKey(#[\SensitiveParameter] string $key, string $salt): string
    {
        return hash_hkdf('sha256', $key, 32, self::DERIVED_KEY_INFO, $salt);
    }

    /** Returns the IV, tag and ciphertext concatenated. */
    private function encryptGcm(#[\SensitiveParameter] string $data, #[\SensitiveParameter] string $key, string $associatedData): string
    {
        $ivLength = openssl_cipher_iv_length(self::METHOD);
        if ($ivLength < 1) {
            throw new EncryptException('OpenSSL does not support AES-256-GCM.');
        }
        $iv = random_bytes($ivLength);
        $tag = '';
        $ciphertext = openssl_encrypt($data, self::METHOD, $key, \OPENSSL_RAW_DATA, $iv, $tag, $associatedData, self::TAG_LENGTH);

        if (false === $ciphertext || self::TAG_LENGTH !== strlen($tag)) {
            throw new EncryptException('AES-GCM encryption failed.');
        }

        return $iv.$tag.$ciphertext;
    }

    /**
     * The envelope carries its own associated data, so it only binds a ciphertext to a column when the
     * caller states which column the value was read from and the two are required to agree.
     */
    private function assertAssociatedData(string $associatedData, ?string $columnName): string
    {
        if ($this->associatedDataVerified && null !== $columnName && $associatedData !== $columnName) {
            throw new EncryptException(sprintf('The ciphertext read from "%s" is bound to "%s". Rotate after a rename, or set "verify_associated_data: false" during the migration.', $columnName, $associatedData));
        }

        return $associatedData;
    }

    private function decryptLegacyCbcPayload(string $payload, #[\SensitiveParameter] string $key): string
    {
        if (!$this->legacyCbcAllowed) {
            throw new EncryptException('Unauthenticated AES-CBC ciphertext was refused. Set "allow_legacy_cbc: true" to migrate it, then rotate.');
        }

        return $this->decryptCbcPayload($payload, $key);
    }

    private function decryptLegacy(string $data, ?string $columnName): string
    {
        $encoded = substr($data, 0, -strlen(DoctrineEncryptListenerInterface::ENCRYPTED_SUFFIX));
        $payload = base64_decode($encoded, true);

        if (false === $payload) {
            throw new EncryptException('The legacy encrypted value is not valid base64.');
        }

        // Unversioned values predate named keys, so they were written with the default key.
        $key = $this->key($this->defaultKeyId());
        $associatedData = $columnName ?? $this->defaultAssociatedData ?? '';

        try {
            return $this->decryptGcmPayload($payload, $key, $associatedData);
        } catch (EncryptException) {
            // The historical default was CBC and legacy values carry no algorithm marker.
            return $this->decryptLegacyCbcPayload($payload, $key);
        }
    }

    private function decryptGcmPayload(string $payload, #[\SensitiveParameter] string $key, string $associatedData): string
    {
        $ivLength = openssl_cipher_iv_length(self::METHOD);
        if (strlen($payload) < $ivLength + self::TAG_LENGTH) {
            throw new EncryptException('The AES-GCM ciphertext is truncated.');
        }

        $iv = substr($payload, 0, $ivLength);
        $tag = substr($payload, $ivLength, self::TAG_LENGTH);
        $ciphertext = substr($payload, $ivLength + self::TAG_LENGTH);
        $plaintext = openssl_decrypt($ciphertext, self::METHOD, $key, \OPENSSL_RAW_DATA, $iv, $tag, $associatedData);

        if (false === $plaintext) {
            throw new EncryptException('AES-GCM authentication or decryption failed.');
        }

        return $plaintext;
    }

    private function decryptCbcPayload(string $payload, #[\SensitiveParameter] string $key): string
    {
        $ivLength = openssl_cipher_iv_length(AesCbcEncryptor::METHOD);
        if (strlen($payload) < $ivLength + 1) {
            throw new EncryptException('The AES-CBC ciphertext is truncated.');
        }

        $plaintext = openssl_decrypt(
            substr($payload, $ivLength),
            AesCbcEncryptor::METHOD,
            $key,
            \OPENSSL_RAW_DATA,
            substr($payload, 0, $ivLength),
        );

        if (false === $plaintext) {
            throw new EncryptException('Legacy AES-CBC decryption failed.');
        }

        return $plaintext;
    }

    private function envelopeAlgorithm(): string
    {
        return $this->valueKeysDerived ? self::DERIVED_ENVELOPE_ALGORITHM : self::ENVELOPE_ALGORITHM;
    }

    private function currentKeyId(): string
    {
        return $this->keyId ?? $this->defaultKeyId();
    }

    private function defaultKeyId(): string
    {
        return $this->keyProvider?->currentKeyId() ?? 'default';
    }

    private function key(string $keyId): string
    {
        if ($this->keyProvider instanceof KeyProviderInterface) {
            return $this->validateKey($this->keyProvider->key($keyId));
        }

        if ('default' !== $keyId) {
            throw new EncryptException(sprintf('No legacy encryption key is available for key ID "%s".', $keyId));
        }

        $event = new EncryptKeyEvent();
        $this->dispatcher->dispatch($event, EncryptKeyEvents::LOAD_KEY);
        $encodedKey = $event->getKey() ?? $this->secretKey;
        $key = null === $encodedKey ? false : base64_decode($encodedKey, true);

        if (false === $key || 32 !== strlen($key)) {
            throw new EncryptException('The bundle requires a strictly base64-encoded 256-bit encryption key.');
        }

        return $key;
    }

    private function validateKey(#[\SensitiveParameter] string $key): string
    {
        if (32 !== strlen($key)) {
            throw new EncryptException('Key providers must return a 256-bit binary encryption key.');
        }

        return $key;
    }
}
