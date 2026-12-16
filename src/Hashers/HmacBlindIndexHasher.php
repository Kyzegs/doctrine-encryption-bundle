<?php

declare(strict_types=1);

namespace Kyzegs\DoctrineEncryptionBundle\Hashers;

use Kyzegs\DoctrineEncryptionBundle\Attribute\BlindIndex;
use Kyzegs\DoctrineEncryptionBundle\BlindIndex\BlindIndexNormalizerInterface;
use Kyzegs\DoctrineEncryptionBundle\Exception\EncryptException;

final readonly class HmacBlindIndexHasher implements BlindIndexHasherInterface
{
    /**
     * A closure stands in for a key that is unwrapped on first use, such as KmsKeyProvider::lazyKey().
     *
     * @param string|(\Closure(): string)|null  $key
     * @param list<string|(\Closure(): string)> $retiredKeys Keys earlier hashes were written under; only lookups use them
     */
    public function __construct(
        #[\SensitiveParameter] private string|\Closure|null $key = null,
        #[\SensitiveParameter] private array $retiredKeys = [],
    ) {
    }

    /**
     * @param string|null $name Hashes under a subkey of that name, so equal values in two indexes do not correlate
     */
    public function hash(#[\SensitiveParameter] ?string $value, string $normalizer = BlindIndex::NORMALIZE_NONE, ?string $name = null): ?string
    {
        // Reaching a hasher at all means a blind index is mapped, so the key stops being optional here.
        if (null === $this->key || '' === $this->key) {
            throw new EncryptException('Blind indexes require a "blind_index_key". It must differ from "encrypt_key".');
        }

        if (null === $value) {
            return null;
        }

        return $this->hmac($this->normalize($value, $normalizer), $this->key, $name);
    }

    /**
     * Hashes a lookup value under the current key first, then under each retired key.
     *
     * @return list<string>
     */
    public function hashes(#[\SensitiveParameter] string $value, string $normalizer = BlindIndex::NORMALIZE_NONE, ?string $name = null): array
    {
        $hashes = [(string) $this->hash($value, $normalizer, $name)];
        $normalized = $this->normalize($value, $normalizer);

        foreach ($this->retiredKeys as $retiredKey) {
            $hashes[] = $this->hmac($normalized, $retiredKey, $name);
        }

        return $hashes;
    }

    private function hmac(#[\SensitiveParameter] string $value, #[\SensitiveParameter] string|\Closure $key, ?string $name): string
    {
        if ('' === $name) {
            throw new EncryptException('A blind index name cannot be empty.');
        }

        if ($key instanceof \Closure) {
            $key = $key();
        }

        if (null !== $name) {
            $key = hash_hkdf('sha256', $key, 32, 'kyzegs/doctrine-encryption/blind-index/v1/'.$name);
        }

        return hash_hmac('sha256', $value, $key);
    }

    private function normalize(#[\SensitiveParameter] string $value, string $normalizer): string
    {
        return match ($normalizer) {
            BlindIndex::NORMALIZE_NONE => $value,
            BlindIndex::NORMALIZE_TRIM => trim($value),
            BlindIndex::NORMALIZE_LOWERCASE => mb_strtolower(trim($value)),
            BlindIndex::NORMALIZE_UPPERCASE => mb_strtoupper(trim($value)),
            BlindIndex::NORMALIZE_EMAIL => self::normalizeEmail(trim($value), false),
            BlindIndex::NORMALIZE_EMAIL_DOMAIN => self::normalizeEmail(trim($value), true),
            default => is_a($normalizer, BlindIndexNormalizerInterface::class, true)
                ? (new $normalizer())->normalize($value)
                : throw new EncryptException(sprintf('Unknown blind index normalizer "%s".', $normalizer)),
        };
    }

    private static function normalizeEmail(#[\SensitiveParameter] string $value, bool $domainOnly): string
    {
        $at = strrpos($value, '@');

        // A bare domain is accepted, so a search can pass just the domain.
        if ($domainOnly) {
            return self::foldDomain(false === $at ? $value : substr($value, $at + 1));
        }

        // RFC 5321 leaves the local part case-sensitive, so only the domain is folded.
        return false === $at ? $value : substr($value, 0, $at + 1).self::foldDomain(substr($value, $at + 1));
    }

    private static function foldDomain(#[\SensitiveParameter] string $domain): string
    {
        if ('' === $domain) {
            return '';
        }

        // symfony/polyfill-intl-idn backs idn_to_ascii() where ext-intl is missing, so every host folds alike.
        return idn_to_ascii($domain, \IDNA_DEFAULT | \IDNA_USE_STD3_RULES | \IDNA_CHECK_BIDI | \IDNA_CHECK_CONTEXTJ | \IDNA_NONTRANSITIONAL_TO_ASCII, \INTL_IDNA_VARIANT_UTS46) ?: mb_strtolower($domain);
    }
}
