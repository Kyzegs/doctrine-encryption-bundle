<?php

declare(strict_types=1);

namespace Kyzegs\DoctrineEncryptionBundle\Tests\Integration\Fixture;

use Doctrine\ORM\Mapping as ORM;
use Kyzegs\DoctrineEncryptionBundle\Attribute\BlindIndex;
use Kyzegs\DoctrineEncryptionBundle\Attribute\Encrypted;

/** A unique column lets a test fail a flush after onFlush has encrypted the entity. */
#[ORM\Entity]
#[ORM\Table(name: 'unique_account')]
class UniqueAccount
{
    #[ORM\Id]
    #[ORM\GeneratedValue]
    #[ORM\Column(type: 'integer')]
    public ?int $id = null;

    /** @param array<mixed>|null $data */
    public function __construct(
        #[ORM\Column(type: 'string', length: 64, unique: true)]
        public string $username,
        #[ORM\Column(type: 'string', length: 512)]
        #[Encrypted]
        public string $secret,
        #[ORM\Column(type: 'json', nullable: true)]
        #[Encrypted(format: Encrypted::FORMAT_JSON)]
        public ?array $data = null,
        #[ORM\Column(name: 'secret_lookup', type: 'string', length: 64, nullable: true)]
        #[BlindIndex(sourceField: 'secret', normalizer: BlindIndex::NORMALIZE_LOWERCASE, name: 'account_secret')]
        public ?string $secretLookup = null,
    ) {
    }
}
