<?php

declare(strict_types=1);

namespace Kyzegs\DoctrineEncryptionBundle\Tests\Integration\Fixture;

use Doctrine\ORM\Mapping as ORM;
use Kyzegs\DoctrineEncryptionBundle\Attribute\BlindIndex;
use Kyzegs\DoctrineEncryptionBundle\Attribute\Encrypted;

enum Suit: string
{
    case Hearts = 'hearts';
    case Spades = 'spades';
}

/** Encrypted through the encrypted_<type> DBAL types and a configured one. */
#[ORM\Entity]
#[ORM\Table(name: 'typed_values')]
class TypedValues
{
    #[ORM\Id]
    #[ORM\GeneratedValue]
    #[ORM\Column(type: 'integer')]
    public ?int $id = null;

    #[ORM\Column(type: 'encrypted_date_immutable', nullable: true)]
    public ?\DateTimeImmutable $day = null;

    #[ORM\Column(name: 'moment', type: 'encrypted_datetime_immutable', nullable: true)]
    public ?\DateTimeImmutable $moment = null;

    #[ORM\Column(type: 'encrypted_integer', nullable: true)]
    public ?int $count = null;

    /** DBAL 3 reads a bigint as a string. */
    #[ORM\Column(type: 'encrypted_bigint', nullable: true)]
    public int|string|null $big = null;

    #[ORM\Column(type: 'encrypted_decimal', precision: 10, scale: 2, nullable: true)]
    public ?string $amount = null;

    #[ORM\Column(type: 'encrypted_float', nullable: true)]
    public ?float $ratio = null;

    #[ORM\Column(type: 'encrypted_boolean', nullable: true)]
    public ?bool $active = null;

    /** @var array<mixed>|null */
    #[ORM\Column(type: 'encrypted_json', nullable: true)]
    public ?array $data = null;

    /** @var list<string> An empty array is stored as NULL. */
    #[ORM\Column(type: 'encrypted_simple_array', nullable: true)]
    public array $tags = [];

    /** @var resource|null */
    #[ORM\Column(type: 'encrypted_blob', nullable: true)]
    public mixed $file = null;

    #[ORM\Column(type: 'encrypted_string', length: 16, nullable: true, enumType: Suit::class)]
    public ?Suit $suit = null;

    #[ORM\Column(type: 'encrypted_string', length: 255, nullable: true)]
    public ?string $name = null;

    /** Configured under "types" with the named key "financial" and the context "user.iban". */
    #[ORM\Column(type: 'user_iban', length: 34, nullable: true)]
    public ?string $iban = null;

    #[ORM\Column(name: 'name_lookup', type: 'string', length: 64, nullable: true)]
    #[BlindIndex(sourceField: 'name', normalizer: BlindIndex::NORMALIZE_LOWERCASE, name: 'typed_name')]
    public ?string $nameLookup = null;

    #[ORM\Column(name: 'count_lookup', type: 'string', length: 64, nullable: true)]
    #[BlindIndex(sourceField: 'count', name: 'typed_count')]
    public ?string $countLookup = null;
}

/** Identified by an association, which encrypt:database finds through its join column. */
#[ORM\Entity]
#[ORM\Table(name: 'typed_profile')]
class TypedProfile
{
    public function __construct(
        #[ORM\Id]
        #[ORM\OneToOne(targetEntity: TypedValues::class)]
        #[ORM\JoinColumn(name: 'owner_id', nullable: false)]
        public TypedValues $owner,
        #[ORM\Column(type: 'encrypted_string', nullable: true)]
        public ?string $note = null,
    ) {
    }
}

#[ORM\Entity]
#[ORM\Table(name: 'typed_entry')]
class TypedEntry
{
    public function __construct(
        #[ORM\Id]
        #[ORM\ManyToOne(targetEntity: TypedValues::class)]
        #[ORM\JoinColumn(name: 'owner_id', nullable: false)]
        public TypedValues $owner,
        #[ORM\Id]
        #[ORM\Column(type: 'integer')]
        public int $number,
        #[ORM\Column(type: 'encrypted_text', nullable: true)]
        public ?string $note = null,
        #[ORM\Column(type: 'string', length: 512, nullable: true)]
        #[Encrypted]
        public ?string $memo = null,
    ) {
    }
}
