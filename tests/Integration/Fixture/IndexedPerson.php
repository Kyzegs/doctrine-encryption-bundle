<?php

declare(strict_types=1);

namespace Kyzegs\DoctrineEncryptionBundle\Tests\Integration\Fixture;

use Doctrine\ORM\Mapping as ORM;
use Kyzegs\DoctrineEncryptionBundle\Attribute\BlindIndex;
use Kyzegs\DoctrineEncryptionBundle\Attribute\Encrypted;

/** An entity inheritance hierarchy, whose subclass adds a named index on the same source of its own. */
#[ORM\Entity]
#[ORM\Table(name: 'indexed_person')]
#[ORM\InheritanceType('SINGLE_TABLE')]
#[ORM\DiscriminatorColumn(name: 'kind', type: 'string')]
#[ORM\DiscriminatorMap(['person' => IndexedPerson::class, 'employee' => IndexedEmployee::class])]
class IndexedPerson
{
    #[ORM\Id]
    #[ORM\GeneratedValue]
    #[ORM\Column(type: 'integer')]
    public ?int $id = null;

    #[ORM\Column(type: 'string', length: 512)]
    #[Encrypted]
    public string $email = '';

    #[ORM\Column(name: 'email_lookup', type: 'string', length: 64, nullable: true)]
    #[BlindIndex(sourceField: 'email', normalizer: BlindIndex::NORMALIZE_EMAIL)]
    public ?string $emailLookup = null;
}

#[ORM\Entity]
class IndexedEmployee extends IndexedPerson
{
    #[ORM\Column(name: 'domain_lookup', type: 'string', length: 64, nullable: true)]
    #[BlindIndex(sourceField: 'email', normalizer: BlindIndex::NORMALIZE_EMAIL_DOMAIN, name: 'employee_domain')]
    public ?string $domainLookup = null;
}
