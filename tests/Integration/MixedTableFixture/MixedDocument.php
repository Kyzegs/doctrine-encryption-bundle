<?php

declare(strict_types=1);

namespace Kyzegs\DoctrineEncryptionBundle\Tests\Integration\MixedTableFixture;

use Doctrine\ORM\Mapping as ORM;
use Kyzegs\DoctrineEncryptionBundle\Attribute\Encrypted;

/*
 * Kept apart from the kernel's fixtures, since encrypt:database refuses to write the table these share.
 */

#[ORM\Entity]
#[ORM\Table(name: 'mixed_document')]
#[ORM\InheritanceType('SINGLE_TABLE')]
#[ORM\DiscriminatorColumn(name: 'kind', type: 'string')]
#[ORM\DiscriminatorMap(['secret' => SecretDocument::class, 'public' => PublicDocument::class])]
abstract class MixedDocument
{
    #[ORM\Id]
    #[ORM\GeneratedValue]
    #[ORM\Column(type: 'integer')]
    public ?int $id = null;

    /** Inherited by both, so encrypted in both. */
    #[ORM\Column(type: 'string', length: 512, nullable: true)]
    #[Encrypted]
    public ?string $title = null;
}

#[ORM\Entity]
class SecretDocument extends MixedDocument
{
    #[ORM\Column(type: 'text', nullable: true)]
    #[Encrypted]
    public ?string $body = null;
}

#[ORM\Entity]
class PublicDocument extends MixedDocument
{
    #[ORM\Column(type: 'text', nullable: true)]
    public ?string $body = null;
}
