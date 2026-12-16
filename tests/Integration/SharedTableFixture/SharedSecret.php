<?php

declare(strict_types=1);

namespace Kyzegs\DoctrineEncryptionBundle\Tests\Integration\SharedTableFixture;

use Doctrine\ORM\Mapping as ORM;
use Kyzegs\DoctrineEncryptionBundle\Attribute\Encrypted;

/*
 * Kept apart from the kernel's fixtures, since two entities of one table need its schema created for one of them.
 */

#[ORM\Entity]
#[ORM\Table(name: 'shared_secret')]
class SharedSecret
{
    public function __construct(
        #[ORM\Id]
        #[ORM\Column(type: 'integer')]
        public int $id,
        #[ORM\Column(type: 'string', length: 512)]
        #[Encrypted]
        public string $secret,
    ) {
    }
}

/** A read model of every row, which reads the column as it is stored. */
#[ORM\Entity]
#[ORM\Table(name: 'shared_secret')]
class SharedSecretReadModel
{
    public function __construct(
        #[ORM\Id]
        #[ORM\Column(type: 'integer')]
        public int $id,
        #[ORM\Column(type: 'string', length: 512)]
        public string $secret,
    ) {
    }
}
