<?php

declare(strict_types=1);

namespace Kyzegs\DoctrineEncryptionBundle\Tests\Integration\SchemaFixture;

use Doctrine\ORM\Mapping as ORM;
use Kyzegs\DoctrineEncryptionBundle\Attribute\Encrypted;

/*
 * Kept apart from the kernel's fixtures, since a table in another schema needs that schema attached first.
 */

#[ORM\Entity]
#[ORM\Table(name: 'person')]
class MainPerson
{
    public function __construct(
        #[ORM\Id]
        #[ORM\Column(type: 'integer')]
        public int $id,
        #[ORM\Column(type: 'string', length: 512)]
        #[Encrypted(bind: Encrypted::BIND_TABLE)]
        public string $secret,
    ) {
    }
}

/** Same table name, in another schema. */
#[ORM\Entity]
#[ORM\Table(name: 'person', schema: 'b')]
class OtherSchemaPerson
{
    public function __construct(
        #[ORM\Id]
        #[ORM\Column(type: 'integer')]
        public int $id,
        #[ORM\Column(type: 'string', length: 512)]
        #[Encrypted(bind: Encrypted::BIND_TABLE)]
        public string $secret,
    ) {
    }
}

/** Reserved words, mapped as quoted. */
#[ORM\Entity]
#[ORM\Table(name: '`order`')]
class ReservedOrder
{
    public function __construct(
        #[ORM\Id]
        #[ORM\Column(type: 'integer')]
        public int $id,
        #[ORM\Column(name: '`group`', type: 'string', length: 512)]
        #[Encrypted(bind: Encrypted::BIND_TABLE)]
        public string $secret,
    ) {
    }
}

/** Mixed case, mapped unquoted, which PostgreSQL folds to lower case. */
#[ORM\Entity]
#[ORM\Table(name: 'UserAccount')]
class MixedCaseAccount
{
    public function __construct(
        #[ORM\Id]
        #[ORM\Column(name: 'AccountId', type: 'integer')]
        public int $id,
        #[ORM\Column(name: 'SecretValue', type: 'string', length: 512)]
        #[Encrypted(bind: Encrypted::BIND_TABLE)]
        public string $secret,
    ) {
    }
}
