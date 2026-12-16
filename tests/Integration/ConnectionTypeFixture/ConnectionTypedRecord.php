<?php

declare(strict_types=1);

namespace Kyzegs\DoctrineEncryptionBundle\Tests\Integration\ConnectionTypeFixture;

use Doctrine\ORM\Mapping as ORM;
use Kyzegs\DoctrineEncryptionBundle\Attribute\Encrypted;

/*
 * Kept apart from the kernel's fixtures, since their types exist on one connection only, as DBAL 4.6 and
 * DoctrineBundle 3.4 register a service tagged "doctrine.dbal.type".
 */

#[ORM\Entity]
#[ORM\Table(name: 'connection_typed_record')]
class ConnectionTypedRecord
{
    public function __construct(
        #[ORM\Id]
        #[ORM\Column(type: 'app_code', length: 32)]
        public string $code,
        #[ORM\Column(type: 'string', length: 512)]
        #[Encrypted(bind: Encrypted::BIND_ROW)]
        public string $secret,
        #[ORM\Column(type: 'app_code', length: 32)]
        public string $label,
        /** Another library's type of that name, such as Symfony's key-management bridge registers. */
        #[ORM\Column(name: 'other_value', type: 'encrypted_string', length: 512)]
        public string $otherValue,
    ) {
    }
}
