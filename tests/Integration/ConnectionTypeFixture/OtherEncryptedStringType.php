<?php

declare(strict_types=1);

namespace Kyzegs\DoctrineEncryptionBundle\Tests\Integration\ConnectionTypeFixture;

use Doctrine\DBAL\Types\StringType;

/** Another library's "encrypted_string", which encrypts in its own way. */
final class OtherEncryptedStringType extends StringType
{
}
