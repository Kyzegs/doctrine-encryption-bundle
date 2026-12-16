<?php

declare(strict_types=1);

namespace Kyzegs\DoctrineEncryptionBundle\Types;

use Doctrine\DBAL\Connection;
use Doctrine\DBAL\Types\Type;

/** @internal */
final class ConnectionTypes
{
    /**
     * The type of that name as the connection resolves it. Since DBAL 4.6 a connection may know types the global
     * registry does not, and a type of the same name as a global one, such as another library's "encrypted_string".
     */
    public static function get(Connection $connection, string $name): Type
    {
        $configuration = $connection->getConfiguration();

        // @phpstan-ignore function.alreadyNarrowedType (DBAL < 4.6 has only the global registry)
        return method_exists($configuration, 'getTypeProvider') ? $configuration->getTypeProvider()->get($name) : Type::getType($name);
    }
}
