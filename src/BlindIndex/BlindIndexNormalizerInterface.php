<?php

declare(strict_types=1);

namespace Kyzegs\DoctrineEncryptionBundle\BlindIndex;

/**
 * A custom #[BlindIndex] normalizer, named by its class. It is instantiated without arguments.
 */
interface BlindIndexNormalizerInterface
{
    public function normalize(#[\SensitiveParameter] string $value): string;
}
