<?php

declare(strict_types=1);

// symfony/key-management needs PHP 8.4, so it is installed only where CI runs on PHP 8.4. Without it, the code
// written against it cannot be analysed.
return is_dir(__DIR__.'/vendor/symfony/key-management') ? [] : ['parameters' => ['excludePaths' => ['analyseAndScan' => [
    __DIR__.'/src/Key/KmsKeyProvider.php',
    __DIR__.'/tests/Integration/KmsTest.php',
    __DIR__.'/tests/Unit/Key/KmsKeyProviderTest.php',
]]]];
