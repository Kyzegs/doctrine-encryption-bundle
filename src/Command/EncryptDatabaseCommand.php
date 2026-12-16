<?php

declare(strict_types=1);

namespace Kyzegs\DoctrineEncryptionBundle\Command;

use Doctrine\DBAL\Connection;
use Doctrine\DBAL\ParameterType;
use Doctrine\DBAL\Platforms\AbstractPlatform;
use Doctrine\DBAL\Platforms\PostgreSQLPlatform;
use Doctrine\DBAL\Platforms\SQLitePlatform;
use Doctrine\DBAL\Types\Type;
use Doctrine\ORM\EntityManagerInterface;
use Doctrine\ORM\Mapping\ClassMetadata;
use Doctrine\ORM\Utility\PersisterHelper;
use Doctrine\Persistence\ManagerRegistry;
use Kyzegs\DoctrineEncryptionBundle\Attribute\Encrypted;
use Kyzegs\DoctrineEncryptionBundle\Encryptors\CiphertextEnvelope;
use Kyzegs\DoctrineEncryptionBundle\Encryptors\DecodedCiphertextEnvelope;
use Kyzegs\DoctrineEncryptionBundle\Encryptors\EncryptedJsonCodec;
use Kyzegs\DoctrineEncryptionBundle\Encryptors\EncryptorInterface;
use Kyzegs\DoctrineEncryptionBundle\Encryptors\EncryptorRegistry;
use Kyzegs\DoctrineEncryptionBundle\EventListener\DoctrineEncryptListenerInterface;
use Kyzegs\DoctrineEncryptionBundle\Exception\EncryptException;
use Kyzegs\DoctrineEncryptionBundle\Mapping\EncryptedFieldMetadataProvider;
use Kyzegs\DoctrineEncryptionBundle\Mapping\RowIdentifier;
use Kyzegs\DoctrineEncryptionBundle\Types\ConnectionTypes;
use Kyzegs\DoctrineEncryptionBundle\Types\EncryptedTextType;
use Kyzegs\DoctrineEncryptionBundle\Types\EncryptedType;
use Symfony\Component\Console\Attribute\AsCommand;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputArgument;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;
use Symfony\Component\Console\Style\SymfonyStyle;

#[AsCommand(name: 'encrypt:database', description: 'Encrypts, decrypts or rotates encrypted database columns, or reports the keys their values use')]
final class EncryptDatabaseCommand extends Command
{
    private const STATUS = 'status';

    private readonly EncryptedJsonCodec $encryptedJsonCodec;

    private readonly EncryptorRegistry $encryptorRegistry;

    public function __construct(
        private readonly EncryptorInterface $encryptor,
        private readonly ManagerRegistry $registry,
        private readonly EncryptedFieldMetadataProvider $encryptedFieldMetadataProvider,
        ?EncryptedJsonCodec $encryptedJsonCodec = null,
        ?EncryptorRegistry $encryptorRegistry = null,
    ) {
        $this->encryptedJsonCodec = $encryptedJsonCodec ?? new EncryptedJsonCodec($encryptor);
        $this->encryptorRegistry = $encryptorRegistry ?? new EncryptorRegistry($encryptor);
        parent::__construct();
    }

    protected function configure(): void
    {
        $this
            ->addArgument('direction', InputArgument::REQUIRED, 'One of: encrypt, decrypt, rotate, or status, which only counts the values per algorithm and key ID, without decrypting or writing anything.')
            ->addOption('manager', null, InputOption::VALUE_REQUIRED, 'Doctrine ORM manager name.')
            ->addOption('batch-size', null, InputOption::VALUE_REQUIRED, 'Rows per transaction.', '250')
            ->addOption('dry-run', null, InputOption::VALUE_NONE, 'Run every transformation without writing changes.')
            ->addOption('force', 'f', InputOption::VALUE_NONE, 'Skip the confirmation prompt.')
        ;
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $io = new SymfonyStyle($input, $output);
        $operationName = (string) $input->getArgument('direction');
        $operation = DatabaseOperation::tryFrom($operationName);
        if (null === $operation && self::STATUS !== $operationName) {
            $io->error(sprintf('Invalid direction "%s". Choose encrypt, decrypt, rotate, or status.', $operationName));

            return Command::INVALID;
        }

        $batchSize = filter_var($input->getOption('batch-size'), \FILTER_VALIDATE_INT, ['options' => ['min_range' => 1]]);
        if (false === $batchSize) {
            $io->error('--batch-size must be a positive integer.');

            return Command::INVALID;
        }

        $managerName = $input->getOption('manager') ?: $this->registry->getDefaultManagerName();
        $entityManager = $this->registry->getManager($managerName);
        if (!$entityManager instanceof EntityManagerInterface) {
            throw new EncryptException(sprintf('Manager "%s" is not a Doctrine ORM entity manager.', $managerName));
        }

        $tables = $this->collectTables($entityManager, $operation?->value);
        if ([] === $tables) {
            $io->success('No encrypted fields were found.');

            return Command::SUCCESS;
        }

        if (null === $operation) {
            $this->reportStatus($io, $entityManager->getConnection(), $tables, $batchSize);

            return Command::SUCCESS;
        }

        $dryRun = (bool) $input->getOption('dry-run');
        $io->title(sprintf('%s encrypted database fields%s', ucfirst($operation->value), $dryRun ? ' (dry run)' : ''));
        $io->writeln(sprintf('%d table(s) will be processed.', count($tables)));

        if (!$dryRun && !$input->getOption('force') && $input->isInteractive() && !$io->confirm('Backups are strongly recommended. Continue?', false)) {
            $io->warning('No changes were made.');

            return Command::SUCCESS;
        }

        $processed = 0;
        $changed = 0;
        foreach ($tables as $table) {
            [$tableProcessed, $tableChanged] = $this->processTable($entityManager->getConnection(), $table, $operation, $batchSize, $dryRun);
            $processed += $tableProcessed;
            $changed += $tableChanged;
            $io->writeln(sprintf('Processed %s (%d rows, %d %s).', $table->name, $tableProcessed, $tableChanged, $dryRun ? 'to change' : 'changed'));
        }

        $io->success(sprintf('%d row(s) processed, %d %s.', $processed, $changed, $dryRun ? 'would change; no changes written' : 'changed'));

        return Command::SUCCESS;
    }

    /**
     * @param string|null $direction the direction that writes the tables, or null for status
     *
     * @return list<EncryptedDatabaseTable>
     */
    private function collectTables(EntityManagerInterface $entityManager, ?string $direction): array
    {
        $tables = [];
        // Per inheritance hierarchy and column, the first class mapping it unencrypted, and the first mapping it encrypted.
        $mappedBy = [];
        $metadataFactory = $entityManager->getMetadataFactory();
        // The names the ORM's own queries use: with the schema, and quoted only where the mapping says so.
        $quoteStrategy = $entityManager->getConfiguration()->getQuoteStrategy();
        $connection = $entityManager->getConnection();
        $platform = $connection->getDatabasePlatform();

        /** @var ClassMetadata<object> $metadata */
        foreach ($metadataFactory->getAllMetadata() as $metadata) {
            if ($metadata->isMappedSuperclass) {
                continue;
            }

            $fields = [];
            foreach ($this->encryptedFieldMetadataProvider->getForClassMetadata($metadata, $metadataFactory) as $field => $encryptedField) {
                $fields[$field] = new DatabaseEncryptedField($metadata->getColumnName($field), $quoteStrategy->getColumnName($field, $metadata, $platform), $encryptedField->getFormat(), static fn (?string $rowId): string => $encryptedField->getAssociatedData($rowId) ?? $field, $encryptedField->isRowBound(), $encryptedField->getKey());
            }
            foreach ($metadata->getFieldNames() as $field) {
                $type = isset($fields[$field]) ? null : ConnectionTypes::get($connection, (string) $metadata->getTypeOfField($field));
                // A field encrypted by its Doctrine type is bound to the type rather than to the field.
                if ($type instanceof EncryptedType || $type instanceof EncryptedTextType) {
                    $associatedData = $type instanceof EncryptedType ? $type->getAssociatedData() : null;
                    $fields[$field] = new DatabaseEncryptedField($metadata->getColumnName($field), $quoteStrategy->getColumnName($field, $metadata, $platform), Encrypted::FORMAT_SCALAR, static fn (): ?string => $associatedData, false, $type instanceof EncryptedType ? $type->getKey() : null, $type instanceof EncryptedType);
                }
                $mappedBy[$metadata->rootEntityName][$this->encryptedFieldMetadataProvider->getTableName($metadata, $field, $metadataFactory).'.'.$metadata->getColumnName($field)][(int) isset($fields[$field])] ??= $metadata->getName();
            }
            if ([] === $fields) {
                continue;
            }

            // Both list the columns of an association identifier as well, in the same order.
            $identifiers = array_combine(
                $quoteStrategy->getIdentifierColumnNames($metadata, $platform),
                array_map(static fn (string $column): Type => ConnectionTypes::get($connection, PersisterHelper::getTypeOfColumn($column, $metadata, $entityManager)), $metadata->getIdentifierColumnNames()),
            );

            if ([] === $identifiers) {
                throw new EncryptException(sprintf('Entity "%s" has no mapped identifier.', $metadata->getName()));
            }

            foreach ($fields as $field => $databaseField) {
                $sqlTable = $quoteStrategy->getTableName($this->encryptedFieldMetadataProvider->getTableMetadata($metadata, $field, $metadataFactory), $platform);
                $key = $sqlTable."\0".implode(',', array_keys($identifiers));
                $tables[$key] ??= new EncryptedDatabaseTable($this->encryptedFieldMetadataProvider->getTableName($metadata, $field, $metadataFactory), $identifiers, $sqlTable);
                $tables[$key]->addField($databaseField);
            }
        }

        // A row of a single table hierarchy belongs to one of its classes, while encrypt:database writes every row of the
        // table. Unrelated entities of one table, such as a read model, each map every row, so encrypting them is right.
        foreach ($mappedBy as $columns) {
            foreach ($columns as $column => $classes) {
                if (null !== $direction && isset($classes[0], $classes[1])) {
                    throw new EncryptException(sprintf('Column "%s" is encrypted by %s but not by %s, which shares its table in one inheritance hierarchy. Map it alike in both before running "encrypt:database %s".', $column, $classes[1], $classes[0], $direction));
                }
            }
        }

        return array_values($tables);
    }

    /** @return array{int, int} the rows processed and the rows changed */
    private function processTable(Connection $connection, EncryptedDatabaseTable $table, DatabaseOperation $operation, int $batchSize, bool $dryRun): array
    {
        $processed = 0;
        $changed = 0;
        $after = null;

        do {
            // Reading a batch in the transaction that writes it, with its rows locked, keeps a write the application
            // commits meanwhile from being overwritten with the value read before it. A dry run writes nothing, so it
            // takes neither and keeps the application's writes from waiting on it.
            if (!$dryRun) {
                $connection->beginTransaction();
            }

            try {
                $rows = $this->fetchBatch($connection, $table, $after, $batchSize, !$dryRun);
                foreach ($rows as [$identifierValues, $values]) {
                    $changed += (int) $this->updateRow($connection, $table, $identifierValues, $values, $operation, $dryRun);
                }
                if (!$dryRun) {
                    $connection->commit();
                }
            } catch (\Throwable $exception) {
                if (!$dryRun && $connection->isTransactionActive()) {
                    $connection->rollBack();
                }
                throw $exception;
            }

            $processed += count($rows);
            $after = [] === $rows ? null : $rows[array_key_last($rows)][0];
        } while (count($rows) === $batchSize);

        return [$processed, $changed];
    }

    /**
     * Reads the rows following the given identifier, which unlike an offset still holds when rows are deleted
     * between batches.
     *
     * @param list<mixed>|null $after the identifier database values of the last row read
     *
     * @return list<array{list<mixed>, array<string, mixed>}> per row, its identifier database values and the values
     *                                                        of its encrypted columns
     */
    private function fetchBatch(Connection $connection, EncryptedDatabaseTable $table, ?array $after, int $batchSize, bool $lock): array
    {
        $platform = $connection->getDatabasePlatform();
        $query = $connection->createQueryBuilder()->from($table->sqlName)->setMaxResults($batchSize);
        $selections = [];
        $preceding = [];
        $conditions = [];

        foreach (array_keys($table->identifiers) as $index => $column) {
            $selections[] = $column;
            $query->addOrderBy($column);

            if (null !== $after) {
                $parameter = 'after_'.$index;
                $query->setParameter($parameter, $after[$index], $table->identifiers[$column]->getBindingType());
                $conditions[] = implode(' AND ', [...$preceding, $column.' > :'.$parameter]);
                $preceding[] = $column.' = :'.$parameter;
            }
        }
        foreach ($table->fields() as $field) {
            $selections[] = $field->sqlColumn;
        }

        $query->select(...$selections);
        if ([] !== $conditions) {
            $query->where('('.implode(') OR (', $conditions).')');
        }
        // SQLite has no row locks. A transaction that has read keeps others from committing a write until it ends,
        // or in WAL mode fails its own write when another one committed meanwhile.
        if ($lock && !$platform instanceof SQLitePlatform) {
            $query->forUpdate();
        }

        $rows = [];
        foreach ($query->executeQuery()->fetchAllNumeric() as $row) {
            $identifierValues = [];
            foreach (array_values($table->identifiers) as $index => $type) {
                $identifierValues[] = RowIdentifier::databaseValue($type, $type->convertToPHPValue($row[$index], $platform), $platform);
            }
            $rows[] = [$identifierValues, array_combine(array_keys($table->fields()), array_slice($row, count($identifierValues)))];
        }

        return $rows;
    }

    /**
     * @param list<mixed>          $identifierValues
     * @param array<string, mixed> $values
     *
     * @return bool whether a value changed
     */
    private function updateRow(Connection $connection, EncryptedDatabaseTable $table, array $identifierValues, array $values, DatabaseOperation $operation, bool $dryRun): bool
    {
        $rowId = null;
        $assignments = [];
        $parameters = [];
        $types = [];

        foreach ($table->fields() as $column => $field) {
            if ($field->rowBound) {
                $rowId ??= RowIdentifier::encode($identifierValues);
            }

            $value = $values[$column];
            $newValue = $this->transformValue($value, $field, ($field->associatedData)($rowId), $operation);
            if (DatabaseOperation::DECRYPT === $operation && $newValue !== $value) {
                $this->assertStorable($newValue, $field, $table, $connection->getDatabasePlatform());
            }
            if ($newValue !== $value) {
                $assignments[] = $field->sqlColumn.' = ?';
                $parameters[] = $newValue;
                $types[] = ParameterType::STRING;
            }
        }

        if ([] === $assignments || $dryRun) {
            return [] !== $assignments;
        }

        $conditions = [];
        foreach (array_combine(array_keys($table->identifiers), $identifierValues) as $column => $identifierValue) {
            $conditions[] = $column.' = ?';
            $parameters[] = $identifierValue;
            $types[] = $table->identifiers[$column]->getBindingType();
        }

        $connection->executeStatement(
            sprintf('UPDATE %s SET %s WHERE %s', $table->sqlName, implode(', ', $assignments), implode(' AND ', $conditions)),
            $parameters,
            $types,
        );

        return true;
    }

    private function transformValue(mixed $value, DatabaseEncryptedField $field, ?string $associatedData, DatabaseOperation $operation): mixed
    {
        if (null === $value) {
            return null;
        }

        $encryptor = null === $field->key ? $this->encryptor : $this->encryptorRegistry->get($field->key);
        if (Encrypted::FORMAT_JSON === $field->format) {
            return $this->transformJsonValue($value, $encryptor, (string) $associatedData, $operation);
        }

        if (DatabaseOperation::ROTATE === $operation) {
            // Decrypting a current value as well proves every value readable before a retired key is removed.
            $plaintext = $encryptor->decrypt($value, $associatedData);

            return $this->isCurrent($encryptor, $value, $associatedData) ? $value : $encryptor->encrypt($plaintext, $associatedData);
        }

        return match ($operation) {
            DatabaseOperation::ENCRYPT => CiphertextEnvelope::looksLikeCiphertext($value) ? $value : $encryptor->encrypt($value, $associatedData),
            // A plaintext value has nothing to decrypt, and strict mode would refuse it.
            DatabaseOperation::DECRYPT => str_ends_with($value, DoctrineEncryptListenerInterface::ENCRYPTED_SUFFIX) ? $encryptor->decrypt($value, $associatedData) : $value,
        };
    }

    /**
     * PostgreSQL cuts text off at a NUL byte, and an encrypted type's text column on another platform may refuse or
     * mangle what is not UTF-8, such as an encrypted blob. Other columns held such values before they were encrypted.
     */
    private function assertStorable(mixed $plaintext, DatabaseEncryptedField $field, EncryptedDatabaseTable $table, AbstractPlatform $platform): void
    {
        if (!is_string($plaintext)) {
            return;
        }

        $nul = str_contains($plaintext, "\0");
        if (($nul && $platform instanceof PostgreSQLPlatform) || ($field->typed && ($nul || !mb_check_encoding($plaintext, 'UTF-8')))) {
            throw new EncryptException(sprintf('The decrypted value of "%s.%s" is binary, which its text column cannot hold. It was left encrypted; clear or move it before decrypting.', $table->name, $field->column));
        }
    }

    private function transformJsonValue(mixed $value, EncryptorInterface $encryptor, string $associatedData, DatabaseOperation $operation): mixed
    {
        $codec = $encryptor === $this->encryptor ? $this->encryptedJsonCodec : $this->encryptedJsonCodec->withEncryptor($encryptor);
        $context = sprintf('database field "%s"', $associatedData);
        $decoded = $codec->decodeJson($value, $context);
        $isEncrypted = $codec->isEncryptedWrapper($decoded);

        if (DatabaseOperation::ROTATE === $operation) {
            $plaintext = $codec->decrypt($decoded, $associatedData, $context);

            return $isEncrypted && $this->isCurrent($encryptor, $decoded[EncryptedJsonCodec::WRAPPER_KEY]['ciphertext'], $associatedData)
                ? $value
                : $codec->encodeJson($codec->encrypt($plaintext, $associatedData, $context), $context);
        }

        return match ($operation) {
            DatabaseOperation::ENCRYPT => $isEncrypted ? $value : $codec->encodeJson($codec->encrypt($decoded, $associatedData, $context), $context),
            DatabaseOperation::DECRYPT => $isEncrypted ? $codec->encodeJson($codec->decrypt($decoded, $associatedData, $context), $context) : $value,
        };
    }

    /** Rotation rewrites only what the encryptor would write differently, so an interrupted run resumes where it stopped. */
    private function isCurrent(EncryptorInterface $encryptor, string $ciphertext, ?string $associatedData): bool
    {
        return method_exists($encryptor, 'isCurrent') && $encryptor->isCurrent($ciphertext, $associatedData);
    }

    /** @param list<EncryptedDatabaseTable> $tables */
    private function reportStatus(SymfonyStyle $io, Connection $connection, array $tables, int $batchSize): void
    {
        $counts = [];

        foreach ($tables as $table) {
            $after = null;

            do {
                $rows = $this->fetchBatch($connection, $table, $after, $batchSize, false);
                foreach ($table->fields() as $sqlColumn => $field) {
                    $counts[$table->name][$field->column] ??= [];
                    foreach ($rows as [, $values]) {
                        if (null !== $values[$sqlColumn]) {
                            $kind = implode("\0", $this->describeValue($values[$sqlColumn], $field->format));
                            $counts[$table->name][$field->column][$kind] = ($counts[$table->name][$field->column][$kind] ?? 0) + 1;
                        }
                    }
                }
                $after = [] === $rows ? null : $rows[array_key_last($rows)][0];
            } while (count($rows) === $batchSize);
        }

        $report = [];
        foreach ($counts as $tableName => $columns) {
            foreach ($columns as $column => $kinds) {
                if ([] === $kinds) {
                    $report[] = [$tableName, $column, '-', '-', 0];
                }
                foreach ($kinds as $kind => $count) {
                    $report[] = [$tableName, $column, ...explode("\0", $kind), $count];
                }
            }
        }

        $io->title('Encrypted database fields');
        $io->table(['Table', 'Column', 'Algorithm', 'Key ID', 'Values'], $report);
    }

    /** @return array{string, string} the algorithm and key ID of a stored value, read from its envelope */
    private function describeValue(mixed $value, string $format): array
    {
        try {
            if (Encrypted::FORMAT_JSON === $format) {
                $decoded = $this->encryptedJsonCodec->decodeJson($value, 'status');
                if (!$this->encryptedJsonCodec->isEncryptedWrapper($decoded)) {
                    return is_array($decoded) ? ['plaintext', '-'] : ['malformed', '-'];
                }
                $value = $decoded[EncryptedJsonCodec::WRAPPER_KEY]['ciphertext'];
            }

            if (!is_string($value)) {
                return ['malformed', '-'];
            }

            if (!str_ends_with($value, DoctrineEncryptListenerInterface::ENCRYPTED_SUFFIX)) {
                return ['plaintext', '-'];
            }

            $envelope = CiphertextEnvelope::decodeValue($value);
            if ($envelope instanceof DecodedCiphertextEnvelope) {
                return [$envelope->algorithm, $envelope->keyId];
            }

            return CiphertextEnvelope::looksLikeCiphertext($value) ? ['legacy', '-'] : ['malformed', '-'];
        } catch (EncryptException) {
            return ['malformed', '-'];
        }
    }
}
