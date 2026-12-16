<?php

declare(strict_types=1);

namespace Kyzegs\DoctrineEncryptionBundle\Tests\Unit\Command;

use Doctrine\DBAL\Types\Type;
use Doctrine\DBAL\Types\Types;
use Kyzegs\DoctrineEncryptionBundle\Command\DatabaseEncryptedField;
use Kyzegs\DoctrineEncryptionBundle\Command\EncryptedDatabaseTable;
use Kyzegs\DoctrineEncryptionBundle\Exception\EncryptException;
use PHPUnit\Framework\TestCase;

final class EncryptedDatabaseTableTest extends TestCase
{
    public function testAColumnMappedAlikeTwiceIsKeptOnce(): void
    {
        $table = new EncryptedDatabaseTable('animal', ['id' => Type::getType(Types::GUID)], 'animal');
        $table->addField(new DatabaseEncryptedField('note', 'note', 'scalar', static fn (): string => 'animal.note'));
        $table->addField(new DatabaseEncryptedField('note', 'note', 'scalar', static fn (): string => 'animal.note'));
        $table->addField(new DatabaseEncryptedField('other_note', 'other_note', 'scalar', static fn (): string => 'animal.note'));

        self::assertSame(['note', 'other_note'], array_keys($table->fields()));
    }

    public function testAColumnMappedWithDifferingAssociatedDataIsRefused(): void
    {
        $table = new EncryptedDatabaseTable('animal', ['id' => Type::getType(Types::GUID)], 'animal');
        $table->addField(new DatabaseEncryptedField('note', 'note', 'scalar', static fn (): string => 'dogNote'));

        $this->expectException(EncryptException::class);
        $this->expectExceptionMessage('Column "animal.note" is mapped by more than one encrypted field');
        $table->addField(new DatabaseEncryptedField('note', 'note', 'scalar', static fn (): string => 'catNote'));
    }

    public function testAColumnMappedWithADifferingKeyIsRefused(): void
    {
        $table = new EncryptedDatabaseTable('animal', ['id' => Type::getType(Types::GUID)], 'animal');
        $table->addField(new DatabaseEncryptedField('note', 'note', 'scalar', static fn (): string => 'note'));

        $this->expectException(EncryptException::class);
        $table->addField(new DatabaseEncryptedField('note', 'note', 'scalar', static fn (): string => 'note', key: 'archive'));
    }
}
