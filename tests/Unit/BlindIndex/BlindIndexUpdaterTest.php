<?php

declare(strict_types=1);

namespace Kyzegs\DoctrineEncryptionBundle\Tests\Unit\BlindIndex;

use Kyzegs\DoctrineEncryptionBundle\Annotations\BlindIndex;
use Kyzegs\DoctrineEncryptionBundle\BlindIndex\BlindIndexField;
use Kyzegs\DoctrineEncryptionBundle\BlindIndex\BlindIndexUpdater;
use Kyzegs\DoctrineEncryptionBundle\Exception\EncryptException;
use Kyzegs\DoctrineEncryptionBundle\Hashers\BlindIndexHasherInterface;
use Kyzegs\DoctrineEncryptionBundle\Hashers\HmacBlindIndexHasher;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;

class BlindIndexUpdaterTest extends TestCase
{
    public function testUpdatesBlindIndexForChangedSourceField(): void
    {
        $entity = new BlindIndexUpdaterTestEntity();
        $entity->email = '  Test@Example.COM  ';
        $field = $this->createField('emailLookupHash', 'email');
        $updater = new BlindIndexUpdater(new HmacBlindIndexHasher('secret'));

        $updated = $updater->update($entity, [$field->getField() => $field], ['email' => [null, $entity->email]]);

        $this->assertTrue($updated);
        $this->assertSame(
            hash_hmac('sha256', 'test@example.com', 'secret'),
            $entity->emailLookupHash
        );
    }

    public function testSkipsUnchangedSourceField(): void
    {
        $entity = new BlindIndexUpdaterTestEntity();
        $entity->email = 'test@example.com';
        $field = $this->createField('emailLookupHash', 'email');
        $updater = new BlindIndexUpdater(new HmacBlindIndexHasher('secret'));

        $updated = $updater->update($entity, [$field->getField() => $field], ['name' => [null, 'Test']]);

        $this->assertFalse($updated);
        $this->assertNull($entity->emailLookupHash);
    }

    public function testAnUnchangedSourceOnlyFillsAMissingIndexWhenAsked(): void
    {
        $entity = new BlindIndexUpdaterTestEntity();
        $field = $this->createField('emailLookupHash', 'email');
        $fields = [$field->getField() => $field];
        $updater = new BlindIndexUpdater(new HmacBlindIndexHasher('secret'));
        $unchanged = ['name' => [null, 'Test']];

        // A partial object, or an entity whose source the application did not load.
        $entity->emailLookupHash = 'existing';
        $this->assertFalse($updater->update($entity, $fields, $unchanged, true));
        $entity->email = 'test@example.com';
        $this->assertFalse($updater->update($entity, $fields, $unchanged, true));
        $this->assertSame('existing', $entity->emailLookupHash);

        $entity->emailLookupHash = null;
        $this->assertTrue($updater->update($entity, $fields, $unchanged, true));
        $this->assertSame(hash_hmac('sha256', 'test@example.com', 'secret'), $entity->emailLookupHash);

        $typed = new BlindIndexUpdaterTypedTestEntity();
        $typed->email = 'test@example.com';
        $field = $this->createField('lookup', 'email', BlindIndexUpdaterTypedTestEntity::class);
        $this->assertTrue($updater->update($typed, [$field->getField() => $field], $unchanged, true));
        $this->assertSame(hash_hmac('sha256', 'test@example.com', 'secret'), $typed->lookup);
    }

    public function testThrowsForObjectSourceValue(): void
    {
        $entity = new BlindIndexUpdaterTestEntity();
        $entity->email = new \stdClass();
        $field = $this->createField('emailLookupHash', 'email');
        $updater = new BlindIndexUpdater(new HmacBlindIndexHasher('secret'));

        $this->expectException(EncryptException::class);

        $updater->update($entity, [$field->getField() => $field]);
    }

    public function testRepairsAStaleHashAndReportsNoChangeOnceItMatches(): void
    {
        $entity = new BlindIndexUpdaterTestEntity();
        $entity->email = 'test@example.com';
        $entity->emailLookupHash = 'stale';
        $field = $this->createField('emailLookupHash', 'email');
        $updater = new BlindIndexUpdater(new HmacBlindIndexHasher('secret'));

        $this->assertTrue($updater->update($entity, [$field->getField() => $field]));
        $this->assertSame(hash_hmac('sha256', 'test@example.com', 'secret'), $entity->emailLookupHash);
        $this->assertFalse($updater->update($entity, [$field->getField() => $field]));
    }

    public function testSkipsAnUninitializedSourceAndFillsAnUninitializedTarget(): void
    {
        $entity = new BlindIndexUpdaterTypedTestEntity();
        $updater = new BlindIndexUpdater(new HmacBlindIndexHasher('secret'));
        $field = $this->createField('lookup', 'email', BlindIndexUpdaterTypedTestEntity::class);

        $this->assertFalse($updater->update($entity, [$field->getField() => $field]));

        $entity->email = 'test@example.com';
        $this->assertTrue($updater->update($entity, [$field->getField() => $field]));
        $this->assertSame(hash_hmac('sha256', 'test@example.com', 'secret'), $entity->lookup);
    }

    /** @return iterable<string, array{mixed, string}> */
    public static function stringableSources(): iterable
    {
        yield 'int' => [42, '42'];
        yield 'Stringable' => [new BlindIndexUpdaterTestStringable(), 'stringable'];
        yield 'BackedEnum' => [BlindIndexUpdaterTestEnum::Value, 'enum-value'];
    }

    #[DataProvider('stringableSources')]
    public function testAcceptsSourcesThatHaveAStringForm(mixed $source, string $expected): void
    {
        $entity = new BlindIndexUpdaterTestEntity();
        $entity->email = $source;
        $field = $this->createField('emailLookupHash', 'email');

        (new BlindIndexUpdater(new HmacBlindIndexHasher('secret')))->update($entity, [$field->getField() => $field]);

        $this->assertSame(hash_hmac('sha256', $expected, 'secret'), $entity->emailLookupHash);
    }

    /** @return iterable<string, array{mixed}> */
    public static function unhashableSources(): iterable
    {
        yield 'bool' => [true];
        yield 'float' => [1.5];
        yield 'array' => [['a']];
    }

    #[DataProvider('unhashableSources')]
    public function testRejectsSourcesWithoutAnUnambiguousStringForm(mixed $source): void
    {
        $entity = new BlindIndexUpdaterTestEntity();
        $entity->email = $source;
        $field = $this->createField('emailLookupHash', 'email');

        $this->expectException(EncryptException::class);
        $this->expectExceptionMessage(get_debug_type($source));

        (new BlindIndexUpdater(new HmacBlindIndexHasher('secret')))->update($entity, [$field->getField() => $field]);
    }

    public function testNullSourceIndexedIntoANonNullablePropertyFailsClearly(): void
    {
        $entity = new BlindIndexUpdaterStrictTargetTestEntity();
        $field = $this->createField('lookup', 'email', BlindIndexUpdaterStrictTargetTestEntity::class);

        $this->expectException(EncryptException::class);
        $this->expectExceptionMessage('Blind index field "lookup" on "'.BlindIndexUpdaterStrictTargetTestEntity::class.'" must be nullable');

        (new BlindIndexUpdater(new HmacBlindIndexHasher('secret')))->update($entity, [$field->getField() => $field]);
    }

    public function testNullableSourceIndexedIntoANonNullablePropertyWorksWhileTheValueIsSet(): void
    {
        $entity = new BlindIndexUpdaterStrictTargetTestEntity();
        $entity->email = 'test@example.com';
        $field = $this->createField('lookup', 'email', BlindIndexUpdaterStrictTargetTestEntity::class);

        $this->assertTrue((new BlindIndexUpdater(new HmacBlindIndexHasher('secret')))->update($entity, [$field->getField() => $field]));
        $this->assertSame(hash_hmac('sha256', 'test@example.com', 'secret'), $entity->lookup);
    }

    public function testNamedIndexOnAHasherThatCannotDeriveSubkeysFailsLoudly(): void
    {
        $entity = new BlindIndexUpdaterTestEntity();
        $entity->email = 'test@example.com';
        $field = $this->createField('emailLookupHash', 'email', name: 'email');

        $this->expectException(EncryptException::class);
        $this->expectExceptionMessage('named');

        (new BlindIndexUpdater($this->createStub(BlindIndexHasherInterface::class)))->update($entity, [$field->getField() => $field]);
    }

    /** @param class-string $className */
    private function createField(string $field, string $sourceField, string $className = BlindIndexUpdaterTestEntity::class, ?string $name = null): BlindIndexField
    {
        return new BlindIndexField(
            $field,
            new \ReflectionProperty($className, $field),
            $sourceField,
            new \ReflectionProperty($className, $sourceField),
            BlindIndex::NORMALIZE_LOWERCASE,
            $name,
        );
    }
}

class BlindIndexUpdaterTypedTestEntity
{
    public string $email;

    public string $lookup;
}

class BlindIndexUpdaterStrictTargetTestEntity
{
    public ?string $email = null;

    public string $lookup = '';
}

class BlindIndexUpdaterTestStringable implements \Stringable
{
    public function __toString(): string
    {
        return 'stringable';
    }
}

enum BlindIndexUpdaterTestEnum: string
{
    case Value = 'enum-value';
}

class BlindIndexUpdaterTestEntity
{
    public mixed $email = null;

    public ?string $emailLookupHash = null;

    public ?string $name = null;
}
