<?php

declare(strict_types=1);

namespace Kyzegs\DoctrineEncryptionBundle\Tests\Integration\Fixture;

use Doctrine\ORM\Mapping as ORM;
use Kyzegs\DoctrineEncryptionBundle\Attribute\Encrypted;

/** Identified by a UUID the application assigns, so its row is known before the INSERT. */
#[ORM\Entity]
#[ORM\Table(name: 'bound_secret')]
class BoundSecret
{
    /** @param array<mixed>|null $data */
    public function __construct(
        #[ORM\Id]
        #[ORM\Column(type: 'guid')]
        public string $id,
        #[ORM\Column(type: 'string', length: 512)]
        #[Encrypted(bind: Encrypted::BIND_ROW)]
        public string $secret = '',
        #[ORM\Column(type: 'string', length: 512)]
        #[Encrypted(bind: Encrypted::BIND_TABLE)]
        public string $note = '',
        #[ORM\Column(type: 'json', nullable: true)]
        #[Encrypted(format: Encrypted::FORMAT_JSON, bind: Encrypted::BIND_ROW)]
        public ?array $data = null,
    ) {
    }
}

#[ORM\Entity]
#[ORM\Table(name: 'composite_bound_secret')]
class CompositeBoundSecret
{
    public function __construct(
        #[ORM\Id]
        #[ORM\Column(type: 'string', length: 64)]
        public string $tenant,
        #[ORM\Id]
        #[ORM\Column(type: 'integer')]
        public int $number,
        #[ORM\Column(type: 'string', length: 512)]
        #[Encrypted(bind: Encrypted::BIND_ROW)]
        public string $secret = '',
        #[ORM\Column(type: 'string', length: 512)]
        #[Encrypted(bind: Encrypted::BIND_TABLE)]
        public string $note = '',
    ) {
    }
}

/** Single table inheritance, whose subclasses map one field name to a column each. */
#[ORM\Entity]
#[ORM\Table(name: 'bound_animal')]
#[ORM\InheritanceType('SINGLE_TABLE')]
#[ORM\DiscriminatorColumn(name: 'kind', type: 'string')]
#[ORM\DiscriminatorMap(['dog' => BoundDog::class, 'cat' => BoundCat::class])]
abstract class BoundAnimal
{
    public function __construct(
        #[ORM\Id]
        #[ORM\Column(type: 'guid')]
        public string $id,
        #[ORM\Column(type: 'string', length: 512)]
        #[Encrypted(bind: Encrypted::BIND_ROW)]
        public string $name,
    ) {
    }
}

#[ORM\Entity]
class BoundDog extends BoundAnimal
{
    #[ORM\Column(name: 'dog_note', type: 'string', length: 512, nullable: true)]
    #[Encrypted(bind: Encrypted::BIND_TABLE)]
    public ?string $note = null;
}

#[ORM\Entity]
class BoundCat extends BoundAnimal
{
    #[ORM\Column(name: 'cat_note', type: 'string', length: 512, nullable: true)]
    #[Encrypted(bind: Encrypted::BIND_TABLE)]
    public ?string $note = null;
}

/** Joined table inheritance, where an inherited column lives in the parent's table. */
#[ORM\Entity]
#[ORM\Table(name: 'bound_vehicle')]
#[ORM\InheritanceType('JOINED')]
#[ORM\DiscriminatorColumn(name: 'kind', type: 'string')]
#[ORM\DiscriminatorMap(['car' => BoundCar::class])]
abstract class BoundVehicle
{
    public function __construct(
        #[ORM\Id]
        #[ORM\Column(type: 'guid')]
        public string $id,
        #[ORM\Column(type: 'string', length: 512)]
        #[Encrypted(bind: Encrypted::BIND_ROW)]
        public string $plate,
    ) {
    }
}

#[ORM\Entity]
#[ORM\Table(name: 'bound_car')]
class BoundCar extends BoundVehicle
{
    #[ORM\Column(type: 'string', length: 512)]
    #[Encrypted(bind: Encrypted::BIND_TABLE)]
    public string $vin = '';
}
