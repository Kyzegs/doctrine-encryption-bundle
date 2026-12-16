![Doctrine Encryption Bundle banner](banner.svg)

# Doctrine Encryption Bundle

Field-level authenticated encryption and blind indexes for Doctrine entities in Symfony applications.

Maintained fork published as `kyzegs/doctrine-encryption-bundle`, replacing the unmaintained original package.

## Requirements

- PHP 8.2 or newer
- Symfony 6.4, 7.4, or 8.x
- Doctrine ORM 2.20 or 3.x
- Doctrine DBAL 3.8 or 4.x
- OpenSSL with AES-256-GCM support

## Installation

```bash
composer require kyzegs/doctrine-encryption-bundle
```

Register the bundle if Symfony Flex has not already done so:

```php
// config/bundles.php
return [
    Kyzegs\DoctrineEncryptionBundle\DoctrineEncryptionBundle::class => ['all' => true],
];
```

Generate a 256-bit key:

```bash
bin/console encrypt:genkey
```

Store the result in a secret manager or an uncommitted environment file:

```dotenv
DOCTRINE_ENCRYPTION_ENCRYPT_KEY=base64-encoded-key
```

Configure the bundle:

```yaml
# config/packages/doctrine_encryption.yaml
doctrine_encryption:
    encrypt_key: '%env(DOCTRINE_ENCRYPTION_ENCRYPT_KEY)%'
    key_id: '2026-01'
```

Never commit the key. [Blind indexes](#searching-encrypted-values) need a second key, which only applications
using that feature have to configure.

## Encrypting fields

Three mechanisms are described under [Choosing a mechanism](#choosing-a-mechanism). The PHP attribute is the one to start with: put it on a Doctrine string field. Allow room for the versioned ciphertext envelope; `TEXT` is the least surprising choice.

```php
use Doctrine\ORM\Mapping as ORM;
use Kyzegs\DoctrineEncryptionBundle\Attribute\Encrypted;

#[ORM\Column(type: 'text', nullable: true)]
#[Encrypted]
private ?string $personalNumber = null;
```

New values are written with AES-256-GCM in a versioned, authenticated envelope. The entity contains plaintext while it is in memory; Doctrine stores ciphertext. Existing unversioned AES-GCM values from older bundle versions remain readable; AES-CBC values need `allow_legacy_cbc` (see [Reading legacy AES-CBC values](#reading-legacy-aes-cbc-values)).

External XML, YAML, or PHP Doctrine mappings can opt in without modifying the entity:

```xml
<field name="personalNumber" type="text">
    <options>
        <option name="encrypted">true</option>
    </options>
</field>
```

The equivalent field option is `encrypted: true`.

### Encrypting JSON arrays

Doctrine `json` fields can encrypt array values without exposing serialization or ciphertext wrappers in entities. Select JSON format explicitly:

```php
#[ORM\Column(type: 'json', nullable: true)]
#[Encrypted(format: Encrypted::FORMAT_JSON)]
private ?array $metadata = null;
```

External XML, YAML, or PHP mappings use `encrypted: json` instead of `encrypted: true`:

```xml
<field name="metadata" type="json">
    <options>
        <option name="encrypted">json</option>
    </options>
</field>
```

Only arrays and `null` are accepted. Objects, resources, and scalar JSON values are rejected so hydration always preserves the declared array contract. Plaintext arrays already stored in a JSON column remain readable and are encrypted when changed or when processed by `encrypt:database encrypt`.

Encrypted JSON is stored as a versioned wrapper:

```json
{
  "__doctrine_encrypted": {
    "version": 1,
    "ciphertext": "versioned-ciphertext-envelope<ENC>"
  }
}
```

Wrapper detection requires exactly these keys, supported version `1`, and the `<ENC>` ciphertext marker. Other arrays containing `__doctrine_encrypted` remain plaintext. The exact wrapper shape is reserved and must not be used as application data.

Encrypted scalar properties inside Doctrine embeddables are supported. Mark the embeddable property normally; bundle uses Doctrine's nested field path for encryption, decryption, change tracking, and database maintenance:

```php
#[ORM\Embeddable]
final class ContactDetails
{
    #[ORM\Column(type: 'text')]
    #[Encrypted]
    public string $privateNote;
}
```

### Encrypted types

`encrypted_<type>` encrypts a column of any other Doctrine type: `encrypted_string`, `encrypted_integer`,
`encrypted_date_immutable`, `encrypted_boolean`, `encrypted_json` and so on, one for each type constant of
`Doctrine\DBAL\Types\Types` in your DBAL version. The parent type converts the value to text, the text is
encrypted, and the reverse on read. The types are registered automatically; no `doctrine.dbal.types` entry is
needed, and a type of that name that your application declares itself is kept.

```php
#[ORM\Column(type: 'encrypted_date_immutable', nullable: true)]
private ?\DateTimeImmutable $birthDate = null;
```

Use them for values that are not strings, or when reads that never build a managed entity (array and partial
hydration, `getArrayResult()`) must be decrypted too. The column is declared as `TEXT`, whatever length the
mapping gives.

Configure a type under `types` to encrypt with a [named key](#named-keys) or to bind its values to a context of
its own. `type` is the parent, `key` one of your `keys`, and `context` the associated data of its values:

```yaml
doctrine_encryption:
    types:
        user_iban:
            type: string
            key: financial
            context: user.iban
```

```php
#[ORM\Column(type: 'user_iban')]
private string $iban;
```

A value is bound to its type: `type:<parent>` for the built-in types, `type:<name>` for a configured one, or its
`context`. It cannot be read through a type with other associated data. A type has no table or row to bind to,
so two columns using the same type can read each other's values; give them configured types with different
contexts to keep them apart. A configured type may not reuse the name of a Doctrine type, built-in or declared
under `doctrine.dbal.types`. The bundle registers `encrypted_<type>` globally at boot; a type of that name declared
under `doctrine.dbal.types` or tagged `doctrine.dbal.type` wins.

Values that are not ciphertext load as they are while `allow_plaintext` is true, so a column can be encrypted
after the fact: change it to a text type in a migration, deploy the new type, then run
`encrypt:database encrypt`. SQL `NULL` is handed to the parent type as it is, so a parent that maps it to a value,
such as `simple_array` giving `[]`, returns that value.

Limits:

- The column holds ciphertext. It cannot be sorted, compared by range or given a unique constraint; search it
  with a [blind index](#searching-encrypted-values).
- `getScalarResult()` and `getSingleScalarResult()` return the raw column when one such field is selected on its
  own: the ORM skips type conversion for a scalar mapping. Select the entity, or use `getArrayResult()`.
- Changing the type of a column that already holds ciphertext, say from `encrypted_string` to `encrypted_text`,
  changes what its values are bound to. Use the procedure under [Changing what a value is bound
  to](#changing-what-a-value-is-bound-to).

`encrypted_text` is the earlier form of this and keeps its name. It uses the default key and binds its values to
nothing, because a DBAL type given no context cannot know one; its values can be moved between `encrypted_text`
columns. It also records its name as a column comment on PostgreSQL with DBAL 3, so schema diffs recognise it.

### Choosing a mechanism

Use one mechanism per field, never two.

| | `#[Encrypted]` | `encrypted_<type>` | `encrypted_text` |
| --- | --- | --- | --- |
| Field types | strings, `json` arrays | any Doctrine type | strings |
| Converts through | entity lifecycle events | DBAL, at the driver | DBAL, at the driver |
| Array and partial hydration | no | yes | yes |
| Blind indexes | yes | yes | yes |
| `encrypt:database` | yes | yes | yes |
| Named key | `key:` | `key` under `types` | no, default key |
| Value bound to | field, table or row | its type or `context` | nothing |

`#[Encrypted]` binds most tightly, and is the only one that can bind to a table or row. Prefer it for strings.
Choose an `encrypted_<type>` column for other types or for reads without an entity, and `encrypted_text` only
where its existing values or the lack of binding is what you want.

Moving a field between mechanisms changes what its values are bound to, except from `#[Encrypted]` to
`encrypted_text`, which reads the values as they are. Every other move needs the
[procedure below](#changing-what-a-value-is-bound-to).

## Named keys

`encrypt_key` is the default key. Name further keys under `keys` to encrypt some fields under a key of their
own, for example to keep financial data apart from the rest or to rotate it on its own schedule:

```yaml
doctrine_encryption:
    encrypt_key: '%env(DOCTRINE_ENCRYPTION_ENCRYPT_KEY)%'
    key_id: '2026'
    keys:
        financial:
            encrypt_key: '%env(DOCTRINE_ENCRYPTION_FINANCIAL_KEY)%'
            key_id: 'financial-2026'
```

```php
#[ORM\Column(type: 'text')]
#[Encrypted(key: 'financial')]
private string $iban;
```

External mappings use the field option `encrypted_key: financial`. Every key needs a `key_id` that no other key
or entry of `decryption_keys` uses, because a ciphertext records the ID of its key. Decryption finds any key by
that ID. Named keys are all loaded into the same process, so they limit what a leaked key exposes and let you
rotate separately; they do not hide a key from the application. A named key may not equal `blind_index_key`.

## Binding a value to its place

A ciphertext records the associated data it was written with and is read back only where that data is expected,
so a value copied by someone who can write to the database is refused. What the data contains is the binding:

| `bind` | A ciphertext reads only from | Protects against |
| --- | --- | --- |
| `Encrypted::BIND_FIELD` (default) | a field of that name | a value copied to a differently named field |
| `Encrypted::BIND_TABLE` | that field of that table | the same, and a value copied to another table |
| `Encrypted::BIND_ROW` | that field of that row | the same, and values swapped between rows |

```php
#[ORM\Id, ORM\Column(type: 'uuid')]
private Uuid $id;

#[ORM\Column(type: 'text')]
#[Encrypted(bind: Encrypted::BIND_ROW)]
private string $diagnosis;
```

External mappings use `encrypted_bind: row`, `table` or `field`.

Row binding records the identifier in the associated data, so the identifier has to exist before the INSERT. It refuses an
auto-increment identifier, because the database generates that one after the value is encrypted, and an entity
whose identifier is an association. Use a UUID, a ULID or a sequence, or bind to the table instead. Row binding
does not stop someone from replaying an older value of the same row.

Binding has two further limits. It does not hold if `verify_associated_data` is `false`. And it records names as
they are: renaming a table, a field or an identifier, or moving row-bound data to a database that stores UUIDs
differently (a native UUID column against a string or binary one), makes the values unreadable until you follow
the next procedure.

### Changing what a value is bound to

Changing `bind`, renaming a bound table or field, changing an identifier, or changing the mechanism or type of
a column all change the associated data. Existing values keep the old data and are refused until rewritten:

1. Set `verify_associated_data: false` and deploy.
2. Change the mapping, the name or the type, and deploy.
3. Run `bin/console encrypt:database rotate --dry-run`, then `rotate`.
4. Remove the setting.

Leaving verification off lets a ciphertext be moved between columns by anyone who can write to the database.

## Searching encrypted values

Randomized encryption cannot be queried by plaintext and must not carry a meaningful unique constraint. Add a
blind-index column instead: a keyed hash of the value, equal for equal values.

Blind indexes are hashed with their own key, which must differ from `encrypt_key` and every named key. Configure
it before mapping the first blind index; without it, writing one fails with a message saying so.

```dotenv
DOCTRINE_ENCRYPTION_BLIND_INDEX_KEY=a-different-secret
```

```yaml
doctrine_encryption:
    blind_index_key: '%env(DOCTRINE_ENCRYPTION_BLIND_INDEX_KEY)%'
```

```php
use Kyzegs\DoctrineEncryptionBundle\Attribute\BlindIndex;
use Kyzegs\DoctrineEncryptionBundle\Attribute\Encrypted;

#[ORM\Column(type: 'text')]
#[Encrypted]
private string $email;

#[ORM\Column(type: 'string', length: 64, unique: true, nullable: true)]
#[BlindIndex(sourceField: 'email', normalizer: BlindIndex::NORMALIZE_EMAIL, name: 'user-email')]
private ?string $emailLookupHash = null;
```

The source can be an `#[Encrypted]` field, an `encrypted_<type>` or `encrypted_text` column, or a plain
property. Its value must be a string, an integer, a `Stringable` or a backed enum; a boolean, a float or a date
is refused, because it has no single string form to hash. A null source gives a null hash, so the column must
be nullable.

A hash is recomputed when its source field changes. On any other flush, a missing (null) hash is filled in, but an
existing hash is never replaced while the source is unchanged. `encrypt:blind-index` recomputes every row, and is
the way to refresh hashes after a key or name change.

**Normalizers** fold a value before it is hashed, so a search matches however the value was typed:

| Normalizer | Does |
| --- | --- |
| `none` (default) | nothing |
| `trim` | trims whitespace |
| `lowercase`, `uppercase` | trims, then changes case |
| `email` | trims, and folds the domain to lowercase ASCII (IDNA); the local part keeps its case |
| `email_domain` | the folded domain only; a search may pass a bare domain |
| a class name | calls `normalize()` of a `BlindIndexNormalizerInterface`, created without arguments |

**A name** hashes under a subkey derived for it, so the same value does not hash alike in two columns. Setting
or changing a name changes every hash; rebuild with `encrypt:blind-index`.

Query through `BlindIndexQueryHelper`, which reads the normalizer and name from the mapping:

```php
use Kyzegs\DoctrineEncryptionBundle\BlindIndex\BlindIndexQueryHelper;

// Name the encrypted field being searched; the helper returns criteria for its blind index.
$criteria = $blindIndexQueryHelper->criteria(User::class, 'email', $email);
$user = $repository->findOneBy($criteria);
```

For a query builder, name the blind-index field itself. `hashes()` returns the hash under the current key
followed by one per retired key, and no hash for a null value:

```php
$hashes = $blindIndexQueryHelper->hashes(User::class, 'emailLookupHash', $email);

$qb->andWhere('u.emailLookupHash IN (:hashes)')->setParameter('hashes', $hashes);
```

`hash()` returns only the current one. `criteria()` returns a single hash per field, and a list (an `IN`) only
while retired keys are configured. Both throw when the named field is not a blind index, so a renamed or removed
index fails loudly instead of returning no rows. Hashing by hand with `BlindIndexHasherInterface` still works,
but the normalizer passed at the call site has to keep matching the attribute.

Rebuild indexes in bounded batches:

```bash
bin/console encrypt:blind-index --batch-size=500 --dry-run
bin/console encrypt:blind-index --batch-size=500
```

### Rotating the blind index key

Rows keep the hash of the key they were last written under, so rotate without downtime in four steps:

```yaml
doctrine_encryption:
    blind_index_key: '%env(DOCTRINE_ENCRYPTION_BLIND_INDEX_KEY_NEW)%'
    retired_blind_index_keys:
        - '%env(DOCTRINE_ENCRYPTION_BLIND_INDEX_KEY_OLD)%'
```

1. Configure the new key as `blind_index_key` and move the old one to `retired_blind_index_keys`.
2. Deploy. Searches match rows hashed under either key.
3. Run `encrypt:blind-index` until it has covered every row.
4. Remove the retired key.

A retired key may not equal `encrypt_key`, a named key or the current `blind_index_key`.

### What a blind index reveals

Equal values have equal hashes, so anyone who can read the column learns which rows share a value and how often
each occurs. A value with few possible forms, such as a country, a birth year or a first name, can be guessed
by its frequency. Index only what is high-entropy and looked up by equality, such as an email address or a
document number, and give the key the same care as the encryption key.

## Key rotation

Change the current key and key ID, then retain old keys under `decryption_keys`:

```yaml
doctrine_encryption:
    encrypt_key: '%env(DOCTRINE_ENCRYPTION_ENCRYPT_KEY_2026)%'
    key_id: '2026'
    decryption_keys:
        '2025': '%env(DOCTRINE_ENCRYPTION_ENCRYPT_KEY_2025)%'
```

Back up the database, see which keys the stored values use, and rotate in batches:

```bash
bin/console encrypt:database status
bin/console encrypt:database rotate --dry-run
bin/console encrypt:database rotate --batch-size=250
bin/console encrypt:database status
```

Rotation rewrites only values that are not already written with the current algorithm, key ID and binding, so an
interrupted run resumes where it stopped. It also decrypts the values that are current, so a dry run proves every
value readable. Remove a retired key only after `status` lists no value under its key ID and `rotate --dry-run`
passes with it still configured.

### Reading legacy AES-CBC values

Unauthenticated AES-CBC ciphertext is refused by default, because accepting it lets anyone who can write to
the database strip authentication from a value. Opt in only for the length of the migration:

```yaml
doctrine_encryption:
    allow_legacy_cbc: true
```

Rotate every affected table with `encrypt:database rotate`, then remove the setting.

## Database maintenance

`encrypt:database` works on every `#[Encrypted]` field, `encrypted_<type>` column and `encrypted_text` column,
scalar and encrypted JSON, including embeddables, custom, composite and association identifiers, quoted
identifiers and tables with a schema:

```bash
bin/console encrypt:database status
bin/console encrypt:database encrypt --dry-run
bin/console encrypt:database decrypt --manager=tenant --batch-size=100
```

- `status` counts the stored values per table, column, algorithm and key ID without decrypting or writing. Values
  that are not ciphertext show as `plaintext`, and unreadable ones as `malformed`.
- `encrypt` skips values that are already ciphertext. `rotate` rewrites only what is not current (see above).
- `decrypt` writes plaintext back to a text column. It stops and leaves a value encrypted when the column cannot
  hold it: a value with a NUL byte on PostgreSQL, whatever the column, and for `encrypted_<type>` columns a value
  with a NUL byte or invalid UTF-8 on any platform. A binary or blob field therefore stays encrypted.
- Each batch is read and written in one transaction with its rows locked (`SELECT ... FOR UPDATE`), so a write
  the application commits meanwhile is not overwritten, and rows are paged by identifier, so a row deleted
  during the run does not cause another to be skipped. SQLite has no row locks.
- `--dry-run` performs every decryption and encryption in memory without writing, so it reports unreadable
  ciphertext before a real run changes anything. It opens no transaction and takes no row locks.
- `encrypt`, `decrypt` and `rotate` refuse to run when, in one single-table inheritance hierarchy, a column is
  encrypted in one class and mapped unencrypted in another, since the rows of both share the column. `status`
  still works.

Always take a verified backup before a write operation.

## Strict mode and per-value keys

By default a stored value that is not ciphertext is read as it is, which is what lets you encrypt a column that
already holds data. It also means that anyone who can write to the database can plant a plaintext value, and the
application will trust it. Once every value is encrypted, refuse them:

```yaml
doctrine_encryption:
    allow_plaintext: false
```

Turn it on after `encrypt:database status` lists no `plaintext` values. A plaintext value then throws when read.
It applies to `#[Encrypted]` fields and to every encrypted type.

One AES-GCM key can encrypt about 2^32 values with random IVs. `derive_value_keys` lifts that limit by encrypting
every value under its own HKDF-derived key:

```yaml
doctrine_encryption:
    derive_value_keys: true
```

Version 2.0 cannot read these values, so enable it only once every instance runs 2.1 or later, including workers
and old deploys that can still write. Each value is about 48 characters longer, so check fixed-length columns first. Existing values keep reading; `encrypt:database rotate` rewrites them
(`status` shows the new ones as `gcm-hkdf`). You only need it for a key that will encrypt billions of values.

## Using a KMS

With `kms`, the keys in your configuration are stored wrapped by a master key held in a KMS, and the bundle
unwraps each one once, on first use. It needs PHP 8.4 and `symfony/key-management` 8.2, which Symfony publishes as
experimental and outside its backward compatibility promise:

```bash
composer require symfony/key-management
```

Generate a key already wrapped, with the client and master key your `key_management` configuration names:

```bash
bin/console key-management:generate-data-key alias/app-key
```

```json
{"key_id":"alias/app-key","length":32,"plaintext":"...","wrapped":"..."}
```

Keep only `wrapped`; `plaintext` is the key in the clear and exists only on that screen. Do not pass `--aad`,
because the bundle unwraps without one. Then configure the client and master key, and put the wrapped values where
the keys went:

```yaml
doctrine_encryption:
    kms:
        client: 'key_management.aws'      # a DataKeyGeneratorInterface service
        key_id: 'alias/app-key'
    encrypt_key: '%env(DOCTRINE_ENCRYPTION_ENCRYPT_KEY)%'            # the wrapped value
    blind_index_key: '%env(DOCTRINE_ENCRYPTION_BLIND_INDEX_KEY)%'    # a wrapped value, any length
```

`encrypt_key`, `decryption_keys`, `keys.*.encrypt_key`, `blind_index_key` and `retired_blind_index_keys` all hold
wrapped values then. `kms` cannot be combined with `key_provider_service`. Each key is unwrapped on first use,
and a process makes one KMS call per key it uses and none while booting. A process here is one container: under
PHP-FPM, each request.

**Moving keys already in use** means wrapping their current value, not generating new ones, so existing ciphertext
and hashes stay valid. An encryption key is wrapped as its 32 decoded bytes, a blind index key as the exact bytes
of the configured string:

```php
// $kms is the DataKeyGeneratorInterface the client names.
$encryptKey = $kms->wrapDataKey('alias/app-key', base64_decode($currentEncryptKey, true));
$blindKey = $kms->wrapDataKey('alias/app-key', $currentBlindIndexKey);

echo base64_encode($encryptKey->blob), "\n", base64_encode($blindKey->blob), "\n";
```

**Rotating the master key** changes only your configuration, because no stored value contains a wrapped key. Unwrap
each configured key with the old master key, wrap it again with the new one, and deploy the new `kms.key_id` with
all the wrapped values together. The keys themselves do not change, so rows and hashes need no rewrite. Rotating
the data keys is the [key rotation](#key-rotation) above.

## Compared with Symfony's KeyManagement bridges

Symfony 8.2 ships `symfony/key-management` with `symfony/doctrine-dbal-key-management` and
`symfony/doctrine-orm-key-management`, which encrypt Doctrine columns and fill blind indexes through a KMS. All
three are experimental in 8.2. Compared with this bundle (2.1):

| | This bundle | Symfony 8.2 bridges |
| --- | --- | --- |
| Requirements | PHP 8.2, DBAL 3.8 or 4, ORM 2.20 or 3, Symfony 6.4 to 8 | PHP 8.4.1, DBAL 4.6, ORM 3.8 (ORM bridge), DoctrineBundle 3.4 |
| Keys | configured keys, optionally unwrapped from a KMS once each | a KMS-wrapped data key per value, or data keys in a table; the KMS keeps the master key |
| Changing the master key | rewrap the configured keys by hand | `key-management:rewrap-data-keys` for keys in the data key table |
| Rotating data keys | `encrypt:database rotate` rewrites rows | retired by age; old rows stay readable |
| Provider failover | no | a client may combine several providers |
| Binding | field, table or row | the key and parent type; the ORM attribute adds the schema, table and column |
| Column | text envelope | binary column |
| Blind indexes | HMAC-SHA256, names, normalizers, retired keys, rebuild command, fills a missing hash on flush | HMAC-SHA256 or BLAKE2b, projections, a key that "must never rotate" |
| Command for existing rows | `encrypt:database` | none; `key-management:rewrap-data-keys` covers stored data keys only |
| Profiler | no | a profiler data collector |
| Maintained by | this project | Symfony |

Symfony's fits better when a KMS is your starting point: its data key table calls the KMS once per data key and
process instead of once per value, lets you move providers or master keys by rewrapping keys instead of rewriting
rows, and keeps the data keys wrapped in a table rather than in configuration. It is also maintained by Symfony. This
bundle fits when you need older PHP, DBAL or ORM versions, binding to a row, a command that encrypts, rotates and
reports on existing tables, or blind indexes that you can rotate. The two can coexist on different columns. Symfony's examples also use type names such as `encrypted_string`, declared per connection, which then wins on that connection; when you use both, give the types different names.

## Multiple Doctrine connections

```yaml
doctrine_encryption:
    encrypt_key: '%env(DOCTRINE_ENCRYPTION_ENCRYPT_KEY)%'
    connections: ['default', 'tenant']
```

## Optional Twig filter

Install Twig and leave `enable_twig` enabled to expose `value|decrypt`:

```bash
composer require symfony/twig-bundle
```

Decrypting in templates increases the number of places where plaintext exists. Prefer decrypting only at the application boundary that needs it.

## Custom integrations

`KeyProviderInterface` is the extension point for Vault, KMS, HSM, or another secret source. It returns binary 32-byte keys and supports lookup by ciphertext key ID. Register the implementation as a service and configure it directly:

```yaml
doctrine_encryption:
    key_provider_service: 'App\Encryption\KmsKeyProvider'
    blind_index_key: '%env(DOCTRINE_ENCRYPTION_BLIND_INDEX_KEY)%'
```

With `kms`, the [KMS option](#using-a-kms) does this for `symfony/key-management`. Likewise, `encryptor_service` accepts any registered `EncryptorInterface` service with arbitrary injected dependencies. `encryptor_class` remains available as a deprecated compatibility path for classes using the historical event-dispatcher constructor.

## Security notes

- Encryption does not replace access control, TLS, backups, audit logging, or database hardening.
- Losing an encryption key permanently loses the corresponding data.
- Application compromise can expose plaintext and keys while the process is running.
- Blind indexes permit equality analysis (see [what a blind index reveals](#what-a-blind-index-reveals)) and
  require their own high-entropy secret, distinct from the encryption key.
- `is_disabled: true` turns the attribute off completely: encrypted fields are neither encrypted on write nor
  decrypted on read, so entities hold whatever the column holds. It does not affect encrypted types.
- Test restoration and rotation on a copy of production data before operating on production.

See [UPGRADE.md](UPGRADE.md#upgrading-from-20-to-21) before upgrading an existing installation (and [from 1.x](UPGRADE.md#upgrading-from-1x-to-20)) and [SECURITY.md](SECURITY.md) for vulnerability reporting.
