# Upgrade guide

## Upgrading from 2.0 to 2.1

Existing ciphertext and blind-index hashes stay valid, and most applications need no change. Upgrade with:

```console
composer require kyzegs/doctrine-encryption-bundle:^2.1
```

### Check first if you ran `encrypt:database` on 2.0

2.0 could skip rows during `encrypt:database` (it paged by offset, so a row deleted during the run hid the next
one) and could overwrite a value the application saved while a batch was running. If you removed a retired key
after `rotate`, or are about to, some rows may still use it. With the old key still configured, run:

```bash
bin/console encrypt:database status
bin/console encrypt:database rotate --dry-run
```

`status` lists the key ID of every stored value; any value under a retired key ID, or any `plaintext` row you did
not expect, was missed. Run `rotate` to fix it, then check `status` again. 2.0 also ignored mapped schemas, so
tables of the same name in different schemas could be processed together; check those tables as well.

### Behaviour that changes

- `encrypt()` always encrypts. 2.0 returned a value shaped like ciphertext unchanged. Code that calls an
  encryptor directly and relied on that, for instance by calling `encrypt()` on a value that may already be encrypted, should test the value with
  `CiphertextEnvelope::looksLikeCiphertext()` first. Mapped fields and encrypted types gain the fix and need no
  change.
- A blind index is recomputed when its source field changes, and on any other flush a missing (null) hash is
  filled in. An existing hash is never replaced while its source is unchanged; run `encrypt:blind-index` to
  refresh hashes, also after a key or name change. A missing hash is filled in on the next update of the entity, so
  if the index column is unique and another row already has that value, that flush fails with a unique violation.
  Run `encrypt:blind-index` first to find such duplicates.
- `BlindIndexQueryHelper::criteria()` returns a list of hashes (an `IN`) only while `retired_blind_index_keys` are
  configured. Without them it returns one hash per field, as before.
- `encrypt:database` also covers `encrypted_text` columns, skips values that are already current, locks the rows of
  each batch, and needs `doctrine/dbal` 3.8 (now required). It also supports association identifiers, and `decrypt`
  stops on a value that a text column cannot hold instead of writing it. It needs the tables of entities with
  `encrypted_text` columns to exist, and `decrypt` decrypts those columns too.
- `encrypt:database` refuses `encrypt`, `decrypt` and `rotate` when, in one single-table hierarchy, a column is
  encrypted in one class and mapped unencrypted in another. 2.0 encrypted the rows of the unencrypted class.
  Map the column alike in the whole hierarchy. `status` still works.
- The bundle registers `encrypted_<type>` globally at boot. A type of that name declared under `doctrine.dbal.types`
  or tagged `doctrine.dbal.type` wins. An application that calls `Type::addType('encrypted_string', ...)` in code
  after boot now gets a "type already exists" error, and code guarded by `Type::hasType()` silently gets the
  bundle's type. Declare your type under `doctrine.dbal.types`, or rename it.
- On DBAL 3 with PostgreSQL, `encrypted_text` carries a column comment, so the next schema diff adds one. Apply it
  with your usual migration; it changes no data.

### Optional next steps

- [Strict mode](README.md#strict-mode-and-per-value-keys): set `allow_plaintext: false` once `encrypt:database
  status` shows no plaintext values.
- [Named blind indexes](README.md#searching-encrypted-values): add `name:` to a `#[BlindIndex]` so equal values in
  two columns no longer hash alike. It changes every hash of that index, so rebuild with `encrypt:blind-index`.
- [Binding](README.md#binding-a-value-to-its-place): bind a field to its table or row with `bind:`. It changes what
  existing values are bound to; follow [the procedure](README.md#changing-what-a-value-is-bound-to) first.
- [Encrypted types](README.md#encrypted-types), [named keys](README.md#named-keys) and [a KMS](README.md#using-a-kms).
- `derive_value_keys: true` only once every instance, including workers, runs 2.1: 2.0 cannot read those values.
  Each value is about 48 characters longer, so check fixed-length columns first.

## Upgrading from 1.x to 2.0

2.0 changes no PHP API, so application code stays as it is. What changed are three defaults that 1.x left
open, and most installations need no configuration change at all.

### 1. Find out whether existing data is affected

From a 2.0 checkout, point the console at production or a recent copy and run:

```bash
bin/console encrypt:database rotate --dry-run
```

The dry run decrypts and re-encrypts every value in memory and writes nothing. If it succeeds, all stored
ciphertext is readable on 2.0. If it fails, the message names the setting that row needs; enable it in the
checkout and run the dry run again until it passes, noting each setting for step 3. Blind indexes are not
covered by the dry run; they are step 2.

| If your 1.x installation… | then on 2.0… | do this |
| --- | --- | --- |
| still holds AES-CBC ciphertext, typically rows from `specshaper/encrypt-bundle` that were never rotated | reading those rows throws | set `allow_legacy_cbc: true`, rotate, remove it |
| renamed an encrypted field without rotating its values | reading those rows throws | set `verify_associated_data: false`, rotate, remove it |
| maps a `#[BlindIndex]` without setting `blind_index_key` | writing or searching a blind index throws | step 2 |
| sets `blind_index_key` to the same value as `encrypt_key` | the container refuses to compile | step 2 |
| runs with `is_disabled: true` | entities hold the stored ciphertext rather than plaintext | nothing, unless code relied on reading plaintext while disabled |

### 2. Give blind indexes their own key

1.x hashed blind indexes with `encrypt_key` whenever `blind_index_key` was unset. 2.0 requires a separate key,
and a new key changes every stored hash, so lookups find nothing until the indexes are rebuilt. 1.1 already
reads `blind_index_key`, so the least disruptive order is to do this *before* upgrading:

```bash
bin/console encrypt:genkey
```

```yaml
doctrine_encryption:
    encrypt_key: '%env(DOCTRINE_ENCRYPTION_ENCRYPT_KEY)%'
    blind_index_key: '%env(DOCTRINE_ENCRYPTION_BLIND_INDEX_KEY)%'
```

Deploy the new key and rebuild straight away, since searches miss until the rebuild finishes:

```bash
bin/console encrypt:blind-index --dry-run
bin/console encrypt:blind-index --batch-size=500
```

Installations that map no blind index can leave `blind_index_key` unset.

### 3. Upgrade

```console
composer require kyzegs/doctrine-encryption-bundle:^2.0
```

If the dry run passed, you are done. Otherwise deploy with whichever settings it named, then rotate:

```yaml
doctrine_encryption:
    allow_legacy_cbc: true          # only if the dry run asked for it
    verify_associated_data: false   # only if the dry run asked for it
```

```bash
bin/console encrypt:database rotate --batch-size=250
```

Then remove both settings and run the dry run once more. Leaving either in place reopens the gap 2.0 closes:
CBC lets anyone who can write to the database strip authentication from a value, and unverified associated
data lets a ciphertext be moved between columns.

If the dry run cannot be run against real data, enabling both settings, rotating, and removing them is always
safe: it reproduces 1.x read behaviour for exactly the length of the rotation.

## Migrating from `specshaper/encrypt-bundle`

The bundled Rector set migrates the complete public PHP API from
[`mogilvie/EncryptBundle`](https://github.com/mogilvie/EncryptBundle). It updates imports, fully-qualified names,
type declarations, attributes, inheritance, `::class` references, and PHPDoc class references. The legacy
`Annotations\Encrypted` marker is intentionally migrated to the modern `Attribute\Encrypted` class.
The set also recognizes `BlindIndex` and every other class in the current public API, including symbols that may
have been backported by downstream forks.

Back up the encryption key and the old YAML file first. Replace the package without running Symfony's Composer
scripts until the PHP and configuration migration is complete:

```console
composer remove specshaper/encrypt-bundle --no-scripts
composer require kyzegs/doctrine-encryption-bundle --no-scripts
composer require --dev rector/rector --no-scripts
```

Add the migration set to the application's `rector.php`:

```php
use Rector\Config\RectorConfig;
use Kyzegs\DoctrineEncryptionBundle\Rector\Set\DoctrineEncryptionSetList;

return RectorConfig::configure()
    ->withPaths([__DIR__.'/src', __DIR__.'/tests', __DIR__.'/config/bundles.php'])
    ->withSets([
        DoctrineEncryptionSetList::MIGRATE_FROM_SPEC_SHAPER_ENCRYPT_BUNDLE,
    ]);
```

Run Rector and review the changes:

```console
vendor/bin/rector process
```

Rector only edits PHP. If the old bundle is registered in `config/bundles.php`, including that file in
`withPaths()` replaces `SpecShaperEncryptBundle` with `DoctrineEncryptionBundle` automatically.

### Configuration and Symfony Flex

Flex recipes are useful for a fresh installation, but deliberately do not overwrite an existing application's
configuration. A recipe therefore cannot safely migrate `config/packages/spec_shaper_encrypt.yaml` or its secret.
Move the values into `config/packages/doctrine_encryption.yaml` and change the root key:

```yaml
doctrine_encryption:
    encrypt_key: '%env(DOCTRINE_ENCRYPTION_ENCRYPT_KEY)%'
    key_id: 'default'
```

Rename the environment variable in `.env.local` or the deployment secret store. Existing encryption material must
be preserved: changing the key makes existing ciphertext unreadable. The old options `is_disabled`, `connections`,
`listener_class`, `encryptor_class`, `annotation_classes`, and `enable_twig` keep the same names. The old `method`
option has been removed. See the sections below for the new key-provider, rotation, and blind-index options.

The recommended Flex integration is a recipe in `symfony/recipes-contrib`, maintained alongside releases of this
bundle. It should register `DoctrineEncryptionBundle` and create a minimal `doctrine_encryption.yaml` for new
installs; it should not attempt to delete or rewrite the legacy configuration.

### New features such as blind indexes

The original `specshaper/encrypt-bundle` does not provide blind indexes, so Rector cannot infer which encrypted
fields should receive one or safely create the required database columns. Add `#[BlindIndex]` fields explicitly,
configure a distinct `blind_index_key`, create and review the Doctrine migration, then populate existing rows with
`bin/console encrypt:blind-index --dry-run` before running it without `--dry-run`.

## Upgrading to the modernized release

1. Back up the database and every active encryption key.
2. Upgrade the package and run the application test suite.
3. Configure a stable `key_id` for the existing key.
4. Keep using the existing key initially. Legacy CBC and GCM ciphertext is read automatically.
5. Run `bin/console encrypt:database rotate --dry-run`.
6. Rotate on a tested database copy, verify representative records, and only then rotate production in batches.

New ciphertext is larger because it contains a format version, algorithm, key ID, associated-data context, IV, and authentication tag. Migrate narrow encrypted `VARCHAR` columns to a sufficient size or `TEXT` before rotating.

### Attribute namespace

Use `Kyzegs\DoctrineEncryptionBundle\Attribute\Encrypted` and `BlindIndex` in new code. The historical `Annotations` namespace remains as a deprecated compatibility layer.

### Encryption algorithm

AES-256-GCM is now the default. `AesCbcEncryptor` remains available only for compatibility and should not be selected for new writes.

### Keys

Keys are strictly validated as base64-encoded 32-byte values. Add prior keys to `decryption_keys`, indexed by the key ID embedded in their ciphertext.

Custom key and encryptor implementations should now be registered as normal Symfony services and selected with `key_provider_service` or `encryptor_service`. The historical class-name factory remains for compatibility.

### Events

The modern event names are `EncryptEvent::class` and `DecryptEvent::class`. The historical `sseb.encrypt` and `sseb.decrypt` aliases remain registered during migration.

### Removed configuration and dependencies

The unused `method` option has been removed. MonologBundle and Sodium are no longer package requirements. Twig is optional and is only needed when `enable_twig` is used.
