# Changelog

## 2.1.0 (2026-12-16) Named keys, binding, encrypted types, KMS and a safer encrypt:database

Most installations need no change; see [UPGRADE.md](UPGRADE.md#upgrading-from-20-to-21) for the behaviour that
changes. Check two things first: code that calls an encryptor's `encrypt()` directly on values that may already be
encrypted (it now encrypts them again, without an error), and Doctrine types named `encrypted_*` that the application
registers in code. If you ran `encrypt:database` on 2.0, read the three `encrypt:database` fixes below and check your data.

Security fixes:

- Always encrypt input. `encrypt()` returned anything shaped like ciphertext unchanged, so a user submitting a
  leaked ciphertext for the same field had it stored verbatim and later decrypted back to them. Both encryptors
  and the JSON codec now always encrypt; only `encrypt:database` skips values that already are ciphertext.
- Fix `encrypt:database` skipping rows. It paged with an offset, so every row deleted during a run made it skip
  the next one. Rows can be left unencrypted, or under a key you later removed after `rotate`. It pages by
  identifier now.
- Fix `encrypt:database` overwriting concurrent writes. It wrote back the value it had read earlier, discarding
  what the application had saved meanwhile. Each batch is now read and written in one transaction with its rows
  locked (`SELECT ... FOR UPDATE`; SQLite has no row locks). `--dry-run` opens no transaction and takes no locks.
- Fix `encrypt:database` ignoring mapped schemas. Tables of the same name in two schemas were merged into one,
  and unquoted mixed-case names were not found on PostgreSQL. Names now come from the ORM's quote strategy.
- Keep key and plaintext parameters out of stack traces by marking them `#[\SensitiveParameter]`.

Other fixes:

- Fix a flush that failed after `onFlush` leaving ciphertext in the entity, which persisting it again encrypted
  a second time. The plaintext is put back at once, unless the application changed the value.
- Fix `encrypt:database` encrypting the rows of a class that maps a column unencrypted, in a single-table hierarchy
  where another class encrypts it. It now refuses `encrypt`, `decrypt` and `rotate` for such a mapping; `status` still works.
- Make `encrypted_text` and the encrypted types work with `encryptor_service`; `encrypted_text` was broken there in 2.0.
- Keep every column when two subclasses map one field name to different columns in `encrypt:database`.
- Rotate only values that change, so an interrupted `rotate` resumes where it stopped.
- Walk a class hierarchy once in `encrypt:blind-index`, and use the blind indexes each subclass maps.
- Accept an integer `key_id` written in YAML, and check `retired_blind_index_keys` against named keys too.

Features:

- Add `encrypted_<type>` Doctrine types for every built-in type, such as `encrypted_date_immutable`, and a `types`
  option for further ones with a named key or a context of their own. Existing plaintext rows keep loading while
  `allow_plaintext` is true. `encrypted_text` is now processed by `encrypt:database`, and the README no longer says it lacks blind indexes, which it always supported;
  on DBAL 3 with PostgreSQL it carries a column comment so schema diffs recognise it.
- Add `keys`, named encryption keys, selected with `#[Encrypted(key: ...)]` or the `encrypted_key` mapping option.
- Add `#[Encrypted(bind: ...)]` and the `encrypted_bind` mapping option. A ciphertext can be bound to its table
  (`BIND_TABLE`) or its row (`BIND_ROW`), as well as its field (`BIND_FIELD`, the default). Row binding needs an
  identifier known before the INSERT.
- Add `allow_plaintext: false`, which refuses stored values that are not ciphertext.
- Add `derive_value_keys`, which encrypts every value under its own HKDF-derived key and lifts the limit of about
  2^32 values per AES-GCM key. Version 2.0 cannot read these values, and each is about 48 characters longer.
- Add named blind indexes (`#[BlindIndex(name: ...)]`), the `email` and `email_domain` normalizers, and custom
  normalizers through `BlindIndexNormalizerInterface`.
- Add `retired_blind_index_keys` to rotate the blind index key without downtime, and `BlindIndexQueryHelper::hashes()`.
  `criteria()` returns a list of hashes while retired keys are configured.
- Recompute a blind index when its source changes and fill in a missing hash on any other flush. An existing hash
  is replaced only by `encrypt:blind-index`. Accept
  integer, `Stringable` and backed enum sources.
- Add `encrypt:database status`, which counts values per algorithm and key ID without decrypting them. Support
  association identifiers in `encrypt:database`, and make `decrypt` stop on a value that a text column cannot
  hold: a NUL byte on PostgreSQL, and for `encrypted_<type>` columns invalid UTF-8 too.
- Add the `kms` option, which unwraps the configured keys through `symfony/key-management` once per key and
  process. It needs PHP 8.4 and `symfony/key-management` 8.2, which is experimental.
- Require `doctrine/dbal` 3.8 or newer, for row locks, and `symfony/polyfill-intl-idn`, which the `email` normalizers use.

## 2.0.0 (2026-10-08) Hardening, encrypted_text DBAL type, and blind-index queries

Changes three defaults that 1.x left open. Most installations need no configuration change; see
[UPGRADE.md](UPGRADE.md#upgrading-from-1x-to-20) to check yours.

- Fix an off-by-one length check that made an encrypted empty string unreadable on every subsequent load.
- Stop the unit of work from keeping the ciphertext it just wrote, which made every flush after an insert or
  update rewrite every encrypted column of that entity with a fresh IV.
- Encrypt plaintext that merely ends with the `<ENC>` suffix instead of storing it in the clear.
- Bind a ciphertext to the field it was written to, refusing reads from another field unless
  `verify_associated_data` is disabled for a rename migration.
- Refuse unauthenticated AES-CBC ciphertext, through the versioned envelope and the unversioned legacy path
  alike, unless `allow_legacy_cbc` is enabled for a migration.
- Resolve encrypted and blind-index fields that a mapped superclass declares as private properties, which
  previously threw a `ReflectionException` or silently skipped the field.
- Stop `blind_index_key` from silently falling back to the encryption key. It remains optional for
  applications that map no blind index, and is required, and must differ from `encrypt_key`, for those that
  do.
- Stop `is_disabled: true` from decrypting on load and letting the plaintext be written back to the column.
- Keep plaintext out of `EncryptException`, which exposed it to any handler that dumps exception properties.
- Add `BlindIndexQueryHelper`, which builds blind-index lookups from the mapping so a search no longer has to
  repeat the normalizer declared on the attribute.
- Add the `encrypted_text` DBAL type as an alternative to `#[Encrypted]`. It converts at the driver boundary
  rather than through lifecycle events, so array and partial hydration are decrypted too. It supports neither
  blind indexes, encrypted JSON, `encrypt:database`, nor field binding, because a DBAL type has no column
  context.
- Make `encrypt:database --dry-run` perform every transformation in memory, so it reports unreadable
  ciphertext before a real run and doubles as the 1.x to 2.0 upgrade check.

## 1.1.0 (2026-06-24) Encrypted JSON arrays and typed internals

- Add explicit encrypted array support for Doctrine `json` fields through `#[Encrypted(format: Encrypted::FORMAT_JSON)]` and the `encrypted: json` mapping option.
- Store JSON ciphertext in an exact, versioned JSON wrapper while retaining reads and maintenance-command migration of plaintext JSON arrays.
- Replace internal database-command array shapes with typed metadata objects, add a typed ciphertext-envelope decoder while retaining the existing array API, and make listener plaintext tracking object-safe.

## 1.0.0 (2026-06-23) Re-release with modernized features and security improvements

- Add a tested Rector set and upgrade guide for migrating from `specshaper/encrypt-bundle`, including modern blind-index, key-provider, hashing, mapping, and ciphertext-envelope symbols used by downstream forks.
- Make versioned AES-256-GCM authenticated encryption the default while retaining legacy CBC/GCM reads.
- Add key IDs, retired decryption keys, a key-provider interface, and the `rotate` maintenance operation.
- Store associated-data context in the ciphertext envelope so mapped field renames remain decryptable.
- Validate keys, envelopes, base64, IVs, tags, and OpenSSL failures strictly.
- Add modern `Attribute` classes with compatibility wrappers for the historical `Annotations` namespace.
- Support Doctrine's `encrypted` field mapping option.
- Preserve encrypted fields inside Doctrine embeddables across lifecycle events and maintenance commands.
- Fix multi-connection event registration and restore inserted plaintext during `postPersist`.
- Harden database commands with dry runs, confirmation, batches, transactions, quoted identifiers, and composite scalar IDs.
- Add Doctrine integration tests, PHPStan, PHP-CS-Fixer, Rector, dependency auditing, and an expanded CI matrix.
- Replace YAML service definitions with native PHP configuration and remove unused Monolog/Sodium requirements.
- Rewrite installation, rotation, migration, and security documentation.

## 3.2.0 (2024-05-30) Update
Resolve issue of child classes containing Encrypted values not persisting correctly.  
Made Twig extension an opt-out in config.  
Check for null encrypted values on insert.  
Fix command for bulk update/changes to the database.  
Restore backward compatibility for 5.4.  
Add AES-GCM-256 Encryptor  

## 3.1.0 (2023-02-22) Update
Add attribute support for #[Encrypted] attributes instead of @Encrypted annotations.  
Add option to catch doctrine events from multiple connections.  
Add encrypt and decrypt CLI commands.  
Refactor for symfony flex and Symfony 6 recommended third party bundle structure.  

## 3.0.1 (2022-03-13) Symfony 6 and PHP 8
Major backward compatibility breaking change to Symfony 6 and PHP 8.

### Encyptor Factory
- Remove logging and event dispatcher constructors
- Change constructor to allow passing of an optional encryptor class name.

Service definition was:
```yaml
    # Factory to create the encryptor/decryptor
    Kyzegs\DoctrineEncryptionBundle\Encryptors\EncryptorFactory:
        arguments: ['@logger', '@event_dispatcher']
        tags:
            - { name: monolog.logger, channel: app }
        
    Kyzegs\DoctrineEncryptionBundle\Encryptors\EncryptorInterface:
        factory: ['@Kyzegs\DoctrineEncryptionBundle\Encryptors\EncryptorFactory','createService']
        arguments:
            - '%doctrine_encryption.method%'
            - '%doctrine_encryption.encrypt_key%'
```
Service definition becomes:
```yaml
    # Factory to create the encryptor/decryptor
    Kyzegs\DoctrineEncryptionBundle\Encryptors\EncryptorFactory:
        arguments: ['@event_dispatcher']
        tags:
            - { name: monolog.logger, channel: app }

    # The encryptor service created by the factory according to the passed method and using the encrypt_key
    Kyzegs\DoctrineEncryptionBundle\Encryptors\EncryptorInterface:
        factory: ['@Kyzegs\DoctrineEncryptionBundle\Encryptors\EncryptorFactory','createService']
        arguments:
            $encryptKey: '%doctrine_encryption.encrypt_key%'
            $encryptorClass: '%doctrine_encryption.encryptor_class%' #optional
```
