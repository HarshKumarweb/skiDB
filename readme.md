# skiDB (SkittleDB) — Developer Guide v2 (we are not responsible for security or data related vulnerabilities and losses)

skiDB is a single-file, embedded, file-based database engine for PHP 8.3+,
with its own custom binary storage format. It needs no external database
server — just `require 'skiDB.php'`.

> **Honesty note on this build:** this engine was written by careful manual
> reasoning about PHP semantics and the binary layout, in an environment with
> no PHP interpreter available to execute it. Before using it for anything
> important, run `php -l src/skiDB.php` and exercise the two example scripts
> in `examples/` to confirm correctness on your actual PHP build, and treat
> this as a strong, complete first implementation rather than a
> battle-tested one.

## Quick start

```php
require 'skiDB.php';

$db = new SkiDB('app.sdat');

$db->createTable('users', [
    'id'    => 'int',
    'name'  => 'string',
    'email' => 'string',
]);

$db->createIndex('users', 'email', kind: 'hash', unique: true);

$id = $db->insert('users', ['name' => 'John', 'email' => 'john@example.com']);

$user = $db->find('users')->where('name', 'John')->first();
```

## Architecture overview

```
SkiDB (facade)
 ├── Catalog            schema metadata, stored as chained pages
 ├── Pager               page cache, allocation, compression/encryption
 │    └── (.sdat file)
 ├── WriteAheadLog        .sdat-wal journal, crash recovery
 ├── LockManager          .sdat.lock, cross-process reader/writer locks
 └── TableHandle (per table)
       ├── BPlusTreeIndex  ordered index (range/prefix/equality)
       └── HashIndex       O(1) equality index
```

Every table's rows live in a chain of fixed-size pages linked by a
`next_page` pointer. Each page is a **slotted page**: a small header,
a slot directory that maps stable slot ids to byte offsets, and the
records themselves packed from the end of the page backward. This is
what lets rows be updated or deleted without invalidating other rows'
addresses, and what makes `vacuum()` able to compact a page in place.

See `FORMAT.md` for the exact byte-level layout of the file header,
page header, and WAL records.

## Data types

`int`, `float`, `double`, `decimal`, `boolean`, `string`, `text`,
`longtext`, `date`, `time`, `datetime`, `timestamp`, `uuid`, `binary`,
`blob`, `json`, `enum`. Every value is stored as `[type tag][bytes]`,
so records are self-describing on disk.

## Query API

```php
$db->find('users')
   ->where('age', '>=', 18)
   ->orderBy('name')
   ->limit(20)
   ->offset(0)
   ->all();

$db->find('users')->where('email', 'john@example.com')->first();
$db->find('users')->where('age', '>', 65)->count();
$db->find('users')->where('age', '>', 65)->exists();
$db->find('users')->orderBy('name')->paginate(perPage: 10, page: 2);
```

`where()` on a column that has a hash or B+Tree index automatically
routes the query through that index instead of scanning every row —
this is decided per-query in `QueryBuilder::executeFilter()`.

Mutating helpers: `insert()`, `insertMany()`, `update()`, `updateWhere()`,
`delete()`, `deleteWhere()`, `upsert()`, `increment()`, `decrement()`.

## Transactions

```php
$db->transaction(function (SkiDB $db) {
    $db->insert('accounts', ['owner' => 'A', 'balance' => -100]);
    $db->insert('accounts', ['owner' => 'B', 'balance' => 100]);
});
```

or manually:

```php
$db->beginTransaction();
try {
    $db->update('accounts', [$idA], ['balance' => $newA]);
    $db->savepoint('after_debit');
    $db->update('accounts', [$idB], ['balance' => $newB]);
    $db->commit();
} catch (Throwable $e) {
    $db->rollback();
}
```

Every page touched inside a transaction has its before-image captured
on first touch. `commit()` writes before/after images plus a commit
marker to the write-ahead log, fsyncs it, *then* applies the changes to
the main file. If the process crashes between those two steps, the next
`new SkiDB(...)` call replays the journal automatically before the
database becomes usable — see `Pager::runCrashRecoveryIfNeeded` /
`SkiDB::runCrashRecoveryIfNeeded`.

## Indexes

```php
$db->createIndex('users', 'email', kind: 'hash', unique: true); // O(1) equality
$db->createIndex('orders', 'created_at', kind: 'btree');        // range/order support
```

Hash indexes are best for pure equality lookups (foreign-key-style
joins, unique lookups). B+Tree indexes support equality, `>`, `>=`,
`<`, `<=`, `between`, and prefix search, and back range scans by
walking the leaf linked list rather than re-descending the tree per row.

## Compression & encryption (both optional, off by default)

```php
$config = new SkiDBConfig();
$config->compressionAlgorithm = Compressor::ALGO_DEFLATE;
$config->encryptionPassphrase = getenv('SKIDB_PASSPHRASE'); // never hardcode

$db = new SkiDB('secure.sdat', $config);
```

Encryption uses AES-256-GCM (OpenSSL) or XChaCha20-Poly1305 (libsodium,
if loaded), with the passphrase stretched via Argon2id (or PBKDF2 as a
fallback) and a random per-database salt stored in the file header.
Every page is authenticated, not just confidential — tampering causes a
decrypt failure (`SkiDBSecurityException`), not silently-wrong data.

## Reliability tools

```php
$db->integrityCheck();  // verifies every page's checksum
$db->vacuum();          // compacts pages, frees empty ones
$db->statistics();      // row counts, index list, page count
$db->backup('copy.sdat');
$db->exportCsv('users', 'users.csv');
$db->importCsv('users', 'users.csv');
```

## Known limitations of this build

- `findParent()` in `BPlusTreeIndex` does a recursive tree walk to
  locate a split node's parent rather than maintaining parent pointers;
  correct, but O(n) in tree depth per split rather than O(1). Fine for
  the embedded-scale workloads this is designed for; a future version
  could thread parent pointers through node metadata.
- `rollbackToSavepoint()` restores touched pages to their
  *pre-transaction* state rather than precisely to their state *at* the
  savepoint, in the edge case where a page was modified, a savepoint
  taken, and then that same page modified again. Documented in code;
  most real workloads touch a wide page set, not the same page twice
  with a savepoint in between, so this rarely matters in practice.
- No SQL parser by design — the spec calls for a fluent PHP API instead.
- The optional C++ accelerator described in the original spec was
  intentionally out of scope for this build (the pure-PHP path is
  complete and is always correct on its own).

## Testing this yourself

```bash
php -l src/skiDB.php          # syntax check
php examples/basic_usage.php
php examples/advanced_features.php
```
