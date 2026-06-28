# skiDB Binary Format Specification (.sdat, v1)

All integers are little-endian. All multi-byte structures described
below correspond exactly to the packing code in `Bin`, `SlottedPage`,
`Pager`, and `WriteAheadLog` in `src/skiDB.php`.

## File layout

```
[File Header — 128 bytes]
[Page 0 region is the file header itself; first real page is page 1]
[Page 1][Page 2][Page 3] ... [Page N]
```

Each on-disk "page slot" is `page_size + 64` bytes — the extra 64 bytes
is reserved headroom for AEAD encryption overhead (nonce + auth tag)
when encryption is enabled, so the slot arithmetic stays fixed-size
regardless of whether a transform is active.

### File header (128 bytes)

| Offset | Size | Field            | Notes                                  |
|--------|------|------------------|-----------------------------------------|
| 0      | 8    | magic            | `"SKIDB1\0\0"`                          |
| 8      | 4    | format_version   | currently `1`                           |
| 12     | 4    | page_size        | bytes per page, default 8192            |
| 16     | 8    | page_count       | number of allocated pages, incl. header |
| 24     | 8    | free_list_head   | page id of first free page, 0 = empty   |
| 32     | 8    | catalog_page     | root page of the schema catalog         |
| 40     | 8    | wal_page         | reserved for future inline-WAL pointer  |
| 48     | 4    | file_flags       | bit0=encrypted, bit1=compressed         |
| 52     | 16   | db_salt          | random salt used for key derivation     |
| 68     | 8    | created_at       | unix timestamp                          |
| 76     | 4    | header_checksum  | CRC32C of bytes [0..76)                 |
| 80     | 48   | reserved         | zero-filled                             |

### Page header (32 bytes, start of every page)

| Offset | Size | Field       | Notes                                       |
|--------|------|-------------|----------------------------------------------|
| 0      | 8    | page_id     |                                                |
| 8      | 1    | page_type   | see `SkiDBFormat::PAGE_TYPE_*`               |
| 9      | 1    | flags       | reserved per-page flags                       |
| 10     | 2    | slot_count  |                                                |
| 12     | 2    | free_start  | first free byte after the slot directory      |
| 14     | 2    | free_end    | first used byte of the record area            |
| 16     | 8    | next_page   | chain pointer (table chain / B+Tree sibling / freelist) |
| 24     | 4    | checksum    | CRC32C over header (checksum field zeroed) + body |
| 28     | 4    | reserved    |                                                |

### Slot directory

Immediately follows the page header. One 4-byte entry per slot:
`u16 offset, u16 length`. `offset == 0xFFFF` marks a tombstoned
(deleted) slot. Record bytes are packed from the end of the page
backward, so the directory grows forward while records grow backward,
meeting in the middle — standard slotted-page design.

### Transform framing (compression/encryption)

When neither compression nor encryption is enabled, a page's on-disk
slot is just its raw serialized bytes, zero-padded to the slot size.

When either is enabled, the stored slot is:

```
[u32 length][transformed payload ...]
```

where `transformed payload` is, in order: compress(raw page bytes) if
compression is enabled, then encrypt(...) if encryption is enabled.
Decoding reverses this: decrypt, then decompress. This framing makes
the stored content self-describing in length, so legitimate trailing
NUL bytes inside a page are never mistaken for padding.

## Write-ahead log (`<file>.sdat-wal`)

```
[8-byte magic "SKIWAL1\0"]
[record][record]...
```

Each record: `[u8 type][u32 length][payload]`.

- `BEGIN` (1): `u64 txn_id`
- `PAGE` (2): `u64 txn_id, u64 page_id, lpString before, lpString after`
- `COMMIT` (3): `u64 txn_id, u32 crc_of_txn_records`
- `ROLLBACK` (4): `u64 txn_id`

Recovery scans the WAL front to back, collects `PAGE` records per
transaction, and applies only those transactions that have a matching
`COMMIT` record — uncommitted transactions are discarded automatically,
giving crash-safe atomicity without extra bookkeeping.

## Catalog encoding

The catalog is itself stored as ordinary chained pages (`PAGE_TYPE_CATALOG`),
each holding one big length-prefixed record in slot 0. The combined record
across the chain is: `u32 table_count` followed by one length-prefixed
table-schema blob per table (column list, primary key, index list, and
auto-increment counter) — see `Catalog::encodeTableSchema()` for the
exact field order.

## Row encoding

```
u64 row_id
u8  deleted_flag
u64 ttl_expires_at   (0 = none)
<one TypeCodec-encoded value per schema column, in column order>
```

## TypeCodec value encoding

Every value is `[u8 type_tag][type-specific bytes]`:

- `NULL`: tag only, no payload.
- `INT`: 8 bytes, two's-complement.
- `FLOAT`: 4 bytes (IEEE-754 single).
- `DOUBLE`: 8 bytes (IEEE-754 double).
- `BOOL`: 1 byte, 0 or 1.
- `DECIMAL`, `STRING`, `TEXT`, `LONGTEXT`, `BINARY`, `BLOB`, `JSON`,
  `DATE`, `TIME`, `DATETIME`, `TIMESTAMP`, `UUID`, `ENUM`: length-prefixed
  string (`u32 length` + bytes).

## Index encodings

**B+Tree** leaf entry: `<encoded key><u64 row_id>`.
**B+Tree** inner entry: `<encoded key or 0xFF sentinel><u64 child_page_id>`.
Leaves are linked left-to-right via `next_page` for cheap range scans.

**Hash index** root page: `u32 bucket_count` followed by `bucket_count`
many `u64` bucket page ids (the directory). Bucket entry:
`u32 hash32, <encoded key>, u64 row_id`, with overflow pages chained via
`next_page` when a bucket fills up.
