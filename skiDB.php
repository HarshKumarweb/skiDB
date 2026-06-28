<?php

declare(strict_types=1);








final class SkiDBFormat
{
    
    public const MAGIC = "SKIDB1\0\0";

    
    public const FORMAT_VERSION = 1;

    
    public const DEFAULT_PAGE_SIZE = 8192;

    
    public const FILE_HEADER_SIZE = 128;

    
    public const PAGE_HEADER_SIZE = 32;

    
    public const SLOT_ENTRY_SIZE = 4; 

    
    public const PAGE_TYPE_FREE        = 0x00;
    public const PAGE_TYPE_FILE_HEADER = 0x01;
    public const PAGE_TYPE_CATALOG     = 0x02;
    public const PAGE_TYPE_TABLE_DATA  = 0x03;
    public const PAGE_TYPE_BTREE_LEAF  = 0x04;
    public const PAGE_TYPE_BTREE_INNER = 0x05;
    public const PAGE_TYPE_HASH_BUCKET = 0x06;
    public const PAGE_TYPE_OVERFLOW    = 0x07;
    public const PAGE_TYPE_FREELIST    = 0x08;

    
    public const FLAG_ENCRYPTED   = 0x01;
    public const FLAG_COMPRESSED  = 0x02;
    public const FLAG_DIRTY_SHUT  = 0x04; 

    
    public const WAL_MAGIC = "SKIWAL1\0";
    public const WAL_REC_BEGIN    = 1;
    public const WAL_REC_PAGE     = 2; 
    public const WAL_REC_COMMIT   = 3;
    public const WAL_REC_ROLLBACK = 4;

    
    public const MAX_INLINE_RECORD = 2048;
}






class SkiDBException extends \RuntimeException {}


class SkiDBCorruptionException extends SkiDBException {}


class SkiDBSchemaException extends SkiDBException {}


class SkiDBNotFoundException extends SkiDBException {}


class SkiDBTransactionException extends SkiDBException {}


class SkiDBLockException extends SkiDBException {}


class SkiDBSecurityException extends SkiDBException {}


class SkiDBConstraintException extends SkiDBException {}






final class Bin
{
    public static function u8(int $v): string
    {
        return pack('C', $v & 0xFF);
    }

    public static function u16(int $v): string
    {
        return pack('v', $v & 0xFFFF);
    }

    public static function u32(int $v): string
    {
        return pack('V', $v & 0xFFFFFFFF);
    }

    
    public static function u64(int $v): string
    {
        return pack('P', $v);
    }

    public static function readU8(string $s, int $off): int
    {
        return ord($s[$off]);
    }

    public static function readU16(string $s, int $off): int
    {
        return unpack('v', substr($s, $off, 2))[1];
    }

    public static function readU32(string $s, int $off): int
    {
        return unpack('V', substr($s, $off, 4))[1];
    }

    public static function readU64(string $s, int $off): int
    {
        return unpack('P', substr($s, $off, 8))[1];
    }

    
    public static function lpString(string $s): string
    {
        return self::u32(strlen($s)) . $s;
    }

    
    public static function readLpString(string $s, int $off): array
    {
        $len = self::readU32($s, $off);
        $val = substr($s, $off + 4, $len);
        return [$val, $off + 4 + $len];
    }

    
    public static function fixedStr(string $s, int $width): string
    {
        $s = substr($s, 0, $width);
        return $s . str_repeat("\0", $width - strlen($s));
    }
}






final class Crc32c
{
    private static ?array $table = null;

    private const POLY = 0x82F63B78; 

    private static function table(): array
    {
        if (self::$table !== null) {
            return self::$table;
        }
        $table = [];
        for ($i = 0; $i < 256; $i++) {
            $c = $i;
            for ($k = 0; $k < 8; $k++) {
                $c = ($c & 1) ? (self::POLY ^ ($c >> 1)) : ($c >> 1);
            }
            $table[$i] = $c;
        }
        self::$table = $table;
        return $table;
    }

    
    public static function compute(string $data): int
    {
        $table = self::table();
        $crc = 0xFFFFFFFF;
        $len = strlen($data);
        for ($i = 0; $i < $len; $i++) {
            $crc = ($table[($crc ^ ord($data[$i])) & 0xFF] ^ ($crc >> 8)) & 0xFFFFFFFF;
        }
        return ($crc ^ 0xFFFFFFFF) & 0xFFFFFFFF;
    }

    
    public static function verify(string $data, int $expected): bool
    {
        return self::compute($data) === $expected;
    }
}






final class Compressor
{
    public const ALGO_NONE    = 0;
    public const ALGO_DEFLATE = 1;
    public const ALGO_ZSTD    = 2;
    public const ALGO_GZIP    = 3;

    public function __construct(private int $algorithm = self::ALGO_DEFLATE)
    {
    }

    public static function isAvailable(int $algorithm): bool
    {
        return match ($algorithm) {
            self::ALGO_NONE    => true,
            self::ALGO_DEFLATE, self::ALGO_GZIP => function_exists('gzdeflate'),
            self::ALGO_ZSTD    => function_exists('zstd_compress'),
            default => false,
        };
    }

    
    public function compress(string $data): string
    {
        
        
        if ($this->algorithm === self::ALGO_NONE || strlen($data) < 64) {
            return Bin::u8(self::ALGO_NONE) . $data;
        }

        $compressed = match ($this->algorithm) {
            self::ALGO_DEFLATE => @gzdeflate($data, 6),
            self::ALGO_GZIP    => @gzencode($data, 6),
            self::ALGO_ZSTD    => function_exists('zstd_compress') ? @zstd_compress($data, 3) : false,
            default => false,
        };

        if ($compressed === false || strlen($compressed) >= strlen($data)) {
            
            
            return Bin::u8(self::ALGO_NONE) . $data;
        }

        return Bin::u8($this->algorithm) . $compressed;
    }

    
    public function decompress(string $block): string
    {
        if ($block === '') {
            return '';
        }
        $algo = Bin::readU8($block, 0);
        $payload = substr($block, 1);

        return match ($algo) {
            self::ALGO_NONE    => $payload,
            self::ALGO_DEFLATE => $this->mustString(@gzinflate($payload), 'deflate'),
            self::ALGO_GZIP    => $this->mustString(@gzdecode($payload), 'gzip'),
            self::ALGO_ZSTD    => $this->mustString(
                function_exists('zstd_uncompress') ? @zstd_uncompress($payload) : false,
                'zstd'
            ),
            default => throw new SkiDBCorruptionException("Unknown compression algorithm tag: {$algo}"),
        };
    }

    private function mustString(string|false $v, string $algoName): string
    {
        if ($v === false) {
            throw new SkiDBCorruptionException("Failed to decompress block using algorithm '{$algoName}'.");
        }
        return $v;
    }
}






final class Crypto
{
    public const CIPHER_NONE              = 0;
    public const CIPHER_XCHACHA20POLY1305 = 1;
    public const CIPHER_AES256GCM         = 2;

    public const KDF_PBKDF2   = 1;
    public const KDF_ARGON2ID = 2;

    private string $masterKey;
    private int $cipher;
    private int $kdf;

    public function __construct(
        #[\SensitiveParameter] string $passphrase,
        private string $dbSalt,
        int $cipher = self::CIPHER_AES256GCM,
        int $kdf = self::KDF_ARGON2ID,
    ) {
        if ($cipher === self::CIPHER_XCHACHA20POLY1305 && !extension_loaded('sodium')) {
            $cipher = self::CIPHER_AES256GCM;
        }
        $this->cipher = $cipher;

        if ($kdf === self::KDF_ARGON2ID && !extension_loaded('sodium')) {
            $kdf = self::KDF_PBKDF2;
        }
        $this->kdf = $kdf;

        $this->masterKey = $this->deriveKey($passphrase, $dbSalt, $kdf);
    }

    
    public static function generateSalt(): string
    {
        return random_bytes(16);
    }

    
    private function deriveKey(#[\SensitiveParameter] string $passphrase, string $salt, int $kdf): string
    {
        if ($kdf === self::KDF_ARGON2ID && extension_loaded('sodium') && function_exists('sodium_crypto_pwhash')) {
            $saltForSodium = substr($salt . $salt . $salt, 0, SODIUM_CRYPTO_PWHASH_SALTBYTES);
            return sodium_crypto_pwhash(
                32,
                $passphrase,
                $saltForSodium,
                SODIUM_CRYPTO_PWHASH_OPSLIMIT_INTERACTIVE,
                SODIUM_CRYPTO_PWHASH_MEMLIMIT_INTERACTIVE,
            );
        }

        
        $this->kdf = self::KDF_PBKDF2;
        return hash_pbkdf2('sha256', $passphrase, $salt, 200_000, 32, true);
    }

    
    public function encrypt(string $plaintext, int $pageId): string
    {
        $aad = Bin::u64($pageId);

        if ($this->cipher === self::CIPHER_XCHACHA20POLY1305 && extension_loaded('sodium')) {
            $nonce = random_bytes(SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_NPUBBYTES);
            $ct = sodium_crypto_aead_xchacha20poly1305_ietf_encrypt($plaintext, $aad, $nonce, $this->masterKey);
            return Bin::u8(self::CIPHER_XCHACHA20POLY1305) . $nonce . $ct;
        }

        
        $nonce = random_bytes(12); 
        $tag = '';
        $ct = openssl_encrypt(
            $plaintext,
            'aes-256-gcm',
            $this->masterKey,
            OPENSSL_RAW_DATA,
            $nonce,
            $tag,
            $aad,
            16,
        );
        if ($ct === false) {
            throw new SkiDBSecurityException('AES-256-GCM encryption failed.');
        }
        return Bin::u8(self::CIPHER_AES256GCM) . $nonce . $tag . $ct;
    }

    
    public function decrypt(string $blob, int $pageId): string
    {
        if ($blob === '') {
            return '';
        }
        $aad = Bin::u64($pageId);
        $cipherTag = Bin::readU8($blob, 0);

        if ($cipherTag === self::CIPHER_XCHACHA20POLY1305) {
            if (!extension_loaded('sodium')) {
                throw new SkiDBSecurityException('Page encrypted with XChaCha20-Poly1305 but sodium extension is unavailable.');
            }
            $nonceLen = SODIUM_CRYPTO_AEAD_XCHACHA20POLY1305_IETF_NPUBBYTES;
            $nonce = substr($blob, 1, $nonceLen);
            $ct = substr($blob, 1 + $nonceLen);
            $pt = sodium_crypto_aead_xchacha20poly1305_ietf_decrypt($ct, $aad, $nonce, $this->masterKey);
            if ($pt === false) {
                throw new SkiDBSecurityException("Authentication failed decrypting page {$pageId} (tampered or wrong key).");
            }
            return $pt;
        }

        if ($cipherTag === self::CIPHER_AES256GCM) {
            $nonce = substr($blob, 1, 12);
            $tag = substr($blob, 13, 16);
            $ct = substr($blob, 29);
            $pt = openssl_decrypt(
                $ct,
                'aes-256-gcm',
                $this->masterKey,
                OPENSSL_RAW_DATA,
                $nonce,
                $tag,
                $aad,
            );
            if ($pt === false) {
                throw new SkiDBSecurityException("Authentication failed decrypting page {$pageId} (tampered or wrong key).");
            }
            return $pt;
        }

        throw new SkiDBCorruptionException("Unknown cipher tag {$cipherTag} on page {$pageId}.");
    }

    
    public static function hmac(string $data, string $key): string
    {
        return hash_hmac('sha256', $data, $key, true);
    }

    public function cipherId(): int
    {
        return $this->cipher;
    }

    public function kdfId(): int
    {
        return $this->kdf;
    }
}






final class SlottedPage
{
    public const TOMBSTONE_OFFSET = 0xFFFF;

    public int $pageId;
    public int $pageType;
    public int $flags = 0;
    public int $nextPage = 0;

    
    private array $slots = [];

    
    private string $buffer;

    private int $pageSize;
    private int $freeStart; 
    private int $freeEnd;   

    public function __construct(int $pageId, int $pageType, int $pageSize)
    {
        $this->pageId = $pageId;
        $this->pageType = $pageType;
        $this->pageSize = $pageSize;
        $this->freeStart = SkiDBFormat::PAGE_HEADER_SIZE;
        $this->freeEnd = $pageSize;
        $this->buffer = str_repeat("\0", $pageSize);
    }

    public function pageSize(): int
    {
        return $this->pageSize;
    }

    public function slotCount(): int
    {
        return count($this->slots);
    }

    public function freeSpace(): int
    {
        return max(0, $this->freeEnd - $this->freeStart - SkiDBFormat::SLOT_ENTRY_SIZE);
    }

    public function insert(string $record): int
    {
        $needed = strlen($record) + SkiDBFormat::SLOT_ENTRY_SIZE;
        if ($needed > $this->freeSpace() + SkiDBFormat::SLOT_ENTRY_SIZE) {
            throw new SkiDBException('SlottedPage::insert: not enough free space on page ' . $this->pageId);
        }

        $slotId = $this->allocateSlotId();
        $offset = $this->freeEnd - strlen($record);
        $this->writeBytes($offset, $record);
        $this->freeEnd = $offset;
        $this->slots[$slotId] = ['offset' => $offset, 'length' => strlen($record)];
        $this->freeStart += SkiDBFormat::SLOT_ENTRY_SIZE;

        return $slotId;
    }

    private function allocateSlotId(): int
    {
        foreach ($this->slots as $id => $slot) {
            if ($slot['offset'] === self::TOMBSTONE_OFFSET) {
                return $id;
            }
        }
        return count($this->slots);
    }

    public function read(int $slotId): ?string
    {
        $slot = $this->slots[$slotId] ?? null;
        if ($slot === null || $slot['offset'] === self::TOMBSTONE_OFFSET) {
            return null;
        }
        return substr($this->buffer, $slot['offset'], $slot['length']);
    }

    public function update(int $slotId, string $newRecord): int
    {
        $slot = $this->slots[$slotId] ?? null;
        if ($slot === null || $slot['offset'] === self::TOMBSTONE_OFFSET) {
            throw new SkiDBException("SlottedPage::update: slot {$slotId} does not exist on page {$this->pageId}");
        }

        if (strlen($newRecord) <= $slot['length']) {
            $this->writeBytes($slot['offset'], $newRecord);
            $this->slots[$slotId]['length'] = strlen($newRecord);
            return $slotId;
        }

        if (strlen($newRecord) > $this->freeSpace() + $slot['length']) {
            throw new SkiDBException('SlottedPage::update: not enough free space for growth on page ' . $this->pageId);
        }
        $offset = $this->freeEnd - strlen($newRecord);
        $this->writeBytes($offset, $newRecord);
        $this->freeEnd = $offset;
        $this->slots[$slotId] = ['offset' => $offset, 'length' => strlen($newRecord)];
        return $slotId;
    }

    public function delete(int $slotId): void
    {
        if (!isset($this->slots[$slotId])) {
            return;
        }
        $this->slots[$slotId] = ['offset' => self::TOMBSTONE_OFFSET, 'length' => 0];
    }

    public function isTombstone(int $slotId): bool
    {
        return ($this->slots[$slotId]['offset'] ?? null) === self::TOMBSTONE_OFFSET;
    }

    public function exists(int $slotId): bool
    {
        return isset($this->slots[$slotId]) && !$this->isTombstone($slotId);
    }

    
    public function liveSlotIds(): array
    {
        $out = [];
        foreach ($this->slots as $id => $slot) {
            if ($slot['offset'] !== self::TOMBSTONE_OFFSET) {
                $out[] = $id;
            }
        }
        return $out;
    }

    
    public function compact(): void
    {
        $live = array_filter($this->slots, fn ($s) => $s['offset'] !== self::TOMBSTONE_OFFSET);
        uasort($live, fn ($a, $b) => $b['offset'] <=> $a['offset']);

        $cursor = $this->pageSize;
        $newBuffer = $this->buffer;
        foreach ($live as $slotId => $slot) {
            $bytes = substr($this->buffer, $slot['offset'], $slot['length']);
            $cursor -= $slot['length'];
            $newBuffer = substr_replace($newBuffer, $bytes, $cursor, $slot['length']);
            $this->slots[$slotId] = ['offset' => $cursor, 'length' => $slot['length']];
        }
        $this->buffer = $newBuffer;
        $this->freeEnd = $cursor;

        $maxLiveId = $live === [] ? -1 : max(array_keys($live));
        foreach (array_keys($this->slots) as $id) {
            if ($id > $maxLiveId) {
                unset($this->slots[$id]);
            }
        }
        $this->freeStart = SkiDBFormat::PAGE_HEADER_SIZE + count($this->slots) * SkiDBFormat::SLOT_ENTRY_SIZE;
    }

    private function writeBytes(int $offset, string $bytes): void
    {
        $this->buffer = substr_replace($this->buffer, $bytes, $offset, strlen($bytes));
    }

    
    public function serialize(): string
    {
        $headerNoChecksum = Bin::u64($this->pageId)
            . Bin::u8($this->pageType)
            . Bin::u8($this->flags)
            . Bin::u16(count($this->slots))
            . Bin::u16($this->freeStart)
            . Bin::u16($this->freeEnd)
            . Bin::u64($this->nextPage);
        
        $headerNoChecksum .= str_repeat("\0", 4); 

        $slotDir = '';
        $maxSlot = $this->slots === [] ? -1 : max(array_keys($this->slots));
        for ($i = 0; $i <= $maxSlot; $i++) {
            $s = $this->slots[$i] ?? ['offset' => SlottedPage::TOMBSTONE_OFFSET, 'length' => 0];
            $slotDir .= Bin::u16($s['offset']) . Bin::u16($s['length']);
        }

        $body = substr($this->buffer, SkiDBFormat::PAGE_HEADER_SIZE);
        $body = substr_replace($body, $slotDir, 0, strlen($slotDir));

        $checksum = Crc32c::compute($headerNoChecksum . $body);
        $header = substr($headerNoChecksum, 0, 24) . Bin::u32($checksum);

        return $header . $body;
    }

    
    public static function deserialize(string $raw, int $pageSize): self
    {
        if (strlen($raw) !== $pageSize) {
            throw new SkiDBCorruptionException('Page size mismatch on deserialize: expected ' . $pageSize . ' got ' . strlen($raw));
        }

        $pageId = Bin::readU64($raw, 0);
        $pageType = Bin::readU8($raw, 8);
        $flags = Bin::readU8($raw, 9);
        $slotCount = Bin::readU16($raw, 10);
        $freeStart = Bin::readU16($raw, 12);
        $freeEnd = Bin::readU16($raw, 14);
        $nextPage = Bin::readU64($raw, 16);
        $storedChecksum = Bin::readU32($raw, 24);

        $headerZeroChecksum = substr($raw, 0, 24) . str_repeat("\0", 4);
        $body = substr($raw, SkiDBFormat::PAGE_HEADER_SIZE);
        $computed = Crc32c::compute($headerZeroChecksum . $body);
        if ($computed !== $storedChecksum) {
            throw new SkiDBCorruptionException(
                "Checksum mismatch on page {$pageId}: expected {$storedChecksum}, computed {$computed}. The page is likely corrupted."
            );
        }

        $page = new self($pageId, $pageType, $pageSize);
        $page->flags = $flags;
        $page->nextPage = $nextPage;
        $page->freeStart = $freeStart;
        $page->freeEnd = $freeEnd;
        $page->buffer = $raw;

        $slots = [];
        for ($i = 0; $i < $slotCount; $i++) {
            $off = SkiDBFormat::PAGE_HEADER_SIZE + $i * SkiDBFormat::SLOT_ENTRY_SIZE;
            $offset = Bin::readU16($raw, $off);
            $length = Bin::readU16($raw, $off + 2);
            $slots[$i] = ['offset' => $offset, 'length' => $length];
        }
        $page->slots = $slots;

        return $page;
    }
}






final class Pager
{
    
    private $fh;

    private int $pageSize;
    private int $pageCount;
    private int $freeListHead;
    private int $catalogPage;
    private int $walPage;
    private int $fileFlags;

    
    private array $cache = [];

    
    private array $dirty = [];

    private int $cacheCapacity;

    private ?Compressor $compressor = null;
    private ?Crypto $crypto = null;

    public string $dbSalt = '';

    private bool $newFile;

    public function __construct(
        private string $path,
        int $pageSize = SkiDBFormat::DEFAULT_PAGE_SIZE,
        int $cacheCapacity = 512,
    ) {
        $this->pageSize = $pageSize;
        $this->cacheCapacity = $cacheCapacity;
        $this->newFile = !file_exists($path);

        $mode = $this->newFile ? 'w+b' : 'r+b';
        $fh = fopen($path, $mode);
        if ($fh === false) {
            throw new SkiDBException("Unable to open database file '{$path}' for read/write.");
        }
        $this->fh = $fh;

        if ($this->newFile) {
            $this->initializeNewFile();
        } else {
            $this->readFileHeader();
        }
    }

    public function isNewFile(): bool
    {
        return $this->newFile;
    }

    public function setCompressor(?Compressor $c): void
    {
        $this->compressor = $c;
    }

    public function setCrypto(?Crypto $c): void
    {
        $this->crypto = $c;
    }

    public function pageSize(): int
    {
        return $this->pageSize;
    }

    public function pageCount(): int
    {
        return $this->pageCount;
    }

    public function catalogPage(): int
    {
        return $this->catalogPage;
    }

    public function setCatalogPage(int $pageId): void
    {
        $this->catalogPage = $pageId;
        $this->writeFileHeader();
    }

    public function walPage(): int
    {
        return $this->walPage;
    }

    public function fileFlags(): int
    {
        return $this->fileFlags;
    }

    public function setFileFlags(int $flags): void
    {
        $this->fileFlags = $flags;
        $this->writeFileHeader();
    }

    
    private function initializeNewFile(): void
    {
        $this->pageCount = 1; 
        $this->freeListHead = 0; 
        $this->catalogPage = 0;  
        $this->walPage = 0;
        $this->fileFlags = 0;
        $this->dbSalt = random_bytes(16);
        $this->writeFileHeader();
        fflush($this->fh);
    }

    
    private function writeFileHeader(): void
    {
        $head = SkiDBFormat::MAGIC
            . Bin::u32(SkiDBFormat::FORMAT_VERSION)
            . Bin::u32($this->pageSize)
            . Bin::u64($this->pageCount)
            . Bin::u64($this->freeListHead)
            . Bin::u64($this->catalogPage)
            . Bin::u64($this->walPage)
            . Bin::u32($this->fileFlags)
            . Bin::fixedStr($this->dbSalt, 16)
            . Bin::u64(time());

        $checksum = Crc32c::compute($head);
        $head .= Bin::u32($checksum);
        $head .= str_repeat("\0", SkiDBFormat::FILE_HEADER_SIZE - strlen($head));

        fseek($this->fh, 0);
        fwrite($this->fh, $head);
    }

    private function readFileHeader(): void
    {
        fseek($this->fh, 0);
        $head = fread($this->fh, SkiDBFormat::FILE_HEADER_SIZE);
        if ($head === false || strlen($head) < SkiDBFormat::FILE_HEADER_SIZE) {
            throw new SkiDBCorruptionException("File '{$this->path}' is too small to contain a valid skiDB header.");
        }

        $magic = substr($head, 0, 8);
        if ($magic !== SkiDBFormat::MAGIC) {
            throw new SkiDBCorruptionException("File '{$this->path}' is not a skiDB file (bad magic bytes).");
        }

        $version = Bin::readU32($head, 8);
        if ($version !== SkiDBFormat::FORMAT_VERSION) {
            throw new SkiDBCorruptionException("Unsupported skiDB format version {$version}.");
        }

        $this->pageSize = Bin::readU32($head, 12);
        $this->pageCount = Bin::readU64($head, 16);
        $this->freeListHead = Bin::readU64($head, 24);
        $this->catalogPage = Bin::readU64($head, 32);
        $this->walPage = Bin::readU64($head, 40);
        $this->fileFlags = Bin::readU32($head, 48);
        $this->dbSalt = substr($head, 52, 16);

        $storedChecksum = Bin::readU32($head, 76);
        $computed = Crc32c::compute(substr($head, 0, 76));
        if ($computed !== $storedChecksum) {
            throw new SkiDBCorruptionException("File header checksum mismatch in '{$this->path}': the header is corrupted.");
        }
    }

    public function freeListHead(): int
    {
        return $this->freeListHead;
    }

    public function setWalPage(int $pageId): void
    {
        $this->walPage = $pageId;
        $this->writeFileHeader();
    }

    
    public function allocatePage(int $pageType): SlottedPage
    {
        if ($this->freeListHead !== 0) {
            $reused = $this->fetchPage($this->freeListHead);
            $nextFree = $reused->nextPage;
            $pageId = $reused->pageId;
            $this->freeListHead = $nextFree;
            $this->writeFileHeader();

            $page = new SlottedPage($pageId, $pageType, $this->pageSize);
            $this->cache[$pageId] = $page;
            $this->dirty[$pageId] = true;
            $this->touchCache($pageId);
            return $page;
        }

        $pageId = $this->pageCount;
        $this->pageCount++;
        $this->writeFileHeader();

        $page = new SlottedPage($pageId, $pageType, $this->pageSize);
        $this->cache[$pageId] = $page;
        $this->dirty[$pageId] = true;
        $this->touchCache($pageId);
        return $page;
    }

    
    public function freePage(int $pageId): void
    {
        if ($this->dirtyHook !== null && !isset($this->dirty[$pageId])) {
            ($this->dirtyHook)($pageId);
        }
        $page = new SlottedPage($pageId, SkiDBFormat::PAGE_TYPE_FREE, $this->pageSize);
        $page->nextPage = $this->freeListHead;
        $this->cache[$pageId] = $page;
        $this->dirty[$pageId] = true;
        $this->freeListHead = $pageId;
        $this->writeFileHeader();
    }

    
    public function fetchPage(int $pageId): SlottedPage
    {
        if (isset($this->cache[$pageId])) {
            $this->touchCache($pageId);
            return $this->cache[$pageId];
        }

        if ($pageId >= $this->pageCount) {
            throw new SkiDBNotFoundException("Page {$pageId} does not exist (page_count={$this->pageCount}).");
        }

        $offset = SkiDBFormat::FILE_HEADER_SIZE + $pageId * $this->onDiskPageSlotSize();
        fseek($this->fh, $offset);
        $raw = fread($this->fh, $this->onDiskPageSlotSize());
        if ($raw === false) {
            throw new SkiDBException("I/O error reading page {$pageId}.");
        }

        $raw = $this->decodeStoredPage($raw, $pageId);
        $page = SlottedPage::deserialize($raw, $this->pageSize);

        $this->cache[$pageId] = $page;
        $this->touchCache($pageId);
        $this->evictIfNeeded();

        return $page;
    }

    
    private ?\Closure $dirtyHook = null;

    
    public function setDirtyHook(?\Closure $hook): void
    {
        $this->dirtyHook = $hook;
    }

    public function markDirty(int $pageId): void
    {
        if ($this->dirtyHook !== null && !isset($this->dirty[$pageId])) {
            ($this->dirtyHook)($pageId);
        }
        $this->dirty[$pageId] = true;
    }

    
    public function fetchPageOrAllocate(int $pageId, int $pageType): SlottedPage
    {
        if ($pageId < $this->pageCount) {
            return $this->fetchPage($pageId);
        }
        return $this->allocatePage($pageType);
    }

    
    public function replacePage(SlottedPage $page): void
    {
        $this->cache[$page->pageId] = $page;
        $this->dirty[$page->pageId] = true;
    }

    
    private function onDiskPageSlotSize(): int
    {
        return $this->pageSize + 64;
    }

    private function decodeStoredPage(string $raw, int $pageId): string
    {
        
        
        
        
        
        
        if (!$this->crypto && !$this->compressor) {
            return substr($raw, 0, $this->pageSize);
        }
        return $this->decodeTransformed($raw, $pageId);
    }

    private function decodeTransformed(string $stored, int $pageId): string
    {
        $len = Bin::readU32($stored, 0);
        $payload = substr($stored, 4, $len);

        if ($this->crypto) {
            $payload = $this->crypto->decrypt($payload, $pageId);
        }
        if ($this->compressor) {
            $payload = $this->compressor->decompress($payload);
        }

        if (strlen($payload) !== $this->pageSize) {
            throw new SkiDBCorruptionException("Decoded page {$pageId} has wrong size after transforms.");
        }
        return $payload;
    }

    private function encodeForStorage(string $rawPage, int $pageId): string
    {
        if (!$this->crypto && !$this->compressor) {
            $slot = $this->onDiskPageSlotSize();
            return Bin::fixedStr($rawPage, $slot);
        }

        $payload = $rawPage;
        if ($this->compressor) {
            $payload = $this->compressor->compress($payload);
        }
        if ($this->crypto) {
            $payload = $this->crypto->encrypt($payload, $pageId);
        }

        $framed = Bin::u32(strlen($payload)) . $payload;
        $slot = $this->onDiskPageSlotSize();
        if (strlen($framed) > $slot) {
            throw new SkiDBException("Encoded page {$pageId} ({$framed} bytes) exceeds reserved slot size ({$slot}). Increase page slot reservation.");
        }
        return Bin::fixedStr($framed, $slot);
    }

    
    private function touchCache(int $pageId): void
    {
        $page = $this->cache[$pageId];
        unset($this->cache[$pageId]);
        $this->cache[$pageId] = $page;
    }

    
    private function evictIfNeeded(): void
    {
        if (count($this->cache) <= $this->cacheCapacity) {
            return;
        }
        foreach (array_keys($this->cache) as $pageId) {
            if (count($this->cache) <= $this->cacheCapacity) {
                break;
            }
            if (!isset($this->dirty[$pageId])) {
                unset($this->cache[$pageId]);
            }
        }
    }

    
    public function flush(): void
    {
        foreach (array_keys($this->dirty) as $pageId) {
            $page = $this->cache[$pageId] ?? null;
            if ($page === null) {
                continue;
            }
            $raw = $page->serialize();
            $encoded = $this->encodeForStorage($raw, $pageId);
            $offset = SkiDBFormat::FILE_HEADER_SIZE + $pageId * $this->onDiskPageSlotSize();
            fseek($this->fh, $offset);
            fwrite($this->fh, $encoded);
        }
        $this->dirty = [];
        $this->evictIfNeeded();
    }

    
    public function sync(): void
    {
        fflush($this->fh);
        
        
        
        
        
        if (function_exists('fsync') && is_resource($this->fh)) {
            
            
            @fsync($this->fh);
        }
    }

    public function close(): void
    {
        if (is_resource($this->fh)) {
            fflush($this->fh);
            fclose($this->fh);
        }
    }

    public function __destruct()
    {
        if (is_resource($this->fh)) {
            fclose($this->fh);
        }
    }

    
    public function rawHandle()
    {
        return $this->fh;
    }
}






final class WriteAheadLog
{
    
    private $fh;
    private string $walPath;
    private int $currentTxnId = 0;
    private bool $txnOpen = false;

    
    private string $txnAccumulator = '';

    public function __construct(private string $dbPath)
    {
        $this->walPath = $dbPath . '-wal';
        $isNew = !file_exists($this->walPath);
        $fh = fopen($this->walPath, 'c+b');
        if ($fh === false) {
            throw new SkiDBException("Unable to open WAL file '{$this->walPath}'.");
        }
        $this->fh = $fh;

        if ($isNew || $this->currentSize() === 0) {
            fseek($this->fh, 0);
            fwrite($this->fh, SkiDBFormat::WAL_MAGIC);
            fflush($this->fh);
        }
    }

    private function currentSize(): int
    {
        fseek($this->fh, 0, SEEK_END);
        return ftell($this->fh);
    }

    public function walFilePath(): string
    {
        return $this->walPath;
    }

    
    public function begin(int $txnId): void
    {
        $this->currentTxnId = $txnId;
        $this->txnOpen = true;
        $this->txnAccumulator = '';
        $payload = Bin::u64($txnId);
        $this->appendRecord(SkiDBFormat::WAL_REC_BEGIN, $payload);
    }

    
    public function logPage(int $pageId, string $beforeBytes, string $afterBytes): void
    {
        if (!$this->txnOpen) {
            throw new SkiDBTransactionException('WriteAheadLog::logPage called with no open transaction.');
        }
        $payload = Bin::u64($this->currentTxnId)
            . Bin::u64($pageId)
            . Bin::lpString($beforeBytes)
            . Bin::lpString($afterBytes);
        $this->appendRecord(SkiDBFormat::WAL_REC_PAGE, $payload);
    }

    
    public function commit(): void
    {
        if (!$this->txnOpen) {
            throw new SkiDBTransactionException('WriteAheadLog::commit called with no open transaction.');
        }
        $crc = Crc32c::compute($this->txnAccumulator);
        $payload = Bin::u64($this->currentTxnId) . Bin::u32($crc);
        $this->appendRecord(SkiDBFormat::WAL_REC_COMMIT, $payload);
        fflush($this->fh);
        $this->txnOpen = false;
    }

    
    public function rollback(): void
    {
        if (!$this->txnOpen) {
            return;
        }
        $payload = Bin::u64($this->currentTxnId);
        $this->appendRecord(SkiDBFormat::WAL_REC_ROLLBACK, $payload);
        fflush($this->fh);
        $this->txnOpen = false;
    }

    private function appendRecord(int $type, string $payload): void
    {
        $record = Bin::u8($type) . Bin::u32(strlen($payload)) . $payload;
        $this->txnAccumulator .= $record;
        fseek($this->fh, 0, SEEK_END);
        fwrite($this->fh, $record);
    }

    
    public function checkpointClear(): void
    {
        ftruncate($this->fh, 0);
        fseek($this->fh, 0);
        fwrite($this->fh, SkiDBFormat::WAL_MAGIC);
        fflush($this->fh);
    }

    
    public function scanForRecovery(): array
    {
        fseek($this->fh, 0);
        $magic = fread($this->fh, 8);
        if ($magic !== SkiDBFormat::WAL_MAGIC) {
            
            return [];
        }

        
        $pending = [];
        
        $committed = [];

        while (!feof($this->fh)) {
            $typeByte = fread($this->fh, 1);
            if ($typeByte === false || $typeByte === '') {
                break;
            }
            $type = ord($typeByte);
            $lenBytes = fread($this->fh, 4);
            if ($lenBytes === false || strlen($lenBytes) < 4) {
                break; 
            }
            $len = unpack('V', $lenBytes)[1];
            $payload = fread($this->fh, $len);
            if ($payload === false || strlen($payload) < $len) {
                break; 
            }

            switch ($type) {
                case SkiDBFormat::WAL_REC_BEGIN:
                    $txnId = Bin::readU64($payload, 0);
                    $pending[$txnId] = $pending[$txnId] ?? [];
                    break;

                case SkiDBFormat::WAL_REC_PAGE:
                    $txnId = Bin::readU64($payload, 0);
                    $pageId = Bin::readU64($payload, 8);
                    [, $next] = Bin::readLpString($payload, 16); 
                    [$after, ] = Bin::readLpString($payload, $next);
                    $pending[$txnId][$pageId] = $after;
                    break;

                case SkiDBFormat::WAL_REC_COMMIT:
                    $txnId = Bin::readU64($payload, 0);
                    $committed[$txnId] = true;
                    break;

                case SkiDBFormat::WAL_REC_ROLLBACK:
                    $txnId = Bin::readU64($payload, 0);
                    unset($pending[$txnId]);
                    break;
            }
        }

        $result = [];
        foreach ($committed as $txnId => $_) {
            if (isset($pending[$txnId])) {
                $result[$txnId] = $pending[$txnId];
            }
        }
        return $result;
    }

    public function close(): void
    {
        if (is_resource($this->fh)) {
            fflush($this->fh);
            fclose($this->fh);
        }
    }

    public function __destruct()
    {
        if (is_resource($this->fh)) {
            fclose($this->fh);
        }
    }
}






final class LockManager
{
    
    private $lockFh;
    private bool $held = false;
    private int $heldMode = LOCK_UN;

    public function __construct(string $dbPath)
    {
        $lockPath = $dbPath . '.lock';
        $fh = fopen($lockPath, 'c+b');
        if ($fh === false) {
            throw new SkiDBLockException("Unable to open lock file '{$lockPath}'.");
        }
        $this->lockFh = $fh;
    }

    
    public function acquireShared(int $timeoutMs = 5000): void
    {
        $this->acquire(LOCK_SH, $timeoutMs);
    }

    
    public function acquireExclusive(int $timeoutMs = 5000): void
    {
        $this->acquire(LOCK_EX, $timeoutMs);
    }

    private function acquire(int $mode, int $timeoutMs): void
    {
        $deadline = microtime(true) + ($timeoutMs / 1000);
        do {
            if (flock($this->lockFh, $mode | LOCK_NB)) {
                $this->held = true;
                $this->heldMode = $mode;
                return;
            }
            usleep(2000); 
        } while (microtime(true) < $deadline);

        $modeName = $mode === LOCK_EX ? 'exclusive' : 'shared';
        throw new SkiDBLockException("Timed out after {$timeoutMs}ms waiting for {$modeName} lock.");
    }

    public function release(): void
    {
        if ($this->held) {
            flock($this->lockFh, LOCK_UN);
            $this->held = false;
            $this->heldMode = LOCK_UN;
        }
    }

    public function isHeld(): bool
    {
        return $this->held;
    }

    public function __destruct()
    {
        $this->release();
        if (is_resource($this->lockFh)) {
            fclose($this->lockFh);
        }
    }
}






final class TypeCodec
{
    public const T_NULL     = 0;
    public const T_INT      = 1;
    public const T_FLOAT    = 2;
    public const T_DOUBLE   = 3;
    public const T_DECIMAL  = 4;
    public const T_BOOL     = 5;
    public const T_STRING   = 6;
    public const T_TEXT     = 7;
    public const T_LONGTEXT = 8;
    public const T_DATE     = 9;
    public const T_TIME     = 10;
    public const T_DATETIME = 11;
    public const T_TIMESTAMP = 12;
    public const T_UUID     = 13;
    public const T_BINARY   = 14;
    public const T_BLOB     = 15;
    public const T_JSON     = 16;
    public const T_ENUM     = 17;

    
    public const TYPE_NAMES = [
        'int' => self::T_INT, 'integer' => self::T_INT,
        'float' => self::T_FLOAT,
        'double' => self::T_DOUBLE,
        'decimal' => self::T_DECIMAL,
        'bool' => self::T_BOOL, 'boolean' => self::T_BOOL,
        'string' => self::T_STRING, 'varchar' => self::T_STRING,
        'text' => self::T_TEXT,
        'longtext' => self::T_LONGTEXT,
        'date' => self::T_DATE,
        'time' => self::T_TIME,
        'datetime' => self::T_DATETIME,
        'timestamp' => self::T_TIMESTAMP,
        'uuid' => self::T_UUID,
        'binary' => self::T_BINARY,
        'blob' => self::T_BLOB,
        'json' => self::T_JSON,
        'enum' => self::T_ENUM,
    ];

    public static function tagForTypeName(string $typeName): int
    {
        $typeName = strtolower($typeName);
        if (!isset(self::TYPE_NAMES[$typeName])) {
            throw new SkiDBSchemaException("Unknown column type '{$typeName}'.");
        }
        return self::TYPE_NAMES[$typeName];
    }

    
    public static function encode(mixed $value, int $typeTag): string
    {
        if ($value === null) {
            return Bin::u8(self::T_NULL);
        }

        return match ($typeTag) {
            self::T_INT => Bin::u8(self::T_INT) . self::packSignedInt((int) $value),
            self::T_FLOAT => Bin::u8(self::T_FLOAT) . self::packFloat((float) $value, 4),
            self::T_DOUBLE => Bin::u8(self::T_DOUBLE) . self::packFloat((float) $value, 8),
            self::T_DECIMAL => Bin::u8(self::T_DECIMAL) . Bin::lpString(self::normalizeDecimal($value)),
            self::T_BOOL => Bin::u8(self::T_BOOL) . Bin::u8($value ? 1 : 0),
            self::T_STRING, self::T_TEXT, self::T_LONGTEXT, self::T_BINARY, self::T_BLOB, self::T_JSON =>
                Bin::u8($typeTag) . Bin::lpString((string) $value),
            self::T_DATE, self::T_TIME, self::T_DATETIME, self::T_TIMESTAMP, self::T_UUID, self::T_ENUM =>
                Bin::u8($typeTag) . Bin::lpString((string) $value),
            default => throw new SkiDBSchemaException("Cannot encode value for unknown type tag {$typeTag}."),
        };
    }

    
    public static function decode(string $buffer, int $offset): array
    {
        $tag = Bin::readU8($buffer, $offset);
        $offset++;

        return match ($tag) {
            self::T_NULL => [null, $offset],
            self::T_INT => [self::unpackSignedInt($buffer, $offset), $offset + 8],
            self::T_FLOAT => [self::unpackFloat($buffer, $offset, 4), $offset + 4],
            self::T_DOUBLE => [self::unpackFloat($buffer, $offset, 8), $offset + 8],
            self::T_BOOL => [Bin::readU8($buffer, $offset) === 1, $offset + 1],
            self::T_DECIMAL, self::T_STRING, self::T_TEXT, self::T_LONGTEXT,
            self::T_BINARY, self::T_BLOB, self::T_JSON,
            self::T_DATE, self::T_TIME, self::T_DATETIME, self::T_TIMESTAMP,
            self::T_UUID, self::T_ENUM => Bin::readLpString($buffer, $offset),
            default => throw new SkiDBCorruptionException("Unknown type tag {$tag} while decoding record at offset {$offset}."),
        };
    }

    private static function packSignedInt(int $v): string
    {
        
        
        
        
        return pack('P', $v);
    }

    private static function unpackSignedInt(string $buf, int $offset): int
    {
        $u = unpack('P', substr($buf, $offset, 8))[1];
        
        
        
        if ($u > PHP_INT_MAX) {
            $u = $u - (PHP_INT_MAX + 1) * 2;
        }
        return (int) $u;
    }

    private static function packFloat(float $v, int $width): string
    {
        return $width === 4 ? pack('g', $v) : pack('e', $v);
    }

    private static function unpackFloat(string $buf, int $offset, int $width): float
    {
        $bytes = substr($buf, $offset, $width);
        return $width === 4 ? unpack('g', $bytes)[1] : unpack('e', $bytes)[1];
    }

    
    private static function normalizeDecimal(mixed $value): string
    {
        if (is_string($value)) {
            return $value;
        }
        return (string) $value;
    }
}






final class Catalog
{
    
    private array $tables = [];

    private int $rootPage;

    public function __construct(private Pager $pager)
    {
        if ($pager->catalogPage() === 0) {
            $page = $this->pager->allocatePage(SkiDBFormat::PAGE_TYPE_CATALOG);
            $this->rootPage = $page->pageId;
            $this->pager->setCatalogPage($this->rootPage);
        } else {
            $this->rootPage = $pager->catalogPage();
            $this->load();
        }
    }

    public function rootPage(): int
    {
        return $this->rootPage;
    }

    public function hasTable(string $name): bool
    {
        return isset($this->tables[$name]);
    }

    public function tableNames(): array
    {
        return array_keys($this->tables);
    }

    public function getTable(string $name): array
    {
        if (!isset($this->tables[$name])) {
            throw new SkiDBSchemaException("Table '{$name}' does not exist.");
        }
        return $this->tables[$name];
    }

    
    public function createTable(string $name, array $columns, array $options = []): array
    {
        if (isset($this->tables[$name])) {
            throw new SkiDBSchemaException("Table '{$name}' already exists.");
        }

        $normalizedColumns = [];
        $primaryKey = null;
        foreach ($columns as $colName => $colType) {
            $flags = 0;
            $enumValues = '';
            if (is_array($colType)) {
                $typeName = $colType['type'] ?? 'string';
                if (!empty($colType['primary'])) {
                    $flags |= 0b001;
                    $primaryKey = $colName;
                }
                if (!empty($colType['unique'])) {
                    $flags |= 0b010;
                }
                if (!empty($colType['nullable'])) {
                    $flags |= 0b100;
                }
                if (isset($colType['values'])) {
                    $enumValues = implode(',', $colType['values']);
                }
            } else {
                $typeName = $colType;
            }
            $normalizedColumns[$colName] = [
                'type' => strtolower($typeName),
                'type_tag' => TypeCodec::tagForTypeName($typeName),
                'flags' => $flags,
                'enum_values' => $enumValues,
            ];
        }

        
        
        
        
        if ($primaryKey === null) {
            if (isset($normalizedColumns['id']) && in_array($normalizedColumns['id']['type'], ['int', 'integer'], true)) {
                $normalizedColumns['id']['flags'] |= 0b001;
                $primaryKey = 'id';
            }
        }

        $dataPage = $this->pager->allocatePage(SkiDBFormat::PAGE_TYPE_TABLE_DATA);

        $schema = [
            'name' => $name,
            'columns' => $normalizedColumns,
            'primary_key' => $primaryKey,
            'first_data_page' => $dataPage->pageId,
            'next_auto_increment' => 1,
            'indexes' => [],
            'temporary' => !empty($options['temporary']),
            'soft_delete' => !empty($options['soft_delete']),
        ];

        $this->tables[$name] = $schema;
        $this->persist();

        return $schema;
    }

    public function dropTable(string $name): array
    {
        $schema = $this->getTable($name);
        unset($this->tables[$name]);
        $this->persist();
        return $schema;
    }

    public function renameTable(string $oldName, string $newName): void
    {
        if (!isset($this->tables[$oldName])) {
            throw new SkiDBSchemaException("Table '{$oldName}' does not exist.");
        }
        if (isset($this->tables[$newName])) {
            throw new SkiDBSchemaException("Table '{$newName}' already exists.");
        }
        $schema = $this->tables[$oldName];
        $schema['name'] = $newName;
        unset($this->tables[$oldName]);
        $this->tables[$newName] = $schema;
        $this->persist();
    }

    public function addColumn(string $table, string $columnName, string $type, array $opts = []): void
    {
        $schema = $this->getTable($table);
        if (isset($schema['columns'][$columnName])) {
            throw new SkiDBSchemaException("Column '{$columnName}' already exists on '{$table}'.");
        }
        $flags = 0;
        if (!empty($opts['unique'])) {
            $flags |= 0b010;
        }
        if (!empty($opts['nullable']) || !array_key_exists('default', $opts)) {
            $flags |= 0b100;
        }
        $schema['columns'][$columnName] = [
            'type' => strtolower($type),
            'type_tag' => TypeCodec::tagForTypeName($type),
            'flags' => $flags,
            'enum_values' => isset($opts['values']) ? implode(',', $opts['values']) : '',
        ];
        $this->tables[$table] = $schema;
        $this->persist();
    }

    public function dropColumn(string $table, string $columnName): void
    {
        $schema = $this->getTable($table);
        if (!isset($schema['columns'][$columnName])) {
            throw new SkiDBSchemaException("Column '{$columnName}' does not exist on '{$table}'.");
        }
        unset($schema['columns'][$columnName]);
        $this->tables[$table] = $schema;
        $this->persist();
    }

    public function nextAutoIncrement(string $table): int
    {
        $schema = $this->getTable($table);
        $value = $schema['next_auto_increment'];
        $schema['next_auto_increment'] = $value + 1;
        $this->tables[$table] = $schema;
        $this->persist();
        return $value;
    }

    public function setFirstDataPage(string $table, int $pageId): void
    {
        $schema = $this->getTable($table);
        $schema['first_data_page'] = $pageId;
        $this->tables[$table] = $schema;
        $this->persist();
    }

    public function registerIndex(string $table, string $indexName, string $column, int $kind, bool $unique, int $rootPage): void
    {
        $schema = $this->getTable($table);
        $schema['indexes'][$indexName] = [
            'name' => $indexName,
            'column' => $column,
            'kind' => $kind,
            'unique' => $unique,
            'root_page' => $rootPage,
        ];
        $this->tables[$table] = $schema;
        $this->persist();
    }

    public function dropIndex(string $table, string $indexName): void
    {
        $schema = $this->getTable($table);
        unset($schema['indexes'][$indexName]);
        $this->tables[$table] = $schema;
        $this->persist();
    }

    
    private function persist(): void
    {
        $body = Bin::u32(count($this->tables));
        foreach ($this->tables as $schema) {
            $body .= $this->encodeTableSchema($schema);
        }

        $this->writeChained($this->rootPage, $body, SkiDBFormat::PAGE_TYPE_CATALOG);
    }

    private function encodeTableSchema(array $schema): string
    {
        $out = Bin::lpString($schema['name']);
        $out .= Bin::u8(count($schema['columns']));
        foreach ($schema['columns'] as $colName => $col) {
            $out .= Bin::lpString($colName);
            $out .= Bin::u8($col['type_tag']);
            $out .= Bin::u8($col['flags']);
            $out .= Bin::lpString($col['enum_values']);
        }
        $out .= Bin::lpString($schema['primary_key'] ?? '');
        $out .= Bin::u64($schema['first_data_page']);
        $out .= Bin::u64($schema['next_auto_increment']);
        $out .= Bin::u8(count($schema['indexes']));
        foreach ($schema['indexes'] as $idx) {
            $out .= Bin::lpString($idx['name']);
            $out .= Bin::lpString($idx['column']);
            $out .= Bin::u8($idx['kind']);
            $out .= Bin::u8($idx['unique'] ? 1 : 0);
            $out .= Bin::u64($idx['root_page']);
        }
        $flags = ($schema['temporary'] ? 0b01 : 0) | ($schema['soft_delete'] ? 0b10 : 0);
        $out .= Bin::u8($flags);

        return Bin::lpString($out); 
    }

    private function decodeTableSchema(string $buf, int $offset): array
    {
        [$name, $offset] = Bin::readLpString($buf, $offset);
        $colCount = Bin::readU8($buf, $offset);
        $offset++;
        $columns = [];
        for ($i = 0; $i < $colCount; $i++) {
            [$colName, $offset] = Bin::readLpString($buf, $offset);
            $typeTag = Bin::readU8($buf, $offset);
            $offset++;
            $flags = Bin::readU8($buf, $offset);
            $offset++;
            [$enumValues, $offset] = Bin::readLpString($buf, $offset);
            $typeName = array_search($typeTag, TypeCodec::TYPE_NAMES, true) ?: 'string';
            $columns[$colName] = [
                'type' => $typeName,
                'type_tag' => $typeTag,
                'flags' => $flags,
                'enum_values' => $enumValues,
            ];
        }
        [$primaryKey, $offset] = Bin::readLpString($buf, $offset);
        $firstDataPage = Bin::readU64($buf, $offset);
        $offset += 8;
        $nextAuto = Bin::readU64($buf, $offset);
        $offset += 8;
        $indexCount = Bin::readU8($buf, $offset);
        $offset++;
        $indexes = [];
        for ($i = 0; $i < $indexCount; $i++) {
            [$idxName, $offset] = Bin::readLpString($buf, $offset);
            [$idxCol, $offset] = Bin::readLpString($buf, $offset);
            $kind = Bin::readU8($buf, $offset);
            $offset++;
            $unique = Bin::readU8($buf, $offset) === 1;
            $offset++;
            $rootPage = Bin::readU64($buf, $offset);
            $offset += 8;
            $indexes[$idxName] = [
                'name' => $idxName, 'column' => $idxCol, 'kind' => $kind,
                'unique' => $unique, 'root_page' => $rootPage,
            ];
        }
        $tableFlags = Bin::readU8($buf, $offset);
        $offset++;

        return [
            [
                'name' => $name,
                'columns' => $columns,
                'primary_key' => $primaryKey === '' ? null : $primaryKey,
                'first_data_page' => $firstDataPage,
                'next_auto_increment' => $nextAuto,
                'indexes' => $indexes,
                'temporary' => (bool) ($tableFlags & 0b01),
                'soft_delete' => (bool) ($tableFlags & 0b10),
            ],
            $offset,
        ];
    }

    private function load(): void
    {
        $body = $this->readChained($this->rootPage);
        $count = Bin::readU32($body, 0);
        $offset = 4;
        $this->tables = [];
        for ($i = 0; $i < $count; $i++) {
            [$lenPrefixed, $next] = Bin::readLpString($body, $offset);
            [$schema, ] = $this->decodeTableSchema($lenPrefixed, 0);
            $this->tables[$schema['name']] = $schema;
            $offset = $next;
        }
    }

    
    private function writeChained(int $startPage, string $data, int $pageType): void
    {
        $maxPerPage = $this->pager->pageSize() - SkiDBFormat::PAGE_HEADER_SIZE - SkiDBFormat::SLOT_ENTRY_SIZE - 8;
        $chunks = $maxPerPage > 0 ? str_split($data, $maxPerPage) : [$data];
        if ($chunks === []) {
            $chunks = [''];
        }

        $pageId = $startPage;
        $prevPage = null;
        foreach ($chunks as $i => $chunk) {
            $page = $this->pager->fetchPageOrAllocate($pageId, $pageType);
            
            
            $fresh = new SlottedPage($page->pageId, $pageType, $this->pager->pageSize());
            $fresh->insert($chunk);
            $isLast = $i === count($chunks) - 1;
            $fresh->nextPage = 0;
            $this->pager->replacePage($fresh);

            if ($prevPage !== null) {
                $prevPageObj = $this->pager->fetchPage($prevPage);
                $prevPageObj->nextPage = $pageId;
                $this->pager->markDirty($prevPage);
            }
            $prevPage = $pageId;

            if (!$isLast) {
                $nextExisting = $page->nextPage;
                $pageId = $nextExisting !== 0 ? $nextExisting : $this->pager->allocatePage($pageType)->pageId;
            }
        }
    }

    private function readChained(int $startPage): string
    {
        $data = '';
        $pageId = $startPage;
        while ($pageId !== 0) {
            $page = $this->pager->fetchPage($pageId);
            $data .= $page->read(0) ?? '';
            $pageId = $page->nextPage;
        }
        return $data;
    }
}






final class BPlusTreeIndex
{
    private const MAX_KEY_VALUE_SIZE = 512; 

    public function __construct(
        private Pager $pager,
        private int $rootPageId,
        private bool $unique,
    ) {
    }

    public function rootPageId(): int
    {
        return $this->rootPageId;
    }

    
    public static function create(Pager $pager, bool $unique): self
    {
        $root = $pager->allocatePage(SkiDBFormat::PAGE_TYPE_BTREE_LEAF);
        return new self($pager, $root->pageId, $unique);
    }

    
    public function insert(mixed $key, int $rowId): void
    {
        $leafPageId = $this->findLeaf($key);
        $leaf = $this->pager->fetchPage($leafPageId);

        [$entries] = $this->readLeafEntries($leaf);
        foreach ($entries as $e) {
            if ($this->compare($e['key'], $key) === 0) {
                if ($this->unique) {
                    throw new SkiDBConstraintException('Unique constraint violation on index value: ' . self::stringify($key));
                }
            }
        }

        $record = $this->encodeKey($key) . Bin::u64($rowId);
        $this->insertSorted($leaf, $record, $key, isLeaf: true);
        $this->pager->markDirty($leaf->pageId);

        $this->splitIfNeeded($leaf, isLeaf: true);
    }

    
    public function delete(mixed $key, ?int $rowId = null): void
    {
        $leafPageId = $this->findLeaf($key);
        $leaf = $this->pager->fetchPage($leafPageId);

        foreach ($leaf->liveSlotIds() as $slotId) {
            $raw = $leaf->read($slotId);
            if ($raw === null) {
                continue;
            }
            [$k, $rid] = $this->decodeLeafEntry($raw);
            if ($this->compare($k, $key) === 0 && ($rowId === null || $rid === $rowId)) {
                $leaf->delete($slotId);
                $this->pager->markDirty($leaf->pageId);
            }
        }
    }

    
    public function find(mixed $key): array
    {
        $leafPageId = $this->findLeaf($key);
        $leaf = $this->pager->fetchPage($leafPageId);
        $results = [];
        foreach ($leaf->liveSlotIds() as $slotId) {
            $raw = $leaf->read($slotId);
            if ($raw === null) {
                continue;
            }
            [$k, $rid] = $this->decodeLeafEntry($raw);
            if ($this->compare($k, $key) === 0) {
                $results[] = $rid;
            }
        }
        return $results;
    }

    
    public function rangeScan(mixed $low, mixed $high, bool $lowInclusive = true, bool $highInclusive = true): array
    {
        $startPageId = $low === null ? $this->leftmostLeaf() : $this->findLeaf($low);
        $results = [];
        $pageId = $startPageId;

        while ($pageId !== 0) {
            $leaf = $this->pager->fetchPage($pageId);
            $entries = [];
            foreach ($leaf->liveSlotIds() as $slotId) {
                $raw = $leaf->read($slotId);
                if ($raw === null) {
                    continue;
                }
                $entries[] = $this->decodeLeafEntry($raw);
            }
            usort($entries, fn ($a, $b) => $this->compare($a[0], $b[0]));

            foreach ($entries as [$k, $rid]) {
                if ($low !== null) {
                    $cmp = $this->compare($k, $low);
                    if ($cmp < 0 || ($cmp === 0 && !$lowInclusive)) {
                        continue;
                    }
                }
                if ($high !== null) {
                    $cmp = $this->compare($k, $high);
                    if ($cmp > 0 || ($cmp === 0 && !$highInclusive)) {
                        return $results; 
                    }
                }
                $results[] = $rid;
            }
            $pageId = $leaf->nextPage;
        }

        return $results;
    }

    
    public function prefixScan(string $prefix): array
    {
        
        
        $upper = $prefix;
        $upper = substr($upper, 0, -1) . chr(ord(substr($upper, -1)) + 1);
        return $this->rangeScan($prefix, $upper, true, false);
    }

    

    
    private function findLeaf(mixed $key): int
    {
        $pageId = $this->rootPageId;
        while (true) {
            $page = $this->pager->fetchPage($pageId);
            if ($page->pageType === SkiDBFormat::PAGE_TYPE_BTREE_LEAF) {
                return $pageId;
            }
            $pageId = $this->routeInner($page, $key);
        }
    }

    private function leftmostLeaf(): int
    {
        $pageId = $this->rootPageId;
        while (true) {
            $page = $this->pager->fetchPage($pageId);
            if ($page->pageType === SkiDBFormat::PAGE_TYPE_BTREE_LEAF) {
                return $pageId;
            }
            $slots = $page->liveSlotIds();
            sort($slots);
            $raw = $page->read($slots[0]);
            [, $childPageId] = $this->decodeInnerEntry($raw);
            $pageId = $childPageId;
        }
    }

    
    private function routeInner(SlottedPage $page, mixed $key): int
    {
        $entries = [];
        foreach ($page->liveSlotIds() as $slotId) {
            $raw = $page->read($slotId);
            if ($raw === null) {
                continue;
            }
            $entries[] = $this->decodeInnerEntry($raw);
        }
        usort($entries, function ($a, $b) {
            if ($a[0] === null) {
                return -1;
            }
            if ($b[0] === null) {
                return 1;
            }
            return $this->compare($a[0], $b[0]);
        });

        $chosen = $entries[0][1]; 
        foreach ($entries as [$k, $childPageId]) {
            if ($k === null) {
                continue;
            }
            if ($this->compare($key, $k) >= 0) {
                $chosen = $childPageId;
            } else {
                break;
            }
        }
        return $chosen;
    }

    private function insertSorted(SlottedPage $page, string $record, mixed $key, bool $isLeaf): void
    {
        $page->insert($record);
    }

    
    private function splitIfNeeded(SlottedPage $page, bool $isLeaf): void
    {
        
        
        
        
        $threshold = 64;
        if ($page->freeSpace() > $threshold) {
            return;
        }

        $entries = $isLeaf ? $this->collectLeafEntries($page) : $this->collectInnerEntries($page);
        usort($entries, fn ($a, $b) => $this->compareEntryKeys($a[0], $b[0]));

        $mid = intdiv(count($entries), 2);
        $leftEntries = array_slice($entries, 0, $mid);
        $rightEntries = array_slice($entries, $mid);

        $newPage = $this->pager->allocatePage($isLeaf ? SkiDBFormat::PAGE_TYPE_BTREE_LEAF : SkiDBFormat::PAGE_TYPE_BTREE_INNER);

        $rebuiltLeft = new SlottedPage($page->pageId, $page->pageType, $this->pager->pageSize());
        foreach ($leftEntries as [$k, $v]) {
            $rebuiltLeft->insert($isLeaf ? ($this->encodeKey($k) . Bin::u64($v)) : $this->encodeInnerEntry($k, $v));
        }
        $separatorKey = $rightEntries[0][0];
        if ($isLeaf) {
            $rebuiltLeft->nextPage = $newPage->pageId;
        }

        $rebuiltRight = new SlottedPage($newPage->pageId, $newPage->pageType, $this->pager->pageSize());
        foreach ($rightEntries as $i => [$k, $v]) {
            if (!$isLeaf && $i === 0) {
                
                $rebuiltRight->insert($this->encodeInnerEntry(null, $v));
                continue;
            }
            $rebuiltRight->insert($isLeaf ? ($this->encodeKey($k) . Bin::u64($v)) : $this->encodeInnerEntry($k, $v));
        }
        if ($isLeaf) {
            $rebuiltRight->nextPage = $page->nextPage;
        }

        $this->pager->replacePage($rebuiltLeft);
        $this->pager->replacePage($rebuiltRight);

        $this->propagateSplit($page->pageId, $newPage->pageId, $separatorKey);
    }

    
    private function collectLeafEntries(SlottedPage $page): array
    {
        $out = [];
        foreach ($page->liveSlotIds() as $slotId) {
            $raw = $page->read($slotId);
            if ($raw === null) {
                continue;
            }
            $out[] = $this->decodeLeafEntry($raw);
        }
        return $out;
    }

    
    private function collectInnerEntries(SlottedPage $page): array
    {
        $out = [];
        foreach ($page->liveSlotIds() as $slotId) {
            $raw = $page->read($slotId);
            if ($raw === null) {
                continue;
            }
            $out[] = $this->decodeInnerEntry($raw);
        }
        return $out;
    }

    private function compareEntryKeys(mixed $a, mixed $b): int
    {
        if ($a === null) {
            return -1;
        }
        if ($b === null) {
            return 1;
        }
        return $this->compare($a, $b);
    }

    
    private function propagateSplit(int $oldPageId, int $newPageId, mixed $separatorKey): void
    {
        if ($oldPageId === $this->rootPageId) {
            $newRoot = $this->pager->allocatePage(SkiDBFormat::PAGE_TYPE_BTREE_INNER);
            $rebuilt = new SlottedPage($newRoot->pageId, SkiDBFormat::PAGE_TYPE_BTREE_INNER, $this->pager->pageSize());
            $rebuilt->insert($this->encodeInnerEntry(null, $oldPageId));
            $rebuilt->insert($this->encodeInnerEntry($separatorKey, $newPageId));
            $this->pager->replacePage($rebuilt);
            $this->rootPageId = $newRoot->pageId;
            return;
        }

        $parentPageId = $this->findParent($this->rootPageId, $oldPageId);
        if ($parentPageId === null) {
            
            
            throw new SkiDBCorruptionException('BPlusTreeIndex: could not locate parent during split propagation.');
        }
        $parent = $this->pager->fetchPage($parentPageId);
        $parent->insert($this->encodeInnerEntry($separatorKey, $newPageId));
        $this->pager->markDirty($parent->pageId);
        $this->splitIfNeeded($parent, isLeaf: false);
    }

    
    private function findParent(int $currentPageId, int $childPageId): ?int
    {
        $current = $this->pager->fetchPage($currentPageId);
        if ($current->pageType === SkiDBFormat::PAGE_TYPE_BTREE_LEAF) {
            return null;
        }
        foreach ($current->liveSlotIds() as $slotId) {
            $raw = $current->read($slotId);
            if ($raw === null) {
                continue;
            }
            [, $candidateChild] = $this->decodeInnerEntry($raw);
            if ($candidateChild === $childPageId) {
                return $currentPageId;
            }
        }
        foreach ($current->liveSlotIds() as $slotId) {
            $raw = $current->read($slotId);
            if ($raw === null) {
                continue;
            }
            [, $candidateChild] = $this->decodeInnerEntry($raw);
            $childPage = $this->pager->fetchPage($candidateChild);
            if ($childPage->pageType !== SkiDBFormat::PAGE_TYPE_BTREE_LEAF) {
                $found = $this->findParent($candidateChild, $childPageId);
                if ($found !== null) {
                    return $found;
                }
            }
        }
        return null;
    }

    private function readLeafEntries(SlottedPage $leaf): array
    {
        return [$this->collectLeafEntries($leaf)];
    }

    private function encodeKey(mixed $key): string
    {
        
        
        
        
        
        $tag = match (true) {
            is_int($key) => TypeCodec::T_INT,
            is_float($key) => TypeCodec::T_DOUBLE,
            is_bool($key) => TypeCodec::T_BOOL,
            default => TypeCodec::T_STRING,
        };
        return TypeCodec::encode($key, $tag);
    }

    private function decodeLeafEntry(string $raw): array
    {
        [$key, $offset] = TypeCodec::decode($raw, 0);
        $rowId = Bin::readU64($raw, $offset);
        return [$key, $rowId];
    }

    private function encodeInnerEntry(mixed $key, int $childPageId): string
    {
        if ($key === null) {
            return Bin::u8(0xFF) . Bin::u64($childPageId); 
        }
        return $this->encodeKey($key) . Bin::u64($childPageId);
    }

    private function decodeInnerEntry(string $raw): array
    {
        $tag = Bin::readU8($raw, 0);
        if ($tag === 0xFF) {
            return [null, Bin::readU64($raw, 1)];
        }
        [$key, $offset] = TypeCodec::decode($raw, 0);
        $childPageId = Bin::readU64($raw, $offset);
        return [$key, $childPageId];
    }

    
    private function compare(mixed $a, mixed $b): int
    {
        if (is_numeric($a) && is_numeric($b)) {
            return $a <=> $b;
        }
        return strcmp((string) $a, (string) $b);
    }

    private static function stringify(mixed $v): string
    {
        return is_scalar($v) ? (string) $v : json_encode($v);
    }
}






final class HashIndex
{
    private const DEFAULT_BUCKET_COUNT = 64;

    private int $rootPageId;
    private int $bucketCount;
    
    private array $directory = [];

    public function __construct(private Pager $pager, int $rootPageId, private bool $unique)
    {
        $this->rootPageId = $rootPageId;
        $this->loadDirectory();
    }

    public function rootPageId(): int
    {
        return $this->rootPageId;
    }

    public static function create(Pager $pager, bool $unique, int $bucketCount = self::DEFAULT_BUCKET_COUNT): self
    {
        $bucketPages = [];
        for ($i = 0; $i < $bucketCount; $i++) {
            $bucketPages[] = $pager->allocatePage(SkiDBFormat::PAGE_TYPE_HASH_BUCKET)->pageId;
        }

        $root = $pager->allocatePage(SkiDBFormat::PAGE_TYPE_HASH_BUCKET); 
        $dirRecord = Bin::u32($bucketCount);
        foreach ($bucketPages as $pid) {
            $dirRecord .= Bin::u64($pid);
        }
        $root->insert($dirRecord);
        $pager->markDirty($root->pageId);

        return new self($pager, $root->pageId, $unique);
    }

    private function loadDirectory(): void
    {
        $root = $this->pager->fetchPage($this->rootPageId);
        $raw = $root->read(0);
        if ($raw === null) {
            throw new SkiDBCorruptionException("HashIndex root page {$this->rootPageId} has no directory record.");
        }
        $this->bucketCount = Bin::readU32($raw, 0);
        $this->directory = [];
        for ($i = 0; $i < $this->bucketCount; $i++) {
            $this->directory[$i] = Bin::readU64($raw, 4 + $i * 8);
        }
    }

    private function hash(mixed $key): int
    {
        $bytes = $this->encodeKey($key);
        
        
        
        $h = 0x811C9DC5;
        for ($i = 0, $len = strlen($bytes); $i < $len; $i++) {
            $h ^= ord($bytes[$i]);
            $h = ($h * 0x01000193) & 0xFFFFFFFF;
        }
        return $h;
    }

    private function bucketFor(mixed $key): int
    {
        return $this->hash($key) % $this->bucketCount;
    }

    public function insert(mixed $key, int $rowId): void
    {
        if ($this->unique && $this->find($key) !== []) {
            throw new SkiDBConstraintException('Unique constraint violation on index value: ' . self::stringify($key));
        }

        $bucketIdx = $this->bucketFor($key);
        $pageId = $this->directory[$bucketIdx];
        $page = $this->pager->fetchPage($pageId);

        $entry = Bin::u32($this->hash($key)) . $this->encodeKey($key) . Bin::u64($rowId);

        
        while (true) {
            if ($page->freeSpace() >= strlen($entry) + SkiDBFormat::SLOT_ENTRY_SIZE) {
                $page->insert($entry);
                $this->pager->markDirty($page->pageId);
                return;
            }
            if ($page->nextPage === 0) {
                $overflow = $this->pager->allocatePage(SkiDBFormat::PAGE_TYPE_OVERFLOW);
                $page->nextPage = $overflow->pageId;
                $this->pager->markDirty($page->pageId);
                $page = $overflow;
            } else {
                $page = $this->pager->fetchPage($page->nextPage);
            }
        }
    }

    public function find(mixed $key): array
    {
        $targetHash = $this->hash($key);
        $bucketIdx = $targetHash % $this->bucketCount;
        $pageId = $this->directory[$bucketIdx];

        $results = [];
        while ($pageId !== 0) {
            $page = $this->pager->fetchPage($pageId);
            foreach ($page->liveSlotIds() as $slotId) {
                $raw = $page->read($slotId);
                if ($raw === null) {
                    continue;
                }
                $storedHash = Bin::readU32($raw, 0);
                if ($storedHash !== $targetHash) {
                    continue;
                }
                [$k, $offset] = TypeCodec::decode($raw, 4);
                if ($this->keysEqual($k, $key)) {
                    $results[] = Bin::readU64($raw, $offset);
                }
            }
            $pageId = $page->nextPage;
        }
        return $results;
    }

    public function delete(mixed $key, ?int $rowId = null): void
    {
        $targetHash = $this->hash($key);
        $bucketIdx = $targetHash % $this->bucketCount;
        $pageId = $this->directory[$bucketIdx];

        while ($pageId !== 0) {
            $page = $this->pager->fetchPage($pageId);
            foreach ($page->liveSlotIds() as $slotId) {
                $raw = $page->read($slotId);
                if ($raw === null) {
                    continue;
                }
                $storedHash = Bin::readU32($raw, 0);
                if ($storedHash !== $targetHash) {
                    continue;
                }
                [$k, $offset] = TypeCodec::decode($raw, 4);
                if ($this->keysEqual($k, $key)) {
                    $rid = Bin::readU64($raw, $offset);
                    if ($rowId === null || $rid === $rowId) {
                        $page->delete($slotId);
                        $this->pager->markDirty($page->pageId);
                    }
                }
            }
            $pageId = $page->nextPage;
        }
    }

    private function keysEqual(mixed $a, mixed $b): bool
    {
        if (is_numeric($a) && is_numeric($b)) {
            return (float) $a === (float) $b;
        }
        return (string) $a === (string) $b;
    }

    private function encodeKey(mixed $key): string
    {
        $tag = match (true) {
            is_int($key) => TypeCodec::T_INT,
            is_float($key) => TypeCodec::T_DOUBLE,
            is_bool($key) => TypeCodec::T_BOOL,
            default => TypeCodec::T_STRING,
        };
        return TypeCodec::encode($key, $tag);
    }

    private static function stringify(mixed $v): string
    {
        return is_scalar($v) ? (string) $v : json_encode($v);
    }
}






final class TableHandle
{
    
    private array $indexes = [];

    public function __construct(
        private Pager $pager,
        private Catalog $catalog,
        private string $tableName,
    ) {
        $this->loadIndexes();
    }

    private function loadIndexes(): void
    {
        $schema = $this->catalog->getTable($this->tableName);
        foreach ($schema['indexes'] as $idxDef) {
            $this->indexes[$idxDef['name']] = $idxDef['kind'] === 1
                ? new BPlusTreeIndex($this->pager, $idxDef['root_page'], $idxDef['unique'])
                : new HashIndex($this->pager, $idxDef['root_page'], $idxDef['unique']);
        }
    }

    public function schema(): array
    {
        return $this->catalog->getTable($this->tableName);
    }

    
    public function createIndex(string $indexName, string $column, string $kind = 'btree', bool $unique = false): void
    {
        $kindTag = $kind === 'hash' ? 2 : 1;
        $index = $kind === 'hash'
            ? HashIndex::create($this->pager, $unique)
            : BPlusTreeIndex::create($this->pager, $unique);

        $this->indexes[$indexName] = $index;
        $this->catalog->registerIndex($this->tableName, $indexName, $column, $kindTag, $unique, $index->rootPageId());

        
        foreach ($this->scanAll() as $row) {
            $index->insert($row['data'][$column] ?? null, $row['row_id']);
        }
    }

    public function dropIndex(string $indexName): void
    {
        unset($this->indexes[$indexName]);
        $this->catalog->dropIndex($this->tableName, $indexName);
    }

    public function indexNames(): array
    {
        return array_keys($this->indexes);
    }

    
    public function indexForColumn(string $column): BPlusTreeIndex|HashIndex|null
    {
        $schema = $this->schema();
        foreach ($schema['indexes'] as $idxDef) {
            if ($idxDef['column'] === $column) {
                return $this->indexes[$idxDef['name']];
            }
        }
        return null;
    }

    
    public function insert(array $data): int
    {
        $schema = $this->schema();
        $pk = $schema['primary_key'];

        if ($pk !== null && !array_key_exists($pk, $data)) {
            $data[$pk] = $this->catalog->nextAutoIncrement($this->tableName);
        }

        foreach ($schema['columns'] as $colName => $colDef) {
            if (!array_key_exists($colName, $data)) {
                if (!($colDef['flags'] & 0b100)) {
                    
                    
                    
                    
                    $data[$colName] = null;
                } else {
                    $data[$colName] = null;
                }
            }
        }

        $rowId = $pk !== null && is_int($data[$pk] ?? null) ? $data[$pk] : $this->nextInternalRowId();

        $record = $this->encodeRow($rowId, $data, deleted: false, ttl: 0);
        $this->storeRecord($rowId, $record);

        foreach ($schema['columns'] as $colName => $colDef) {
            $idx = $this->indexForColumn($colName);
            if ($idx !== null) {
                $idx->insert($data[$colName] ?? null, $rowId);
            }
        }

        return $rowId;
    }

    private int $rowIdCounter = -1;

    private function nextInternalRowId(): int
    {
        
        
        
        if ($this->rowIdCounter === -1) {
            $max = 0;
            foreach ($this->scanAll() as $row) {
                $max = max($max, $row['row_id']);
            }
            $this->rowIdCounter = $max;
        }
        return ++$this->rowIdCounter;
    }

    
    public function updateRows(array $rowIds, array $changes): int
    {
        $schema = $this->schema();
        $count = 0;
        foreach ($rowIds as $rowId) {
            $located = $this->locateRow($rowId);
            if ($located === null) {
                continue;
            }
            [$pageId, $slotId, $oldData] = $located;

            $newData = array_merge($oldData, $changes);

            foreach ($schema['columns'] as $colName => $colDef) {
                if (!array_key_exists($colName, $changes)) {
                    continue;
                }
                $idx = $this->indexForColumn($colName);
                if ($idx !== null) {
                    $idx->delete($oldData[$colName] ?? null, $rowId);
                    $idx->insert($newData[$colName] ?? null, $rowId);
                }
            }

            $record = $this->encodeRow($rowId, $newData, deleted: false, ttl: 0);
            $page = $this->pager->fetchPage($pageId);
            $page->update($slotId, $record);
            $this->pager->markDirty($pageId);
            $count++;
        }
        return $count;
    }

    
    public function deleteRows(array $rowIds, bool $forceHard = false): int
    {
        $schema = $this->schema();
        $count = 0;
        foreach ($rowIds as $rowId) {
            $located = $this->locateRow($rowId);
            if ($located === null) {
                continue;
            }
            [$pageId, $slotId, $oldData] = $located;

            if ($schema['soft_delete'] && !$forceHard) {
                $record = $this->encodeRow($rowId, $oldData, deleted: true, ttl: 0);
                $page = $this->pager->fetchPage($pageId);
                $page->update($slotId, $record);
                $this->pager->markDirty($pageId);
            } else {
                $page = $this->pager->fetchPage($pageId);
                $page->delete($slotId);
                $this->pager->markDirty($pageId);

                foreach ($schema['columns'] as $colName => $colDef) {
                    $idx = $this->indexForColumn($colName);
                    if ($idx !== null) {
                        $idx->delete($oldData[$colName] ?? null, $rowId);
                    }
                }
            }
            $count++;
        }
        return $count;
    }

    
    public function purgeSoftDeleted(): int
    {
        $count = 0;
        $pageId = $this->schema()['first_data_page'];
        while ($pageId !== 0) {
            $page = $this->pager->fetchPage($pageId);
            foreach ($page->liveSlotIds() as $slotId) {
                $raw = $page->read($slotId);
                if ($raw === null) {
                    continue;
                }
                [$rowId, $deleted, , $data] = $this->decodeRow($raw);
                if ($deleted) {
                    $page->delete($slotId);
                    $this->pager->markDirty($pageId);
                    foreach ($this->schema()['columns'] as $colName => $colDef) {
                        $idx = $this->indexForColumn($colName);
                        if ($idx !== null) {
                            $idx->delete($data[$colName] ?? null, $rowId);
                        }
                    }
                    $count++;
                }
            }
            $pageId = $page->nextPage;
        }
        return $count;
    }

    
    public function purgeExpired(): int
    {
        $now = time();
        $count = 0;
        $expiredIds = [];
        $pageId = $this->schema()['first_data_page'];
        while ($pageId !== 0) {
            $page = $this->pager->fetchPage($pageId);
            foreach ($page->liveSlotIds() as $slotId) {
                $raw = $page->read($slotId);
                if ($raw === null) {
                    continue;
                }
                [$rowId, , $ttl] = $this->decodeRow($raw);
                if ($ttl !== 0 && $ttl <= $now) {
                    $expiredIds[] = $rowId;
                }
            }
            $pageId = $page->nextPage;
        }
        if ($expiredIds !== []) {
            $count = $this->deleteRows($expiredIds, forceHard: true);
        }
        return $count;
    }

    
    public function locateRow(int $rowId): ?array
    {
        $pageId = $this->schema()['first_data_page'];
        while ($pageId !== 0) {
            $page = $this->pager->fetchPage($pageId);
            foreach ($page->liveSlotIds() as $slotId) {
                $raw = $page->read($slotId);
                if ($raw === null) {
                    continue;
                }
                [$rid, $deleted, , $data] = $this->decodeRow($raw);
                if ($rid === $rowId) {
                    if ($deleted) {
                        return null;
                    }
                    return [$pageId, $slotId, $data];
                }
            }
            $pageId = $page->nextPage;
        }
        return null;
    }

    
    public function scanAll(): iterable
    {
        $pageId = $this->schema()['first_data_page'];
        while ($pageId !== 0) {
            $page = $this->pager->fetchPage($pageId);
            foreach ($page->liveSlotIds() as $slotId) {
                $raw = $page->read($slotId);
                if ($raw === null) {
                    continue;
                }
                [$rowId, $deleted, , $data] = $this->decodeRow($raw);
                if (!$deleted) {
                    yield ['row_id' => $rowId, 'data' => $data];
                }
            }
            $pageId = $page->nextPage;
        }
    }

    
    public function getByRowId(int $rowId): ?array
    {
        $located = $this->locateRow($rowId);
        if ($located === null) {
            return null;
        }
        return $located[2];
    }

    public function rowCount(): int
    {
        $count = 0;
        foreach ($this->scanAll() as $_) {
            $count++;
        }
        return $count;
    }

    
    private function storeRecord(int $rowId, string $record): void
    {
        $firstPage = $this->schema()['first_data_page'];
        $pageId = $firstPage;
        $lastPageId = $firstPage;

        while ($pageId !== 0) {
            $page = $this->pager->fetchPage($pageId);
            if ($page->freeSpace() >= strlen($record) + SkiDBFormat::SLOT_ENTRY_SIZE) {
                $page->insert($record);
                $this->pager->markDirty($page->pageId);
                return;
            }
            $lastPageId = $pageId;
            $pageId = $page->nextPage;
        }

        
        $newPage = $this->pager->allocatePage(SkiDBFormat::PAGE_TYPE_TABLE_DATA);
        $newPage->insert($record);
        $this->pager->markDirty($newPage->pageId);

        $lastPage = $this->pager->fetchPage($lastPageId);
        $lastPage->nextPage = $newPage->pageId;
        $this->pager->markDirty($lastPageId);
    }

    private function encodeRow(int $rowId, array $data, bool $deleted, int $ttl): string
    {
        $schema = $this->schema();
        $out = Bin::u64($rowId) . Bin::u8($deleted ? 1 : 0) . Bin::u64($ttl);
        foreach ($schema['columns'] as $colName => $colDef) {
            $out .= TypeCodec::encode($data[$colName] ?? null, $colDef['type_tag']);
        }
        return $out;
    }

    private function decodeRow(string $raw): array
    {
        $rowId = Bin::readU64($raw, 0);
        $deleted = Bin::readU8($raw, 8) === 1;
        $ttl = Bin::readU64($raw, 9);
        $offset = 17;

        $schema = $this->schema();
        $data = [];
        foreach ($schema['columns'] as $colName => $colDef) {
            [$value, $offset] = TypeCodec::decode($raw, $offset);
            $data[$colName] = $value;
        }
        return [$rowId, $deleted, $ttl, $data];
    }

    
    public function setTtl(int $rowId, int $secondsFromNow): bool
    {
        $located = $this->locateRow($rowId);
        if ($located === null) {
            return false;
        }
        [$pageId, $slotId, $data] = $located;
        $record = $this->encodeRow($rowId, $data, deleted: false, ttl: time() + $secondsFromNow);
        $page = $this->pager->fetchPage($pageId);
        $page->update($slotId, $record);
        $this->pager->markDirty($pageId);
        return true;
    }

    
    public function vacuum(): array
    {
        $stats = ['pages_compacted' => 0, 'pages_freed' => 0];
        $firstPage = $this->schema()['first_data_page'];
        $pageId = $firstPage;
        $prevPageId = null;

        while ($pageId !== 0) {
            $page = $this->pager->fetchPage($pageId);
            $page->compact();
            $this->pager->markDirty($pageId);
            $stats['pages_compacted']++;
            $nextPageId = $page->nextPage;

            if ($page->slotCount() === 0 && $pageId !== $firstPage) {
                if ($prevPageId !== null) {
                    $prevPage = $this->pager->fetchPage($prevPageId);
                    $prevPage->nextPage = $nextPageId;
                    $this->pager->markDirty($prevPageId);
                }
                $this->pager->freePage($pageId);
                $stats['pages_freed']++;
            } else {
                $prevPageId = $pageId;
            }

            $pageId = $nextPageId;
        }

        return $stats;
    }
}






final class Transaction
{
    private static int $nextTxnId = 1;

    private int $txnId;
    private bool $active = true;

    
    private array $beforeImages = [];

    
    private array $savepointStack = [];

    public function __construct(
        private Pager $pager,
        private WriteAheadLog $wal,
        private LockManager $lockManager,
    ) {
        $this->txnId = self::$nextTxnId++;
        $this->lockManager->acquireExclusive();
        $this->wal->begin($this->txnId);
    }

    public function id(): int
    {
        return $this->txnId;
    }

    public function isActive(): bool
    {
        return $this->active;
    }

    
    public function touchPage(int $pageId): void
    {
        if (!isset($this->beforeImages[$pageId])) {
            $current = $this->pager->fetchPage($pageId);
            $this->beforeImages[$pageId] = $current->serialize();
        }
    }

    
    public function savepoint(string $name): void
    {
        $this->savepointStack[] = ['name' => $name, 'beforeImages' => $this->beforeImages];
    }

    
    public function rollbackToSavepoint(string $name): void
    {
        $idx = $this->findSavepointIndex($name);
        if ($idx === null) {
            throw new SkiDBTransactionException("No such savepoint: '{$name}'.");
        }

        $targetFrame = $this->savepointStack[$idx];

        
        
        
        
        
        
        
        
        
        
        
        
        
        foreach ($this->beforeImages as $pageId => $beforeBytes) {
            if (!array_key_exists($pageId, $targetFrame['beforeImages'])) {
                $restored = SlottedPage::deserialize($beforeBytes, $this->pager->pageSize());
                $this->pager->replacePage($restored);
            }
        }

        $this->savepointStack = array_slice($this->savepointStack, 0, $idx);
    }

    public function releaseSavepoint(string $name): void
    {
        $idx = $this->findSavepointIndex($name);
        if ($idx !== null) {
            $this->savepointStack = array_slice($this->savepointStack, 0, $idx);
        }
    }

    private function findSavepointIndex(string $name): ?int
    {
        for ($i = count($this->savepointStack) - 1; $i >= 0; $i--) {
            if ($this->savepointStack[$i]['name'] === $name) {
                return $i;
            }
        }
        return null;
    }

    
    public function commit(): void
    {
        if (!$this->active) {
            throw new SkiDBTransactionException('Cannot commit an already-finished transaction.');
        }

        foreach (array_keys($this->beforeImages) as $pageId) {
            
            
            
            $afterPage = $this->pager->fetchPage($pageId);
            $this->wal->logPage($pageId, $this->beforeImages[$pageId], $afterPage->serialize());
        }
        $this->wal->commit();

        $this->pager->flush();
        $this->pager->sync();

        $this->wal->checkpointClear();

        $this->active = false;
        $this->lockManager->release();
    }

    
    public function rollback(): void
    {
        if (!$this->active) {
            return;
        }

        foreach ($this->beforeImages as $pageId => $beforeBytes) {
            $restored = SlottedPage::deserialize($beforeBytes, $this->pager->pageSize());
            $this->pager->replacePage($restored);
        }

        $this->wal->rollback();
        $this->active = false;
        $this->lockManager->release();
    }
}






final class QueryBuilder
{
    
    private array $wheres = [];

    private ?int $limitN = null;
    private ?int $offsetN = null;

    
    private array $orderBys = [];

    
    private array $groupBys = [];

    private bool $includeSoftDeleted = false;

    public function __construct(
        private SkiDB $db,
        private TableHandle $table,
        private string $tableName,
    ) {
    }

    public function where(string $column, mixed $opOrValue, mixed $value = null): self
    {
        if ($value === null && func_num_args() === 2) {
            $this->wheres[] = ['column' => $column, 'op' => '=', 'value' => $opOrValue];
        } else {
            $this->wheres[] = ['column' => $column, 'op' => $opOrValue, 'value' => $value];
        }
        return $this;
    }

    public function orWhere(string $column, mixed $opOrValue, mixed $value = null): self
    {
        
        
        
        
        $entry = func_num_args() === 2
            ? ['column' => $column, 'op' => '=', 'value' => $opOrValue, 'or' => true]
            : ['column' => $column, 'op' => $opOrValue, 'value' => $value, 'or' => true];
        $this->wheres[] = $entry;
        return $this;
    }

    public function whereIn(string $column, array $values): self
    {
        $this->wheres[] = ['column' => $column, 'op' => 'in', 'value' => $values];
        return $this;
    }

    public function whereBetween(string $column, mixed $low, mixed $high): self
    {
        $this->wheres[] = ['column' => $column, 'op' => 'between', 'value' => [$low, $high]];
        return $this;
    }

    public function whereNull(string $column): self
    {
        $this->wheres[] = ['column' => $column, 'op' => '=', 'value' => null];
        return $this;
    }

    public function withTrashed(): self
    {
        $this->includeSoftDeleted = true;
        return $this;
    }

    public function limit(int $n): self
    {
        $this->limitN = $n;
        return $this;
    }

    public function offset(int $n): self
    {
        $this->offsetN = $n;
        return $this;
    }

    public function orderBy(string $column, string $direction = 'asc'): self
    {
        $this->orderBys[] = ['column' => $column, 'direction' => strtolower($direction)];
        return $this;
    }

    public function groupBy(string ...$columns): self
    {
        $this->groupBys = $columns;
        return $this;
    }

    
    public function matchingRowIds(): array
    {
        return array_map(fn ($r) => $r['row_id'], $this->executeFilter());
    }

    public function tableName(): string
    {
        return $this->tableName;
    }

    
    public function all(): array
    {
        $rows = $this->executeFilter();

        if ($this->groupBys !== []) {
            $rows = $this->applyGrouping($rows);
        }

        if ($this->orderBys !== []) {
            $rows = $this->applySort($rows);
        }

        if ($this->offsetN !== null) {
            $rows = array_slice($rows, $this->offsetN);
        }
        if ($this->limitN !== null) {
            $rows = array_slice($rows, 0, $this->limitN);
        }

        return array_map(fn ($r) => $r['data'], array_values($rows));
    }

    public function first(): ?array
    {
        $saved = $this->limitN;
        $this->limitN = 1;
        $result = $this->all();
        $this->limitN = $saved;
        return $result[0] ?? null;
    }

    public function count(): int
    {
        return count($this->executeFilter());
    }

    public function exists(): bool
    {
        return $this->count() > 0;
    }

    
    public function paginate(int $perPage, int $page = 1): array
    {
        $all = $this->executeFilter();
        if ($this->groupBys !== []) {
            $all = $this->applyGrouping($all);
        }
        if ($this->orderBys !== []) {
            $all = $this->applySort($all);
        }

        $total = count($all);
        $offset = ($page - 1) * $perPage;
        $slice = array_slice($all, $offset, $perPage);

        return [
            'data' => array_map(fn ($r) => $r['data'], array_values($slice)),
            'page' => $page,
            'per_page' => $perPage,
            'total' => $total,
            'total_pages' => $perPage > 0 ? (int) ceil($total / $perPage) : 0,
        ];
    }

    
    private function executeFilter(): array
    {
        
        
        
        if (count($this->wheres) === 1 && empty($this->wheres[0]['or'])
            && $this->wheres[0]['op'] === '=' && $this->wheres[0]['value'] !== null) {
            $clause = $this->wheres[0];
            $idx = $this->table->indexForColumn($clause['column']);
            if ($idx !== null) {
                $rowIds = $idx->find($clause['value']);
                $rows = [];
                foreach ($rowIds as $rowId) {
                    $data = $this->table->getByRowId($rowId);
                    if ($data !== null) {
                        $rows[] = ['row_id' => $rowId, 'data' => $data];
                    }
                }
                return $rows;
            }
        }

        
        if (count($this->wheres) === 1 && empty($this->wheres[0]['or'])) {
            $clause = $this->wheres[0];
            $idx = $this->table->indexForColumn($clause['column']);
            if ($idx instanceof BPlusTreeIndex) {
                $rowIds = match ($clause['op']) {
                    '>' => $idx->rangeScan($clause['value'], null, false, true),
                    '>=' => $idx->rangeScan($clause['value'], null, true, true),
                    '<' => $idx->rangeScan(null, $clause['value'], true, false),
                    '<=' => $idx->rangeScan(null, $clause['value'], true, true),
                    'between' => $idx->rangeScan($clause['value'][0], $clause['value'][1], true, true),
                    default => null,
                };
                if ($rowIds !== null) {
                    $rows = [];
                    foreach ($rowIds as $rowId) {
                        $data = $this->table->getByRowId($rowId);
                        if ($data !== null) {
                            $rows[] = ['row_id' => $rowId, 'data' => $data];
                        }
                    }
                    return $rows;
                }
            }
        }

        
        $rows = [];
        foreach ($this->table->scanAll() as $row) {
            if ($this->matches($row['data'])) {
                $rows[] = $row;
            }
        }
        return $rows;
    }

    private function matches(array $data): bool
    {
        if ($this->wheres === []) {
            return true;
        }

        $result = null;
        foreach ($this->wheres as $clause) {
            $clauseResult = $this->evaluateClause($data, $clause);
            if ($result === null) {
                $result = $clauseResult;
            } elseif (!empty($clause['or'])) {
                $result = $result || $clauseResult;
            } else {
                $result = $result && $clauseResult;
            }
        }
        return (bool) $result;
    }

    private function evaluateClause(array $data, array $clause): bool
    {
        $actual = $data[$clause['column']] ?? null;
        $expected = $clause['value'];

        return match ($clause['op']) {
            '=' => $actual === $expected || (is_numeric($actual) && is_numeric($expected) && $actual == $expected),
            '!=', '<>' => !($actual === $expected || (is_numeric($actual) && is_numeric($expected) && $actual == $expected)),
            '>' => $actual !== null && $actual > $expected,
            '>=' => $actual !== null && $actual >= $expected,
            '<' => $actual !== null && $actual < $expected,
            '<=' => $actual !== null && $actual <= $expected,
            'like' => $actual !== null && self::likeMatch((string) $actual, (string) $expected),
            'in' => in_array($actual, $expected, false),
            'between' => $actual !== null && $actual >= $expected[0] && $actual <= $expected[1],
            default => throw new SkiDBException("Unknown where() operator '{$clause['op']}'."),
        };
    }

    private static function likeMatch(string $haystack, string $pattern): bool
    {
        $regex = '/^' . str_replace(['%', '_'], ['.*', '.'], preg_quote($pattern, '/')) . '$/i';
        
        
        
        $regex = '/^' . str_replace(['\\%', '\\_'], ['.*', '.'], preg_quote($pattern, '/')) . '$/i';
        return (bool) preg_match($regex, $haystack);
    }

    private function applySort(array $rows): array
    {
        usort($rows, function ($a, $b) {
            foreach ($this->orderBys as $ob) {
                $av = $a['data'][$ob['column']] ?? null;
                $bv = $b['data'][$ob['column']] ?? null;
                $cmp = is_numeric($av) && is_numeric($bv) ? ($av <=> $bv) : strcmp((string) $av, (string) $bv);
                if ($cmp !== 0) {
                    return $ob['direction'] === 'desc' ? -$cmp : $cmp;
                }
            }
            return 0;
        });
        return $rows;
    }

    private function applyGrouping(array $rows): array
    {
        $groups = [];
        foreach ($rows as $row) {
            $key = implode("\x1F", array_map(fn ($c) => (string) ($row['data'][$c] ?? ''), $this->groupBys));
            $groups[$key] ??= $row; 
        }
        return array_values($groups);
    }
}






final class SkiDBConfig
{
    public int $pageSize = SkiDBFormat::DEFAULT_PAGE_SIZE;
    public int $cachePages = 512;

    
    public ?int $compressionAlgorithm = null;

    
    #[\SensitiveParameter]
    public ?string $encryptionPassphrase = null;
    public int $cipher = Crypto::CIPHER_AES256GCM;
    public int $kdf = Crypto::KDF_ARGON2ID;

    public bool $readOnly = false;

    
    public bool $debug = false;

    public int $lockTimeoutMs = 5000;
}






final class SkiDB
{
    private Pager $pager;
    private Catalog $catalog;
    private WriteAheadLog $wal;
    private LockManager $lockManager;
    private SkiDBConfig $config;

    
    private array $tableHandles = [];

    private ?Transaction $activeTransaction = null;

    
    private array $hooks = [];

    public function __construct(string $path, ?SkiDBConfig $config = null)
    {
        $this->dbPath = $path;
        $this->config = $config ?? new SkiDBConfig();

        $this->lockManager = new LockManager($path);
        $this->lockManager->acquireExclusive($this->config->lockTimeoutMs);

        $this->pager = new Pager($path, $this->config->pageSize, $this->config->cachePages);

        if ($this->config->compressionAlgorithm !== null) {
            $this->pager->setCompressor(new Compressor($this->config->compressionAlgorithm));
            $this->pager->setFileFlags($this->pager->fileFlags() | SkiDBFormat::FLAG_COMPRESSED);
        }

        if ($this->config->encryptionPassphrase !== null) {
            $salt = $this->pager->isNewFile() ? Crypto::generateSalt() : $this->pager->dbSalt;
            if ($this->pager->isNewFile()) {
                $this->pager->dbSalt = $salt;
            }
            $crypto = new Crypto($this->config->encryptionPassphrase, $salt, $this->config->cipher, $this->config->kdf);
            $this->pager->setCrypto($crypto);
            $this->pager->setFileFlags($this->pager->fileFlags() | SkiDBFormat::FLAG_ENCRYPTED);
        }

        $this->wal = new WriteAheadLog($path);
        $this->runCrashRecoveryIfNeeded();

        $this->catalog = new Catalog($this->pager);

        $this->lockManager->release();
    }

    
    private function runCrashRecoveryIfNeeded(): void
    {
        $pending = $this->wal->scanForRecovery();
        if ($pending === []) {
            return;
        }

        foreach ($pending as $txnId => $pages) {
            foreach ($pages as $pageId => $afterBytes) {
                $page = SlottedPage::deserialize($afterBytes, $this->pager->pageSize());
                $this->pager->replacePage($page);
            }
        }
        $this->pager->flush();
        $this->pager->sync();
        $this->wal->checkpointClear();
    }

    

    public function createTable(string $name, array $columns, array $options = []): void
    {
        $this->catalog->createTable($name, $columns, $options);
        $this->tableHandles[$name] = new TableHandle($this->pager, $this->catalog, $name);
        $this->autoCreatePrimaryIndex($name);
    }

    private function autoCreatePrimaryIndex(string $name): void
    {
        $schema = $this->catalog->getTable($name);
        if ($schema['primary_key'] !== null) {
            $this->table($name)->createIndex($schema['primary_key'] . '_pk', $schema['primary_key'], 'hash', true);
        }
    }

    public function dropTable(string $name): void
    {
        $this->catalog->dropTable($name);
        unset($this->tableHandles[$name]);
    }

    public function renameTable(string $oldName, string $newName): void
    {
        $this->catalog->renameTable($oldName, $newName);
        if (isset($this->tableHandles[$oldName])) {
            unset($this->tableHandles[$oldName]);
        }
    }

    public function truncateTable(string $name): void
    {
        $table = $this->table($name);
        $ids = array_map(fn ($r) => $r['row_id'], iterator_to_array($table->scanAll()));
        $table->deleteRows($ids, forceHard: true);
    }

    public function alterTableAddColumn(string $table, string $column, string $type, array $opts = []): void
    {
        $this->catalog->addColumn($table, $column, $type, $opts);
        unset($this->tableHandles[$table]); 
    }

    public function alterTableDropColumn(string $table, string $column): void
    {
        $this->catalog->dropColumn($table, $column);
        unset($this->tableHandles[$table]);
    }

    
    public function describeTable(string $name): array
    {
        $schema = $this->catalog->getTable($name);
        $out = [];
        foreach ($schema['columns'] as $colName => $colDef) {
            $out[$colName] = [
                'type' => $colDef['type'],
                'primary' => (bool) ($colDef['flags'] & 0b001),
                'unique' => (bool) ($colDef['flags'] & 0b010),
                'nullable' => (bool) ($colDef['flags'] & 0b100),
            ];
        }
        return $out;
    }

    public function tableNames(): array
    {
        return $this->catalog->tableNames();
    }

    public function createIndex(string $table, string $column, string $kind = 'btree', bool $unique = false, ?string $name = null): void
    {
        $name ??= $column . '_idx';
        $this->table($table)->createIndex($name, $column, $kind, $unique);
    }

    public function dropIndex(string $table, string $indexName): void
    {
        $this->table($table)->dropIndex($indexName);
    }

    

    private function table(string $name): TableHandle
    {
        if (!isset($this->tableHandles[$name])) {
            if (!$this->catalog->hasTable($name)) {
                throw new SkiDBSchemaException("Table '{$name}' does not exist.");
            }
            $this->tableHandles[$name] = new TableHandle($this->pager, $this->catalog, $name);
        }
        return $this->tableHandles[$name];
    }

    public function insert(string $table, array $data): int
    {
        $this->beforeWriteHook($table);
        return $this->table($table)->insert($data);
    }

    
    public function insertMany(string $table, array $rows): array
    {
        $ids = [];
        foreach ($rows as $row) {
            $ids[] = $this->insert($table, $row);
        }
        return $ids;
    }

    public function find(string $table): QueryBuilder
    {
        $this->purgeExpiredFor($table);
        return new QueryBuilder($this, $this->table($table), $table);
    }

    
    public function all(string $table): array
    {
        return $this->find($table)->all();
    }

    public function update(string $table, array $rowIds, array $changes): int
    {
        return $this->table($table)->updateRows($rowIds, $changes);
    }

    
    public function updateWhere(QueryBuilder $query, array $changes): int
    {
        $matchedIds = $this->resolveRowIds($query);
        return $this->table($this->queryTableName($query))->updateRows($matchedIds, $changes);
    }

    public function delete(string $table, array $rowIds): int
    {
        return $this->table($table)->deleteRows($rowIds);
    }

    public function deleteWhere(QueryBuilder $query): int
    {
        $matchedIds = $this->resolveRowIds($query);
        return $this->table($this->queryTableName($query))->deleteRows($matchedIds);
    }

    
    public function upsert(string $table, array $data, ?string $uniqueBy = null): int
    {
        $schema = $this->catalog->getTable($table);
        $keyColumn = $uniqueBy ?? $schema['primary_key'];
        if ($keyColumn === null || !array_key_exists($keyColumn, $data)) {
            return $this->insert($table, $data);
        }

        $existing = $this->find($table)->where($keyColumn, $data[$keyColumn])->first();
        if ($existing === null) {
            return $this->insert($table, $data);
        }

        $idx = $this->table($table)->indexForColumn($keyColumn);
        $rowId = $idx !== null ? ($idx->find($data[$keyColumn])[0] ?? null) : null;
        if ($rowId === null) {
            return $this->insert($table, $data);
        }

        $this->table($table)->updateRows([$rowId], $data);
        return $rowId;
    }

    public function increment(string $table, int $rowId, string $column, int|float $amount = 1): void
    {
        $current = $this->table($table)->getByRowId($rowId);
        if ($current === null) {
            throw new SkiDBNotFoundException("Row {$rowId} not found in '{$table}'.");
        }
        $newValue = ($current[$column] ?? 0) + $amount;
        $this->table($table)->updateRows([$rowId], [$column => $newValue]);
    }

    public function decrement(string $table, int $rowId, string $column, int|float $amount = 1): void
    {
        $this->increment($table, $rowId, $column, -$amount);
    }

    
    public function expire(string $table, int $rowId, int $seconds): bool
    {
        return $this->table($table)->setTtl($rowId, $seconds);
    }

    private function purgeExpiredFor(string $table): void
    {
        
        
        
        if ($this->catalog->hasTable($table)) {
            $this->table($table)->purgeExpired();
        }
    }

    private function resolveRowIds(QueryBuilder $query): array
    {
        
        
        
        
        
        
        return $query->matchingRowIds();
    }

    private function queryTableName(QueryBuilder $query): string
    {
        return $query->tableName();
    }

    private function beforeWriteHook(string $table): void
    {
        if (!empty($this->hooks['before_write'][$table])) {
            foreach ($this->hooks['before_write'][$table] as $cb) {
                $cb($table);
            }
        }
    }

    

    public function beginTransaction(): void
    {
        if ($this->activeTransaction !== null) {
            
            
            $this->activeTransaction->savepoint('nested_' . bin2hex(random_bytes(4)));
            return;
        }
        $this->activeTransaction = new Transaction($this->pager, $this->wal, $this->lockManager);
        $txn = $this->activeTransaction;
        $this->pager->setDirtyHook(\Closure::fromCallable([$txn, 'touchPage']));
    }

    public function commit(): void
    {
        if ($this->activeTransaction === null) {
            throw new SkiDBTransactionException('commit() called with no active transaction.');
        }
        $this->activeTransaction->commit();
        $this->activeTransaction = null;
        $this->pager->setDirtyHook(null);
    }

    public function rollback(): void
    {
        if ($this->activeTransaction === null) {
            throw new SkiDBTransactionException('rollback() called with no active transaction.');
        }
        $this->activeTransaction->rollback();
        $this->activeTransaction = null;
        $this->pager->setDirtyHook(null);
    }

    public function savepoint(string $name): void
    {
        $this->requireActiveTransaction()->savepoint($name);
    }

    public function rollbackToSavepoint(string $name): void
    {
        $this->requireActiveTransaction()->rollbackToSavepoint($name);
    }

    public function releaseSavepoint(string $name): void
    {
        $this->requireActiveTransaction()->releaseSavepoint($name);
    }

    private function requireActiveTransaction(): Transaction
    {
        if ($this->activeTransaction === null) {
            throw new SkiDBTransactionException('No active transaction.');
        }
        return $this->activeTransaction;
    }

    
    public function transaction(callable $callback): mixed
    {
        $this->beginTransaction();
        try {
            $result = $callback($this);
            $this->commit();
            return $result;
        } catch (\Throwable $e) {
            $this->rollback();
            throw $e;
        }
    }

    

    
    public function integrityCheck(): array
    {
        $report = ['ok' => true, 'errors' => [], 'pages_checked' => 0];
        for ($pageId = 1; $pageId < $this->pager->pageCount(); $pageId++) {
            try {
                $this->pager->fetchPage($pageId);
                $report['pages_checked']++;
            } catch (SkiDBCorruptionException $e) {
                $report['ok'] = false;
                $report['errors'][] = "Page {$pageId}: " . $e->getMessage();
            }
        }
        return $report;
    }

    
    public function vacuum(): array
    {
        $stats = [];
        foreach ($this->catalog->tableNames() as $name) {
            $stats[$name] = $this->table($name)->vacuum();
        }
        return $stats;
    }

    
    public function statistics(): array
    {
        $stats = [
            'page_size' => $this->pager->pageSize(),
            'page_count' => $this->pager->pageCount(),
            'tables' => [],
        ];
        foreach ($this->catalog->tableNames() as $name) {
            $stats['tables'][$name] = [
                'row_count' => $this->table($name)->rowCount(),
                'indexes' => $this->table($name)->indexNames(),
            ];
        }
        return $stats;
    }

    
    public function backup(string $destinationPath): void
    {
        $this->pager->flush();
        $this->pager->sync();
        copy($this->dbPathOf(), $destinationPath);
    }

    private function dbPathOf(): string
    {
        return $this->dbPath;
    }

    private string $dbPath;

    
    public function on(string $event, string $table, callable $callback): void
    {
        $this->hooks[$event][$table][] = $callback;
    }

    
    public function exportCsv(string $table, string $destinationPath): void
    {
        $rows = $this->all($table);
        $fh = fopen($destinationPath, 'wb');
        if ($fh === false) {
            throw new SkiDBException("Cannot open '{$destinationPath}' for CSV export.");
        }
        if ($rows !== []) {
            fputcsv($fh, array_keys($rows[0]));
            foreach ($rows as $row) {
                fputcsv($fh, array_map(fn ($v) => is_scalar($v) || $v === null ? $v : json_encode($v), $row));
            }
        }
        fclose($fh);
    }

    
    public function importCsv(string $table, string $sourcePath): int
    {
        $fh = fopen($sourcePath, 'rb');
        if ($fh === false) {
            throw new SkiDBException("Cannot open '{$sourcePath}' for CSV import.");
        }
        $header = fgetcsv($fh);
        $count = 0;
        while (($row = fgetcsv($fh)) !== false) {
            $data = array_combine($header, $row);
            $this->insert($table, $data);
            $count++;
        }
        fclose($fh);
        return $count;
    }

    public function close(): void
    {
        $this->pager->flush();
        $this->pager->sync();
        $this->pager->close();
        $this->wal->close();
    }

    public function __destruct()
    {
        try {
            $this->close();
        } catch (\Throwable) {
            
        }
    }
}
