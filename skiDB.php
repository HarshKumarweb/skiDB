<?php
class SkittleDB {
    private string $baseDir;
    private ?string $encryptionKey = null;
    private array $dirsCreated = [];
    private array $indexedFields = [];

    public function __construct(string $dirName = 'sdb_vault') {
        $this->baseDir = __DIR__ . DIRECTORY_SEPARATOR . $dirName;
        $this->initBase();
    }

    private function initBase(): void {
        $this->ensureDir($this->baseDir);
        $this->ensureDir($this->baseDir . '/data');
        $this->ensureDir($this->baseDir . '/indexes');
        
        $htaccessPath = $this->baseDir . '/.htaccess';
        if (!file_exists($htaccessPath)) {
            file_put_contents($htaccessPath, "Deny from all\nOptions -Indexes");
        }
    }

    private function ensureDir(string $path): void {
        if (!isset($this->dirsCreated[$path])) {
            if (!is_dir($path)) {
                mkdir($path, 0750, true);
            }
            $this->dirsCreated[$path] = true;
        }
    }

    private function validateIdentifier(string $identifier): string {
        if (empty($identifier) || !preg_match('/^[a-zA-Z0-9_-]+$/', $identifier)) {
            throw new InvalidArgumentException("Invalid identifier. Only alphanumeric, dashes, and underscores allowed.");
        }
        return strtolower($identifier);
    }

    public function setEncryptionKey(string $password, string $salt = 'skittle_secure_salt'): void {
        if (empty($password)) throw new InvalidArgumentException("Password cannot be empty.");
        $this->encryptionKey = hash_pbkdf2('sha256', $password, $salt, 100000, 32, true);
    }

    private function encrypt(array $data): string {
        if (!$this->encryptionKey) throw new RuntimeException("Encryption key not set.");
        $iv = random_bytes(12);
        $tag = "";
        $ciphertext = openssl_encrypt(json_encode($data), 'aes-256-gcm', $this->encryptionKey, 0, $iv, $tag);
        if ($ciphertext === false) throw new RuntimeException("Encryption failed.");
        return base64_encode($iv . $tag . $ciphertext);
    }

    private function decrypt(string $payload): ?array {
        if (!$this->encryptionKey) throw new RuntimeException("Encryption key not set.");
        $data = base64_decode($payload);
        if (strlen($data) < 28) return null; 
        
        $iv = substr($data, 0, 12);
        $tag = substr($data, 12, 16);
        $ciphertext = substr($data, 28);
        
        $decrypted = openssl_decrypt($ciphertext, 'aes-256-gcm', $this->encryptionKey, 0, $iv, $tag);
        return $decrypted ? json_decode($decrypted, true) : null;
    }

    private function getStoragePath(string $collection, string $key): string {
        $col = $this->validateIdentifier($collection);
        $hash = hash('sha256', $key);
        $dir = $this->baseDir . "/data/$col/" . substr($hash, 0, 2) . "/" . substr($hash, 2, 2);
        $this->ensureDir($dir);
        
        return $dir . "/" . bin2hex($key) . ".sdat";
    }

    public function set(string $collection, string $key, array $data): bool {
        $this->validateIdentifier($key);
        $path = $this->getStoragePath($collection, $key);
        $oldData = $this->get($collection, $key);
        $this->updateIndexes($collection, $key, $oldData ?? [], $data);

        $payload = $this->encrypt($data);
        $tempFile = $path . "." . bin2hex(random_bytes(8)) . ".tmp";
        if (file_put_contents($tempFile, $payload, LOCK_EX) === false) {
            return false;
        }

        $success = rename($tempFile, $path);
        if (!$success && file_exists($tempFile)) @unlink($tempFile);
        
        return $success;
    }

    public function get(string $collection, string $key): ?array {
        $this->validateIdentifier($key);
        $path = $this->getStoragePath($collection, $key);
        if (!file_exists($path)) return null;
        $fp = fopen($path, 'r');
        if (!$fp || !flock($fp, LOCK_SH)) {
            if ($fp) fclose($fp);
            return null;
        }
        
        $size = filesize($path);
        $content = $size > 0 ? fread($fp, $size) : '';
        flock($fp, LOCK_UN);
        fclose($fp);

        return $content ? $this->decrypt($content) : null;
    }

    public function delete(string $collection, string $key): bool {
        $this->validateIdentifier($key);
        $path = $this->getStoragePath($collection, $key);
        $oldData = $this->get($collection, $key);
        if ($oldData !== null) {
            $this->updateIndexes($collection, $key, $oldData, null);
        }

        return file_exists($path) ? unlink($path) : true;
    }

    public function defineIndexes(string $collection, array $fields): void {
        $this->indexedFields[$this->validateIdentifier($collection)] = $fields;
    }

    private function getIndexPath(string $collection, string $field): string {
        $col = $this->validateIdentifier($collection);
        $fld = $this->validateIdentifier($field);
        $dir = $this->baseDir . "/indexes/$col";
        $this->ensureDir($dir);
        return $dir . "/$fld.idx";
    }

    private function updateIndexes(string $collection, string $key, array $oldData, ?array $newData): void {
        if (!isset($this->indexedFields[$collection])) return;

        foreach ($this->indexedFields[$collection] as $field) {
            $oldVal = $oldData[$field] ?? null;
            $newVal = $newData[$field] ?? null;

            if ($oldVal === $newVal) continue;

            $indexPath = $this->getIndexPath($collection, $field);
            
            $fp = fopen($indexPath, 'c+');
            if (!$fp || !flock($fp, LOCK_EX)) continue;

            $content = stream_get_contents($fp);
            $indexData = $content ? json_decode($content, true) : [];
            if (!is_array($indexData)) $indexData = [];
            if ($oldVal !== null && is_scalar($oldVal)) {
                $strOld = (string)$oldVal;
                if (isset($indexData[$strOld])) {
                    $indexData[$strOld] = array_values(array_diff($indexData[$strOld], [$key]));
                    if (empty($indexData[$strOld])) unset($indexData[$strOld]);
                }
            }

            if ($newVal !== null && is_scalar($newVal)) {
                $strNew = (string)$newVal;
                if (!isset($indexData[$strNew])) $indexData[$strNew] = [];
                if (!in_array($key, $indexData[$strNew])) {
                    $indexData[$strNew][] = $key;
                }
            }

            ftruncate($fp, 0);
            rewind($fp);
            fwrite($fp, json_encode($indexData));
            flock($fp, LOCK_UN);
            fclose($fp);
        }
    }

    public function rebuildIndexes(string $collection): int {
        $col = $this->validateIdentifier($collection);
        if (!isset($this->indexedFields[$col])) return 0;
        
        $dataDir = $this->baseDir . "/data/$col";
        if (!is_dir($dataDir)) return 0;
        foreach ($this->indexedFields[$col] as $field) {
            $indexPath = $this->getIndexPath($col, $field);
            if (file_exists($indexPath)) unlink($indexPath);
        }

        $count = 0;
        $iterator = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($dataDir, FilesystemIterator::SKIP_DOTS));
        foreach ($iterator as $file) {
            if ($file->isFile() && $file->getExtension() === 'sdat') {
                $key = hex2bin($file->getBasename('.sdat'));
                if ($key === false) continue;
                
                $data = $this->get($col, $key);
                if ($data) {
                    $this->updateIndexes($col, $key, [], $data);
                    $count++;
                }
            }
        }
        return $count;
    }

    public function find(string $collection, array $conditions = [], int $limit = 0, int $offset = 0, array $sort = []): array {
        $col = $this->validateIdentifier($collection);
        $results = [];
        $matchedKeys = null;
        if (!empty($conditions) && isset($this->indexedFields[$col])) {
            foreach ($conditions as $field => $val) {
                if (in_array($field, $this->indexedFields[$col]) && is_scalar($val)) {
                    $indexPath = $this->getIndexPath($col, $field);
                    if (file_exists($indexPath)) {
                        $fp = fopen($indexPath, 'r');
                        if ($fp && flock($fp, LOCK_SH)) {
                            $size = filesize($indexPath);
                            $content = $size > 0 ? fread($fp, $size) : '';
                            flock($fp, LOCK_UN);
                            fclose($fp);
                            
                            $indexData = json_decode($content, true) ?: [];
                            $keysForField = $indexData[(string)$val] ?? [];
                            if ($matchedKeys === null) {
                                $matchedKeys = $keysForField;
                            } else {
                                $matchedKeys = array_intersect($matchedKeys, $keysForField);
                            }
                        }
                    }
                }
            }
        }

        if (is_array($matchedKeys)) {
            foreach ($matchedKeys as $key) {
                $data = $this->get($col, $key);
                if ($data && $this->matchesConditions($data, $conditions)) {
                    $data['_key'] = $key;
                    $results[] = $data;
                }
            }
        } else {
            $colDir = $this->baseDir . "/data/$col";
            if (is_dir($colDir)) {
                $iterator = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($colDir, FilesystemIterator::SKIP_DOTS));
                foreach ($iterator as $file) {
                    if ($file->isFile() && $file->getExtension() === 'sdat') {
                        $keyHex = $file->getBasename('.sdat');
                        $key = hex2bin($keyHex);
                        if ($key === false) continue;
                        
                        $data = $this->get($col, $key);
                        if ($data && $this->matchesConditions($data, $conditions)) {
                            $data['_key'] = $key;
                            $results[] = $data;
                        }
                    }
                }
            }
        }

        if (!empty($sort)) {
            $sortField = key($sort);
            $sortDir = strtoupper(current($sort)) === 'DESC' ? -1 : 1;
            
            usort($results, function($a, $b) use ($sortField, $sortDir) {
                $valA = $a[$sortField] ?? null;
                $valB = $b[$sortField] ?? null;
                if ($valA === $valB) return 0;
                return ($valA < $valB ? -1 : 1) * $sortDir;
            });
        }
        if ($offset > 0 || $limit > 0) {
            $results = array_slice($results, $offset, $limit > 0 ? $limit : null);
        }

        return $results;
    }

    private function matchesConditions(array $data, array $conditions): bool {
        foreach ($conditions as $field => $expectedValue) {
            if (!isset($data[$field]) || $data[$field] !== $expectedValue) {
                return false;
            }
        }
        return true;
    }
}
?>
