# 🍬 SkittleDB
> **🚨 IMPORTANT DISCLAIMER:** SkittleDB is **fully AI-generated**. It is provided "AS IS" for educational, experimental, or lightweight internal purposes. The creators and AI generators are **NOT responsible for any security breaches, data loss, or vulnerabilities** that may occur while using this software. Do not use this in production environments containing highly sensitive data without a thorough independent security audit.
> 
SkittleDB is a lightweight, flat-file, NoSQL-style database system written entirely in PHP. It does not require any external database servers (like MySQL or MongoDB). Instead, it stores documents as encrypted, JSON-encoded text files directly on your server's file system, utilizing directory sharding for performance and file-locking for concurrency safety.
## ✨ Key Features
 * **Zero Dependencies:** Requires only standard PHP extensions (openssl, json).
 * **Military-Grade Encryption:** Uses AES-256-GCM authenticated encryption for all stored data. Keys are derived using PBKDF2 (SHA-256).
 * **Directory Sharding:** Hashes document keys to split files into nested directories (e.g., data/users/a1/b2/...), preventing filesystem limits when storing millions of files.
 * **Atomic Operations:** Uses temporary files and rename() to ensure data isn't corrupted if a script crashes mid-write.
 * **Query Indexing:** Custom index definitions map scalar fields to document keys to avoid full-table scans during queries.
 * **Query Engine:** Built-in find() method supports exact-match conditions, sorting, limits, and offsets.
## 🔒 Security Notes & Architecture
### How SkittleDB Secures Your Data
 1. **Storage Protection:** Upon initialization, SkittleDB automatically creates a .htaccess file in its root directory containing Deny from all and Options -Indexes. This prevents external users from browsing or downloading your database files via the web server.
 2. **Authenticated Encryption (AES-256-GCM):** Data is not just encrypted; it is authenticated. If an attacker manually tampers with a .sdat file, SkittleDB will fail to decrypt it rather than returning corrupted data.
 3. **Concurrency Safety:** SkittleDB utilizes PHP's flock() (file locking) mechanisms (LOCK_EX for writing, LOCK_SH for reading) to prevent data corruption when multiple users attempt to read/write simultaneously.
### Security Vulnerabilities to Keep in Mind
 * **Key Management:** The database is only as secure as your encryption key. If you hardcode the password in your PHP files and your server is compromised, the data can be decrypted.
 * **File Permissions:** If your web server is misconfigured or ignores .htaccess files (common in Nginx setups unless explicitly blocked in the server block), the raw encrypted files might be accessible.
 * **Memory Exhaustion:** A .find() query on a completely unindexed collection forces SkittleDB to read and decrypt *every single file* in that collection. On large datasets, this will cause severe performance degradation and memory limits.
## 🚀 Quick Start Guide
### 1. Initialization and Encryption
To start using SkittleDB, instantiate the class and set your encryption password. The password is hashed using PBKDF2 to create the actual encryption key.
```php
require_once 'skiDB.php';

// Creates a directory named 'my_secure_db' in the current folder
$db = new SkittleDB('my_secure_db');

// MUST be called before reading or writing any data
$db->setEncryptionKey('SuperSecretPassword123!', 'optional_custom_salt');

```
### 2. Inserting or Updating Data (set)
SkittleDB stores data as associative arrays (JSON objects). If you set data to an existing key, it overwrites the old document.
```php
$userData = [
    'username' => 'johndoe',
    'email' => 'john@example.com',
    'role' => 'admin',
    'status' => 'active'
];

// $db->set(Collection, Key, Data)
$success = $db->set('users', 'user_001', $userData);

if ($success) {
    echo "User saved securely!";
}

```
### 3. Retrieving Data (get)
Fetch a single document by its unique key.
```php
$user = $db->get('users', 'user_001');

if ($user !== null) {
    echo "Welcome back, " . $user['username'];
} else {
    echo "User not found.";
}

```
### 4. Deleting Data (delete)
Deletes a document and automatically cleans up its references in any indexes.
```php
$db->delete('users', 'user_001');

```
## 🔍 Indexing & Querying
To make queries fast, you must define indexes. If you search by a field that is *not* indexed, SkittleDB has to decrypt every file in the collection to find matches (a full directory scan).
### 1. Defining Indexes (defineIndexes)
Tell SkittleDB which fields you plan to search by. *Note: You must define indexes during initialization, before running queries or inserts.*
```php
// We want to be able to search users by 'role' and 'status' quickly
$db->defineIndexes('users', ['role', 'status']);

```
### 2. Querying Data (find)
Use the find method to search your collections.
**Method Signature:** find(string $collection, array $conditions = [], int $limit = 0, int $offset = 0, array $sort = [])
```php
// 1. Basic Find: Get all active admins
$conditions = [
    'role' => 'admin',
    'status' => 'active'
];

// 2. Pagination: Get 10 results, skip the first 5
$limit = 10;
$offset = 5;

// 3. Sorting: Sort by username descending
$sort = ['username' => 'DESC'];

$results = $db->find('users', $conditions, $limit, $offset, $sort);

foreach ($results as $user) {
    // Note: SkittleDB automatically injects the primary key as '_key' in results
    echo "Found user: " . $user['username'] . " (ID: " . $user['_key'] . ")\n";
}

```
### 3. Rebuilding Indexes (rebuildIndexes)
If you define a new index on a collection that *already has data*, you must manually rebuild the index so SkittleDB can scan existing files and map them.
```php
// Rebuilds all index files for the 'users' collection
$processedCount = $db->rebuildIndexes('users');
echo "Rebuilt indexes for $processedCount documents.";

```
## 🛠 Under the Hood (How it works)
If you look at the source code, SkittleDB handles file writing meticulously to avoid data corruption:
 1. **Storage Path:** $this->getStoragePath() hashes your key (hash('sha256', $key)). If the hash is a1b2c3d4..., it stores the file in data/collection_name/a1/b2/hex(key).sdat. This prevents having thousands of files in a single folder.
 2. **Atomic Writes:** When saving ($this->set()), SkittleDB doesn't just overwrite your file. It writes to a .tmp file first. Only when the write is 100% successful does it use rename() to instantly swap the temp file with the live file.
 3. **Index Maps:** An index file (e.g., indexes/users/role.idx) is just a JSON dictionary mapping the field value to an array of keys. Example: {"admin": ["user_001", "user_005"], "subscriber": ["user_002"]}.
