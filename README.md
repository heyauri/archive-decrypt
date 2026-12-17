# ArchiveDecrypt

A Node.js package for brute force and dictionary attacks on encrypted archive files (ZIP and RAR).

## Features

- **Dictionary Attack**: Try passwords from a wordlist
- **Brute Force Attack**: Generate and try all possible password combinations
- **Hybrid Attack**: Combine dictionary and brute force attacks
- **Programmatic API**: Use in your Node.js applications
- **Command Line Interface**: Use from your terminal
- **Support for Multiple Formats**: Works with both ZIP and RAR files, including ZIP ZipCrypto, WinZip AES (AE-1/AE-2, 128/192/256-bit) and header-encrypted RAR archives
- **Target File Selection**: Specify a specific file to verify password (faster)
- **Character Set Presets**: Use predefined character sets like `lowercase`, `numbers`, etc.
- **Progress Display**: Shows speed, ETA, and progress
- **Statistics**: Shows elapsed time, speed, and total attempts
- **Automatic Smallest File Selection**: When no target file specified, automatically uses the smallest file for faster verification
- **Smart Error Handling**: Handles various zlib and checksum errors that occur with wrong passwords
- **Progress Saving & Resume**: Save attack progress and resume later from where you left off
- **Hybrid Mode Progress**: Complete progress tracking for hybrid attacks including both dictionary and brute force phases
- **Automatic Duplicate Removal**: Removes duplicate passwords from dictionary using Set
- **Common Password Generation**: Generates sequential numbers, repeated digits, birthdays (up to current year), and common words for faster recovery
- **Performance Optimized**: Uses Set internally for automatic deduplication and improved performance

## Table of Contents

- [Installation](#installation)
- [Quick Start](#quick-start)
- [Usage](#usage)
  - [Command Line Interface](#command-line-interface)
  - [Programmatic API](#programmatic-api)
- [Character Set Presets](#character-set-presets)
- [Options](#options)
- [Performance Considerations](#performance-considerations)
- [Security Note](#security-note)
- [Limitations](#limitations)
- [FAQ](#faq)
- [License](#license)

## Installation

```bash
npm install archive-decrypt
```

Or using yarn:

```bash
yarn add archive-decrypt
```

## Quick Start

### CLI Usage

```bash
# Install the package
npm install archive-decrypt -g

# Dictionary attack
archive-decrypt dictionary encrypted.zip passwords.txt

# Brute force attack with numbers
archive-decrypt brute-force encrypted.zip --charset numbers --min-length 4 --max-length 6

# Hybrid attack
archive-decrypt hybrid encrypted.zip passwords.txt --charset lowercase --min-length 3 --max-length 5
```

### API Quick Start

```javascript
const ArchiveDecrypt = require('archive-decrypt');

(async () => {
  const archiveDecrypt = new ArchiveDecrypt('encrypted.zip');

  const result = await archiveDecrypt.bruteForceAttack({
    charset: 'numbers',
    minLength: 4,
    maxLength: 6,
    onSuccess: (password) => {
      console.log(`Found password: ${password}`);
    }
  });
})();
```

## Usage

### Command Line Interface

#### Dictionary Attack

```bash
# Basic usage
archive-decrypt dictionary encrypted.zip passwords.txt

# With options
archive-decrypt dictionary encrypted.zip passwords.txt \
  --target-file "path/to/file.jpg" \
  --max-attempts 10000 \
  --delay 10 \
  --quiet

# Disable common passwords generation
archive-decrypt dictionary encrypted.zip passwords.txt \
  --no-common-passwords
```

#### Brute Force Attack

```bash
# Basic usage with default character set
archive-decrypt brute-force encrypted.zip

# With options
archive-decrypt brute-force encrypted.zip \
  --charset numbers \
  --min-length 4 \
  --max-length 6 \
  --target-file "path/to/file.jpg" \
  --max-attempts 10000

# Use custom character set
archive-decrypt brute-force encrypted.zip --charset "abc123!@#"
```

#### Hybrid Attack

```bash
# Basic usage
archive-decrypt hybrid encrypted.zip passwords.txt

# With options
archive-decrypt hybrid encrypted.zip passwords.txt \
  --charset lowercase \
  --min-length 3 \
  --max-length 5 \
  --target-file "path/to/file.jpg"
```

### Character Set Presets

The following character set presets are available:

- `lowercase`: `abcdefghijklmnopqrstuvwxyz`
- `uppercase`: `ABCDEFGHIJKLMNOPQRSTUVWXYZ`
- `numbers`: `0123456789`
- `symbols`: `!@#$%^&*()_+-=[]{}|;:'",./<>?`
- `all`: All of the above combined
- `alphanumeric`: Lowercase, uppercase, and numbers (default)

### Programmatic API

#### Dictionary Attack

```javascript
const ArchiveDecrypt = require('archive-decrypt');

const archiveDecrypt = new ArchiveDecrypt('encrypted.archive'); // Can be .zip or .rar

const dictionary = ['password', '1234', 'qwerty'];

(async () => {
  const result = await archiveDecrypt.dictionaryAttack({
    dictionary: dictionary,
    targetFileName: 'path/to/file.jpg', // Optional: Verify password by extracting this specific file
    onAttempt: (password, attempts, info) => {
      if (attempts % 1000 === 0) {
        console.log(`Attempt ${attempts} (${info.speed}/s) - ETA: ${info.eta}`);
      }
    },
    onSuccess: (password, attempts, info) => {
      console.log(`Success! Password found: ${password}`);
      console.log(`Attempts: ${attempts}`);
      console.log(`Elapsed: ${info.elapsed.toFixed(1)}s`);
      console.log(`Speed: ${info.speed}/s`);
    },
    onFailure: (info) => {
      console.log('Password not found in dictionary');
      console.log(`Attempts: ${info.attempts}`);
      console.log(`Elapsed: ${info.elapsed.toFixed(1)}s`);
    }
  });
})();
```

#### Brute Force Attack

```javascript
const ArchiveDecrypt = require('archive-decrypt');

const archiveDecrypt = new ArchiveDecrypt('encrypted.archive'); // Can be .zip or .rar

(async () => {
  const result = await archiveDecrypt.bruteForceAttack({
    charset: 'numbers', // or custom charset like '0123456789'
    minLength: 4,
    maxLength: 6,
    targetFileName: 'path/to/file.jpg', // Optional: Verify password by extracting this specific file
    onAttempt: (password, attempts, info) => {
      if (attempts % 1000 === 0) {
        console.log(`Attempt ${attempts} (${info.speed}/s) - ETA: ${info.eta}`);
      }
    },
    onSuccess: (password, attempts, info) => {
      console.log(`Success! Password found: ${password}`);
    },
    onFailure: (info) => {
      console.log('Password not found');
    }
  });
})();
```

#### Hybrid Attack

```javascript
const ArchiveDecrypt = require('archive-decrypt');

const archiveDecrypt = new ArchiveDecrypt('encrypted.archive'); // Can be .zip or .rar

const dictionary = ['password', '1234', 'qwerty'];

(async () => {
  const result = await archiveDecrypt.hybridAttack({
    dictionary: dictionary,
    charset: 'lowercase',
    minLength: 3,
    maxLength: 5,
    targetFileName: 'path/to/file.jpg', // Optional: Verify password by extracting this specific file
    onAttempt: (password, attempts, info) => {
      if (attempts % 1000 === 0) {
        console.log(`Attempt ${attempts} (${info.speed}/s) - ETA: ${info.eta}`);
      }
    },
    onSuccess: (password, attempts, info) => {
      console.log(`Success! Password found: ${password}`);
    },
    onFailure: (info) => {
      console.log('Password not found');
    }
  });
})();
```

## Options

### Common Options

All attack methods support these options:

- `targetFileName`: Optional. Verify password by extracting this specific file. If the file doesn't exist in the archive, the attack will terminate immediately. If not specified, the smallest encrypted non-empty file will be automatically selected for faster verification.
- `maxAttempts`: Maximum number of attempts (default: Infinity)
- `delay`: Delay between attempts in milliseconds (default: 0)
- `ignoreUnexpectedError`: Ignore unexpected errors and continue trying (default: true). This helps with zlib errors (Z_DATA_ERROR, CRC32 checksum failed, etc.) that can occur when trying wrong passwords.
- `saveProgress`: Enable progress saving for resume (default: false for API, enabled by default in CLI; disable with `--no-save-progress`)
- `loadProgress`: Load and resume from saved progress (default: false for API, enabled by default in CLI; disable with `--no-load-progress`)
- `progressInterval`: Progress save interval in milliseconds (default: 60000)
- `workers`: Number of parallel worker threads (default: 1, CLI: `--workers <number|auto>`). Workers reuse a pool across hybrid phases, share the archive buffer and receive dictionary shards. In worker mode `onAttempt` is throttled (about every 200ms); provide `onProgress` for an explicit throttled progress callback in both single-thread and worker modes.
- `multiFileValidate`: For ZIP archives, cross-check candidates that pass the target file's ZipCrypto header against up to two additional encrypted ZipCrypto file headers, reducing false-positive full decompressions (default: true; assumes entries share the same password)
- `signal`: Optional `AbortSignal` used to cancel an attack. Progress is saved before returning and `onAbort` is called.
- `--no-common-passwords`: Disable automatic generation of common passwords (CLI only)
- `--progress-dir <dir>`: Directory used to store progress files (CLI only)
- `--no-skip-duplicates`: Disable skipping dictionary passwords during the brute-force phase (CLI only)
- `onAttempt`: Callback function called for each attempt. Receives parameters: (password, attempts, { speed, eta, total })
- `onProgress`: Optional throttled progress callback (about every 200ms). Receives the same parameters as `onAttempt`; in worker mode it is used instead of `onAttempt` when provided. In hybrid attacks, progress `attempts` are relative to the current phase while `onSuccess`/`onFailure` report cumulative attempts
- `onSuccess`: Callback function called when password is found. Receives parameters: (password, attempts, { elapsed, speed })
- `onFailure`: Callback function called when password is not found. Receives parameters: ({ elapsed, speed, attempts })
- `onAbort`: Callback function called when the attack is cancelled via `signal`. Receives parameters: ({ elapsed, speed, attempts })

### Constructor Options

```javascript
const archiveDecrypt = new ArchiveDecrypt('encrypted.zip', {
  logger: console,        // Custom logger with info/log, warn, error methods
  silent: false,          // Set true to disable all library logging
  progressDir: '.progress' // Directory used to store progress files
});
```

### Dictionary Attack Options

- `dictionary`: Array of passwords to try
- `includeCommonPasswords`: Include common passwords like sequential numbers, repeated digits, birthdays, etc. (default: true)
- `commonPasswordsOptions`: Options for common password generation:
  - `sequential`: Include sequential numbers (default: true)
  - `repeated`: Include repeated digits (default: true)
  - `birthdays`: Include birthday patterns from 1970 to current year (default: true)
  - `patterns`: Include number patterns (default: true)
  - `commonWords`: Include common words (default: true)

### Brute Force Attack Options

- `charset`: Characters to use for password generation, or a preset (lowercase, uppercase, numbers, symbols, all, alphanumeric) (default: alphanumeric)
- `minLength`: Minimum password length (default: 1)
- `maxLength`: Maximum password length (default: 10)

### Hybrid Attack Options

- All dictionary and brute force options above
- `skipDictionaryDuplicates`: Skip brute force candidates that were already tried during the dictionary phase (default: true, single-thread mode)

## Performance Considerations

- **Dictionary Attack**: Fastest option, especially with a good wordlist
- **Brute Force Attack**: Can be very slow for long passwords or large character sets
- **Hybrid Attack**: Balances speed and coverage by trying dictionary first, then brute force
- **Target File**: Using `targetFileName` can significantly improve performance by only verifying a specific file (preferably small). If not specified, the smallest encrypted file in the archive is automatically selected (ZipCrypto entries are preferred over AES entries because AES PBKDF2 verification is much slower per attempt).
- **File Size Matters**: Larger files take longer to decrypt and verify. Always prefer using the smallest file possible for password verification.
- **RAR vs ZIP**: ZIP files are generally faster to verify than RAR files
- **Character Set Size**: Smaller character sets will result in faster brute force attacks
- **Password Length**: The number of combinations grows exponentially with password length
- **Parallel Workers**: Use `--workers <n>` (or the `workers` option) to split dictionary/brute-force work across CPU cores. The worker pool is reused across hybrid phases, archive data is shared via `SharedArrayBuffer`, and dictionary shards are passed per worker instead of cloning the full wordlist
- **ZIP Fast Path**: Wrong ZIP passwords are rejected with a lightweight ZipCrypto header check; candidates passing the header check are cross-checked against additional encrypted file headers (when available) and verified with a built-in decrypt/inflate/CRC32 path instead of adm-zip's exception-heavy path

## Security Note

⚠️ **Important**: This tool is intended for educational purposes only. Always obtain proper authorization before attempting to decrypt any encrypted files. Unauthorized access to encrypted content may be illegal in your jurisdiction.

## Limitations

- For RAR files, requires node-unrar-js for password verification
- For ZIP files, adm-zip is used for archive parsing/fallback while ZipCrypto and WinZip AES verification is implemented directly for speed
- Large character sets and long passwords can result in very slow brute force attacks
- Target file name must match exactly, including path and case sensitivity
- Does not support all compression methods or encryption algorithms (ZIP ZipCrypto and WinZip AES AE-1/AE-2 with 128/192/256-bit keys are supported)
- ZIP AES verification uses PBKDF2-HMAC-SHA1 (1000 iterations), so it is intentionally much slower per attempt than ZipCrypto; use `workers` / `--workers` to parallelize it
- Header-encrypted RAR archives are verified against the encrypted headers; `targetFileName` is validated after headers are decrypted (file extraction is not used)
- Worker mode duplicates archive data in each worker thread, so memory usage scales with `workers`; progress resuming in worker mode requires the same `workers` value
- Progress indices use JavaScript numbers, so resuming after more than 2^53 attempts is not supported (practically unreachable)

## FAQ

### Q: How do I speed up the brute force attack?

A: Use the smallest file in the archive for verification, use smaller character sets, and reduce the password length range.

### Q: What if I don't know the target file name?

A: The tool will automatically select the smallest encrypted file in the archive.

### Q: Why am I seeing zlib errors?

A: These are normal when trying wrong passwords. The tool handles them by default with `ignoreUnexpectedError: true`.

### Q: Can I pause and resume attacks?

A: Yes! Progress saving and loading are enabled by default in the CLI (use `--no-save-progress` / `--no-load-progress` to disable them). Progress is automatically saved at regular intervals (default 60 seconds). See the [Progress Saving & Resume](#progress-saving--resume) section for more details.

## Progress Saving & Resume

ArchiveDecrypt supports saving attack progress and resuming later. This is especially useful for long-running attacks.

### How It Works

- Progress is saved in `.progress` directory in your current working directory
- Each archive gets its own progress file based on file path, size, and modification time
- Progress includes: current attempt count, attack mode, parameters, and validation information
- Progress is automatically validated before resuming to ensure parameters haven't changed

### CLI Usage

```bash
# Progress saving and loading are enabled by default
archive-decrypt dictionary encrypted.zip passwords.txt

# Later, it automatically resumes from saved progress
archive-decrypt dictionary encrypted.zip passwords.txt

# Disable progress saving or loading when needed
archive-decrypt dictionary encrypted.zip passwords.txt --no-save-progress --no-load-progress

# Custom progress save interval (in milliseconds)
archive-decrypt brute-force encrypted.zip --progress-interval 30000

# Hybrid attack with progress
archive-decrypt hybrid encrypted.zip passwords.txt
```

### API Usage

```javascript
const ArchiveDecrypt = require('archive-decrypt');

const archiveDecrypt = new ArchiveDecrypt('encrypted.archive');

await archiveDecrypt.bruteForceAttack({
    charset: 'numbers',
    minLength: 4,
    maxLength: 6,
    saveProgress: true,      // Enable progress saving
    loadProgress: true,      // Try to load saved progress
    progressInterval: 30000, // Save every 30 seconds
    onSuccess: (password) => {
        console.log(`Found password: ${password}`);
    }
});
```

### Progress Validation

Before resuming, the tool validates that:
- **Dictionary attacks**: Dictionary content and length haven't changed (verified via SHA-256 hash)
- **Brute force attacks**: Character set, minLength, and maxLength haven't changed
- **Hybrid attacks**: All of the above

If validation fails, the old progress is cleared and a new attack starts.

## Development

```bash
npm test        # Run the automated test suite (node:test)
npm run bench   # Run micro benchmarks (ZIP fast path, attack loop)
npm run typecheck
```

## License

MIT

---

**Disclaimer**: This tool is provided for educational and legitimate password recovery purposes only. Always respect the law and other people's privacy.
