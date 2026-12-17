#!/usr/bin/env node
const fs = require('fs');
const os = require('os');
const ArchiveDecryptWrapper = require('./index');
const utils = require('./src/utils');
const { program } = require('commander');
const { version } = require('./package.json');

const DEFAULT_CHARSET = 'alphanumeric';
const { CHARSET_PRESETS } = require('./src/ArchiveDecrypt');

let activeDecryptor = null;

// Commander passes the previous value as the second argument, so a bare
// parseInt would be treated as a radix. Always parse base 10 explicitly.
function parseInteger(value) {
    return parseInt(value, 10);
}

function parseWorkers(value) {
    if (String(value).toLowerCase() === 'auto') {
        return Math.max(1, os.cpus().length);
    }
    return parseInt(value, 10);
}

// Create common callback functions
function createCallbacks(options) {
    let lastRenderTime = 0;
    const samples = [];

    return {
        onProgress: (password, attempts, info) => {
            if (options.quiet) return;

            const now = Date.now();
            if (attempts !== 1 && now - lastRenderTime < 250) return;
            lastRenderTime = now;

            samples.push({ time: now, attempts });
            while (samples.length > 2 && now - samples[0].time > 2000) {
                samples.shift();
            }

            let speedValue = 0;
            if (samples.length >= 2) {
                const first = samples[0];
                const elapsed = (now - first.time) / 1000;
                if (elapsed > 0) {
                    speedValue = (attempts - first.attempts) / elapsed;
                }
            }

            const speedStr = speedValue > 0 ? `${speedValue.toFixed(1)}/s` : '';
            const hasTotal = Number.isFinite(info.total) && info.total > 0;
            let etaStr = '';
            if (hasTotal && speedValue > 0) {
                const remaining = info.total - attempts;
                if (remaining > 0) {
                    const eta = utils.formatETA(Math.ceil(remaining / speedValue));
                    if (eta) etaStr = `ETA: ${eta}`;
                }
            }

            let barStr = '';
            let percentStr = '';
            if (hasTotal) {
                const percent = Math.min(1, attempts / info.total);
                barStr = utils.renderProgressBar(percent);
                percentStr = `${Math.round(percent * 100)}%`;
            }

            const progressStr = hasTotal ? `${attempts}/${info.total}` : `${attempts}`;

            const parts = [
                `\r${barStr}`,
                `${percentStr}`,
                `Attempt: ${progressStr}`,
                `${speedStr}`,
                `${etaStr}`
            ].filter(Boolean);

            process.stdout.write(parts.join(' | '));
        },
        onSuccess: (password, attempts, info) => {
            console.log(`\n\n✅ Success! Password found: "${password}"`);
            console.log(`   ├── Attempts: ${attempts}`);
            console.log(`   ├── Elapsed: ${info.elapsed.toFixed(1)}s`);
            console.log(`   └── Speed: ${info.speed}/s`);
            process.exitCode = 0;
        },
        onFailure: (info = {}) => {
            console.log(`\n\n❌ Password not found`);
            console.log(`   ├── Attempts: ${info.attempts ?? 0}`);
            console.log(`   ├── Elapsed: ${(info.elapsed ?? 0).toFixed(1)}s`);
            console.log(`   └── Speed: ${info.speed ?? 0}/s`);
            process.exitCode = 1;
        }
    };
}

// Validate that files exist
function validateFiles(files) {
    for (const { path: filePath, desc } of files) {
        if (!fs.existsSync(filePath)) {
            throw new Error(`${desc} not found: ${filePath}`);
        }
    }
}

// Read dictionary file
function readDictionary(dictionaryPath) {
    return fs.readFileSync(dictionaryPath, 'utf8')
        .replace(/^\uFEFF/, '')
        .split(/\r?\n/)
        .filter(Boolean);
}

// Add common options
function addCommonOptions(cmd) {
    return cmd
        .option('--target-file <file>', 'Target file to verify password')
        .option('--max-attempts <number>', 'Maximum number of attempts', parseInteger)
        .option('--delay <ms>', 'Delay between attempts in milliseconds', parseInteger, 0)
        .option('--quiet', 'Quiet mode, only show final result', false)
        .option('--no-save-progress', 'Disable progress saving for resume')
        .option('--no-load-progress', 'Disable loading saved progress')
        .option('--progress-dir <dir>', 'Directory for progress files')
        .option('--progress-interval <ms>', 'Progress save interval in milliseconds', parseInteger, 60000)
        .option('--workers <number|auto>', 'Number of parallel worker threads, or "auto" for CPU count', parseWorkers, 1)
        .option('--no-skip-duplicates', 'Do not skip dictionary passwords during the brute-force phase')
        .option('--no-common-passwords', 'Disable common passwords generation');
}

// Create base options object
function createBaseOptions(options) {
    return {
        targetFileName: options.targetFile,
        maxAttempts: options.maxAttempts,
        delay: options.delay,
        saveProgress: options.saveProgress,
        loadProgress: options.loadProgress,
        progressInterval: options.progressInterval,
        workers: options.workers,
        skipDictionaryDuplicates: options.skipDictionaryDuplicates,
        includeCommonPasswords: options.commonPasswords !== false,
        ...createCallbacks(options)
    };
}

function createDecryptor(archivePath, options = {}) {
    const globalOptions = {};
    if (options.progressDir) {
        globalOptions.progressDir = options.progressDir;
    }
    const decryptor = new ArchiveDecryptWrapper(archivePath, globalOptions);
    activeDecryptor = decryptor;
    return decryptor;
}

function logCommonPasswordStatus(options) {
    if (options.commonPasswords !== false) {
        console.log(`Common passwords generation enabled (sequential, repeated, birthdays, etc.)`);
    } else {
        console.log(`Common passwords generation disabled`);
    }
}

function logCharsetAndLength(options) {
    if (!options.charset) {
        options.charset = DEFAULT_CHARSET;
    }
    const displayCharset = CHARSET_PRESETS[options.charset]
        ? `${options.charset} (${CHARSET_PRESETS[options.charset].length} chars)`
        : options.charset;
    console.log(`Character set: ${displayCharset}`);
    console.log(`Password length: ${options.minLength}-${options.maxLength}`);
}

async function execute(action) {
    try {
        await action();
    } catch (error) {
        console.error(`Error: ${error.message}`);
        process.exitCode = 1;
    }
}

function setupProcessHandlers() {
    let handlingSignal = false;

    const handleSignal = (signal) => {
        if (handlingSignal) return;
        handlingSignal = true;

        console.log(`\n\nReceived ${signal}, saving progress...`);
        if (activeDecryptor && activeDecryptor.saveProgress()) {
            console.log('Progress saved. Next run will resume from here.');
        }
        process.exit(0);
    };

    process.on('SIGINT', handleSignal);
    process.on('SIGTERM', handleSignal);
    if (process.platform === 'win32') {
        process.on('SIGBREAK', handleSignal);
    }

    process.on('uncaughtException', (error) => {
        console.error('\n\nUncaught exception:', error);
        if (activeDecryptor && activeDecryptor.saveProgress()) {
            console.log('Saving progress before exit...');
        }
        process.exit(1);
    });
}

program
    .name('archive-decrypt')
    .description('Decrypt ZIP and RAR archives using brute force or dictionary attacks')
    .version(version);

addCommonOptions(program
    .command('dictionary')
    .description('Use a dictionary attack')
    .argument('<archive>', 'Path to the encrypted archive')
    .argument('<dictionary>', 'Path to the dictionary file')
)
    .action((archive, dictionary, options) => execute(async () => {
        validateFiles([
            { path: archive, desc: 'Archive file' },
            { path: dictionary, desc: 'Dictionary file' }
        ]);

        const dict = readDictionary(dictionary);
        const archiveDecrypt = createDecryptor(archive, options);

        console.log(`Starting dictionary attack with ${dict.length} passwords from file...`);
        logCommonPasswordStatus(options);

        await archiveDecrypt.dictionaryAttack({
            dictionary: dict,
            ...createBaseOptions(options)
        });
    }));

addCommonOptions(program
    .command('brute-force')
    .description('Use a brute force attack')
    .argument('<archive>', 'Path to the encrypted archive')
    .option('--charset <chars>', 'Character set for password generation or preset (lowercase, uppercase, numbers, symbols, all, alphanumeric)')
    .option('--min-length <number>', 'Minimum password length', parseInteger, 1)
    .option('--max-length <number>', 'Maximum password length', parseInteger, 10)
)
    .action((archive, options) => execute(async () => {
        validateFiles([{ path: archive, desc: 'Archive file' }]);

        const archiveDecrypt = createDecryptor(archive, options);

        console.log(`Starting brute force attack...`);
        logCharsetAndLength(options);

        await archiveDecrypt.bruteForceAttack({
            charset: options.charset,
            minLength: options.minLength,
            maxLength: options.maxLength,
            ...createBaseOptions(options)
        });
    }));

addCommonOptions(program
    .command('hybrid')
    .description('Use a hybrid attack (dictionary + brute force)')
    .argument('<archive>', 'Path to the encrypted archive')
    .argument('<dictionary>', 'Path to the dictionary file')
    .option('--charset <chars>', 'Character set for password generation or preset (lowercase, uppercase, numbers, symbols, all, alphanumeric)')
    .option('--min-length <number>', 'Minimum password length', parseInteger, 1)
    .option('--max-length <number>', 'Maximum password length', parseInteger, 10)
)
    .action((archive, dictionary, options) => execute(async () => {
        validateFiles([
            { path: archive, desc: 'Archive file' },
            { path: dictionary, desc: 'Dictionary file' }
        ]);

        const dict = readDictionary(dictionary);
        const archiveDecrypt = createDecryptor(archive, options);

        console.log(`Starting hybrid attack...`);
        console.log(`Dictionary: ${dict.length} passwords from file`);
        logCommonPasswordStatus(options);
        logCharsetAndLength(options);

        await archiveDecrypt.hybridAttack({
            dictionary: dict,
            charset: options.charset,
            minLength: options.minLength,
            maxLength: options.maxLength,
            ...createBaseOptions(options)
        });
    }));

setupProcessHandlers();
program.parse();
