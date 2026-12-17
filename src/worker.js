const { parentPort, workerData } = require('worker_threads');
const path = require('path');
const ZipDecrypt = require('./zip');
const RarDecrypt = require('./rar');
const { createSkipLookup } = require('./skipSet');

const { archivePath, globalOptions, countsBuffer, workerCount, skipSet } = workerData;
const sharedCounts = new Float64Array(countsBuffer);
const skipLookup = skipSet ? createSkipLookup(skipSet) : null;
// Each counter occupies its own 64-byte cache line to avoid false sharing
const COUNTER_STRIDE = 8;

let decryptor = null;
let decryptorInitError = null;

try {
    const ext = path.extname(archivePath).toLowerCase();
    if (ext === '.zip') {
        decryptor = new ZipDecrypt(archivePath, globalOptions);
    } else if (ext === '.rar') {
        decryptor = new RarDecrypt(archivePath, globalOptions);
    } else {
        throw new Error(`Unsupported archive format: ${ext}`);
    }
} catch (error) {
    decryptorInitError = error;
}

async function handleRun(msg) {
    const { requestId, phase, options, startAttempt, workerIndex, phaseOffset } = msg;
    const post = (message) => parentPort.postMessage({ ...message, requestId });

    if (decryptorInitError) {
        post({ type: 'error', message: decryptorInitError.message });
        return;
    }

    const countIndex = (phaseOffset + workerIndex) * COUNTER_STRIDE;
    let finished = false;
    let lastPostTime = 0;
    let counter = 0;
    let lastCompleted = startAttempt;

    const updateCount = (completed) => {
        lastCompleted = completed;
        sharedCounts[countIndex] = completed;
    };
    updateCount(startAttempt);

    try {
        // Initialize per run with the requested target file so errors are reported clearly
        decryptor.options = { ...decryptor.options, targetFileName: options.targetFileName ?? null };
        await decryptor.initializeTargetFile();
    } catch (error) {
        post({ type: 'error', message: error.message });
        return;
    }

    const target = typeof decryptor.targetFile === 'string'
        ? decryptor.targetFile
        : (decryptor.targetFile && decryptor.targetFile.entryName);
    if (target) {
        post({ type: 'target', target });
    }

    const onAttempt = (password, attempts) => {
        // Report completed attempts only (attempts is the 1-based current attempt)
        const completed = startAttempt + Math.max(0, attempts - 1);
        updateCount(completed);
        counter++;
        if (attempts === 1 || counter >= 4) {
            counter = 0;
            const now = Date.now();
            if (attempts === 1 || now - lastPostTime >= 200) {
                lastPostTime = now;
                post({
                    type: 'progress',
                    attempts: completed,
                    password
                });
            }
        }
    };

    const onSuccess = (password, attempts) => {
        finished = true;
        const total = startAttempt + attempts;
        updateCount(total);
        post({
            type: 'success',
            password,
            attempts: total
        });
    };

    const onFailure = (info = {}) => {
        finished = true;
        const total = startAttempt + (info.attempts || 0);
        updateCount(total);
        post({
            type: 'done',
            attempts: total
        });
    };

    const attackOptions = {
        ...options,
        saveProgress: false,
        loadProgress: false,
        onAttempt,
        onSuccess,
        onFailure
    };
    if (phase === 'bruteForce' && skipLookup) {
        attackOptions._shouldSkipFn = skipLookup;
    }

    try {
        if (phase === 'dictionary') {
            await decryptor.dictionaryAttack(attackOptions);
        } else {
            await decryptor.bruteForceAttack(attackOptions);
        }
        if (!finished) {
            post({ type: 'done', attempts: lastCompleted });
        }
    } catch (error) {
        if (!finished) {
            post({ type: 'error', message: error.message });
        }
    }
}

// Serialize run requests so a new phase never starts while the previous attack is still unwinding
let runQueue = Promise.resolve();
parentPort.on('message', (msg) => {
    if (!msg || msg.type !== 'run') return;
    runQueue = runQueue
        .then(() => handleRun(msg))
        .catch((error) => {
            parentPort.postMessage({
                type: 'error',
                message: error.message,
                requestId: msg.requestId
            });
        });
});
