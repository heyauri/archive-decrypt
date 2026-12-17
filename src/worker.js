const { parentPort, workerData } = require('worker_threads');
const path = require('path');
const ZipDecrypt = require('./zip');
const RarDecrypt = require('./rar');

const { archivePath, phase, options, startAttempt, globalOptions } = workerData;

function post(message) {
    if (parentPort) parentPort.postMessage(message);
}

(async () => {
    const ext = path.extname(archivePath).toLowerCase();
    let decryptor;
    try {
        if (ext === '.zip') {
            decryptor = new ZipDecrypt(archivePath, globalOptions);
        } else if (ext === '.rar') {
            decryptor = new RarDecrypt(archivePath, globalOptions);
        } else {
            throw new Error(`Unsupported archive format: ${ext}`);
        }
        // Pre-initialize with the target option so archive/target errors are reported clearly
        decryptor.options = { ...decryptor.options, targetFileName: options.targetFileName ?? null };
        await decryptor.initializeTargetFile();
    } catch (error) {
        post({ type: 'error', message: error.message });
        return;
    }

    let finished = false;
    let lastPostTime = 0;
    let counter = 0;

    const onAttempt = (password, attempts) => {
        counter++;
        if (attempts === 1 || counter >= 16) {
            counter = 0;
            const now = Date.now();
            if (attempts === 1 || now - lastPostTime >= 200) {
                lastPostTime = now;
                // Report completed attempts only (attempts is the 1-based current attempt)
                post({
                    type: 'progress',
                    attempts: startAttempt + Math.max(0, attempts - 1),
                    password
                });
            }
        }
    };

    const onSuccess = (password, attempts) => {
        finished = true;
        post({
            type: 'success',
            password,
            attempts: startAttempt + attempts
        });
    };

    const onFailure = (info = {}) => {
        finished = true;
        post({
            type: 'done',
            attempts: startAttempt + (info.attempts || 0)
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

    try {
        if (phase === 'dictionary') {
            await decryptor.dictionaryAttack(attackOptions);
        } else {
            await decryptor.bruteForceAttack(attackOptions);
        }
        if (!finished) {
            post({ type: 'done', attempts: startAttempt });
        }
    } catch (error) {
        if (!finished) {
            post({ type: 'error', message: error.message });
        }
    }
})();
