const fs = require('fs');
const os = require('os');
const path = require('path');

const utils = require('../src/utils');

function measure(name, iterations, fn) {
    const start = process.hrtime.bigint();
    for (let i = 0; i < iterations; i++) {
        fn(i);
    }
    const elapsedNs = Number(process.hrtime.bigint() - start);
    const seconds = elapsedNs / 1e9;
    const opsPerSec = iterations / seconds;
    console.log(`${name}: ${iterations} iterations in ${seconds.toFixed(3)}s -> ${Math.round(opsPerSec).toLocaleString()} ops/s`);
    return opsPerSec;
}

function runGeneratorBenchmark() {
    let count = 0;
    measure('generatePasswords', 200000, () => {
        for (const _pwd of utils.generatePasswords('abcdefghijklmnopqrstuvwxyz0123456789', 1, 6, 1, 0, 1)) {
            count++;
        }
    });
    if (count !== 200000) throw new Error('unexpected generator count');
}

function runZipBenchmark() {
    const fixture = path.join(__dirname, '..', 'files', 'test3.zip');
    if (!fs.existsSync(fixture)) {
        console.log('ZIP benchmark skipped: files/test3.zip not found');
        return;
    }
    const ZipDecrypt = require('../src/zip');
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'archive-decrypt-bench-'));
    try {
        const decryptor = new ZipDecrypt(fixture, { silent: true, progressDir: path.join(tempDir, 'progress') });
        decryptor.options = { ...decryptor.options, targetFileName: 'test.txt' };
        decryptor.initializeTargetFile();
        const target = decryptor.targetFile;
        const wrongPassword = 'wrong-password-xyz';

        const fastOps = measure('ZIP fast header check (wrong password)', 100000, () => {
            const result = decryptor.decryptFile(target, wrongPassword);
            if (result.status !== false) throw new Error('wrong password accepted');
        });

        const savedFastCheck = decryptor.fastCheck;
        decryptor.fastCheck = null;
        const slowIterations = 5000;
        const slowOps = measure('ZIP adm-zip full check (wrong password)', slowIterations, () => {
            const result = decryptor.decryptFile(target, wrongPassword);
            if (result.status !== false) throw new Error('wrong password accepted');
        });
        decryptor.fastCheck = savedFastCheck;

        if (slowOps > 0) {
            console.log(`ZIP fast-path speedup: ${(fastOps / slowOps).toFixed(1)}x`);
        }
    } finally {
        fs.rmSync(tempDir, { recursive: true, force: true });
    }
}

async function runAttackBenchmark() {
    const fixture = path.join(__dirname, '..', 'files', 'test3.zip');
    if (!fs.existsSync(fixture)) {
        console.log('End-to-end attack benchmark skipped: files/test3.zip not found');
        return;
    }
    const ZipDecrypt = require('../src/zip');
    const tempDir = fs.mkdtempSync(path.join(os.tmpdir(), 'archive-decrypt-bench-attack-'));
    try {
        const decryptor = new ZipDecrypt(fixture, { silent: true, progressDir: path.join(tempDir, 'progress') });
        const dictionary = Array.from({ length: 100000 }, (_, index) => `wrong-${index}`);
        const start = process.hrtime.bigint();
        const result = await decryptor.dictionaryAttack({
            dictionary,
            includeCommonPasswords: false,
            targetFileName: 'test.txt',
            saveProgress: false,
            loadProgress: false
        });
        const seconds = Number(process.hrtime.bigint() - start) / 1e9;
        const attemptsPerSec = dictionary.length / seconds;
        console.log(`ZIP end-to-end dictionary attack: ${dictionary.length} attempts in ${seconds.toFixed(3)}s -> ${Math.round(attemptsPerSec).toLocaleString()} attempts/s (result=${result})`);
    } finally {
        fs.rmSync(tempDir, { recursive: true, force: true });
    }
}

(async () => {
    runGeneratorBenchmark();
    runZipBenchmark();
    await runAttackBenchmark();
})();
