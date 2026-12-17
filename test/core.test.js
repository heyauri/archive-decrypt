const { test, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');

const ArchiveDecrypt = require('../src/ArchiveDecrypt');
const ArchiveDecryptWrapper = require('../index');
const utils = require('../src/utils');
const commonPasswords = require('../src/commonPasswords');

const tempDirs = [];

function makeTemp() {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'archive-decrypt-test-'));
    tempDirs.push(dir);
    const archivePath = path.join(dir, 'archive.zip');
    fs.writeFileSync(archivePath, 'dummy-archive');
    const progressDir = path.join(dir, 'progress');
    return { dir, archivePath, progressDir };
}

after(() => {
    for (const dir of tempDirs) {
        try {
            fs.rmSync(dir, { recursive: true, force: true });
        } catch (_) {
            // ignore cleanup errors
        }
    }
});

class FakeDecrypt extends ArchiveDecrypt {
    constructor(archivePath, behavior = {}, globalOptions = {}) {
        super(archivePath, { silent: true, ...globalOptions });
        this.behavior = behavior;
        this.tried = [];
        this.calls = [];
    }

    async initializeTargetFile() {
        if (this.behavior.initError) {
            throw new Error(this.behavior.initError);
        }
    }

    decryptFile(file, password) {
        this.tried.push(password);
        this.calls.push({ password, phase: this.decryptPhase });
        if (this.behavior.successPassword === password) {
            return { status: true, file, message: 'success' };
        }
        return { status: false, file, message: 'password_error' };
    }
}

test('charset preset expansion, deduplication and empty charset validation', async () => {
    const temp = makeTemp();
    const f1 = new FakeDecrypt(temp.archivePath, {}, { progressDir: temp.progressDir });
    await f1.bruteForceAttack({
        charset: 'numbers', minLength: 1, maxLength: 1, maxAttempts: 12,
        saveProgress: false, loadProgress: false
    });
    assert.deepEqual(f1.tried, ['0', '1', '2', '3', '4', '5', '6', '7', '8', '9']);

    const f2 = new FakeDecrypt(temp.archivePath, {}, { progressDir: temp.progressDir });
    await f2.bruteForceAttack({
        charset: 'aabb', minLength: 1, maxLength: 2, maxAttempts: 100,
        saveProgress: false, loadProgress: false
    });
    assert.deepEqual(f2.tried, ['a', 'b', 'aa', 'ab', 'ba', 'bb']);

    const f3 = new FakeDecrypt(temp.archivePath, {}, { progressDir: temp.progressDir });
    await assert.rejects(
        () => f3.bruteForceAttack({ charset: '', saveProgress: false, loadProgress: false }),
        /charset must be a non-empty string/
    );
});

test('generatePasswords supports direct seek and strided sharding', () => {
    const full = [...utils.generatePasswords('abc', 1, 3, Infinity, 0)];
    assert.equal(full.length, 3 + 9 + 27);

    for (const start of [0, 1, 5, 10, 39]) {
        assert.deepEqual(
            [...utils.generatePasswords('abc', 1, 3, 10, start, 1)],
            full.slice(start, start + 10)
        );
    }

    for (const stride of [2, 3, 4]) {
        for (let start = 0; start < 4; start++) {
            const expected = full
                .filter((_, index) => index >= start && (index - start) % stride === 0)
                .slice(0, 12);
            const actual = [...utils.generatePasswords('abc', 1, 3, 12, start, stride)];
            assert.deepEqual(actual, expected, `stride=${stride} start=${start}`);
        }
    }
});

test('hybrid reports failure once with cumulative attempts', async () => {
    const temp = makeTemp();
    const f = new FakeDecrypt(temp.archivePath, {}, { progressDir: temp.progressDir });
    let calls = 0;
    let info = null;
    const result = await f.hybridAttack({
        dictionary: ['a'], includeCommonPasswords: false,
        charset: 'numbers', minLength: 1, maxLength: 1,
        saveProgress: false, loadProgress: false,
        onFailure: (failureInfo) => {
            calls++;
            info = failureInfo;
        }
    });
    assert.equal(result, null);
    assert.equal(calls, 1);
    assert.equal(info.attempts, 11);
});

test('hybrid brute phase skips passwords already tried in dictionary phase', async () => {
    const temp = makeTemp();
    const f = new FakeDecrypt(temp.archivePath, {}, { progressDir: temp.progressDir });
    const result = await f.hybridAttack({
        dictionary: ['0', 'a'], includeCommonPasswords: false,
        charset: 'numbers', minLength: 1, maxLength: 1,
        saveProgress: false, loadProgress: false
    });
    assert.equal(result, null);
    const bruteTried = f.calls.filter(call => call.phase === 'bruteForce').map(call => call.password);
    assert.deepEqual(bruteTried, ['1', '2', '3', '4', '5', '6', '7', '8', '9']);
});

test('progress is cleared before success and failure callbacks', async () => {
    const temp = makeTemp();
    const f1 = new FakeDecrypt(temp.archivePath, { successPassword: 'b' }, { progressDir: temp.progressDir });
    let existsInSuccess = null;
    const res1 = await f1.dictionaryAttack({
        dictionary: ['a', 'b', 'c'], includeCommonPasswords: false,
        saveProgress: true, loadProgress: true, progressInterval: 1,
        onSuccess: () => {
            existsInSuccess = fs.existsSync(f1.progressManager.progressFile);
        }
    });
    assert.equal(res1, 'b');
    assert.equal(existsInSuccess, false);

    const f2 = new FakeDecrypt(temp.archivePath, {}, { progressDir: temp.progressDir });
    let existsInFailure = null;
    await f2.dictionaryAttack({
        dictionary: ['a', 'b'], includeCommonPasswords: false,
        saveProgress: true, loadProgress: true,
        onFailure: () => {
            existsInFailure = fs.existsSync(f2.progressManager.progressFile);
        }
    });
    assert.equal(existsInFailure, false);
});

test('interrupt saves completed attempts and resume retries in-flight password', async () => {
    const temp = makeTemp();
    const f1 = new FakeDecrypt(temp.archivePath, { successPassword: 'c' }, { progressDir: temp.progressDir });
    let thrown = false;
    try {
        await f1.dictionaryAttack({
            dictionary: ['a', 'b', 'c', 'd'], includeCommonPasswords: false,
            saveProgress: true, loadProgress: true,
            onAttempt: (password) => {
                if (password === 'b') {
                    f1.saveProgress();
                    throw new Error('simulated interrupt');
                }
            }
        });
    } catch (error) {
        thrown = error.message === 'simulated interrupt';
    }
    assert.equal(thrown, true);
    const saved = f1.progressManager.loadProgress();
    assert.equal(saved.data.attempts.dictionary, 1);

    const f2 = new FakeDecrypt(temp.archivePath, { successPassword: 'c' }, { progressDir: temp.progressDir });
    const result = await f2.dictionaryAttack({
        dictionary: ['a', 'b', 'c', 'd'], includeCommonPasswords: false,
        saveProgress: true, loadProgress: true
    });
    assert.equal(result, 'c');
    assert.deepEqual(f2.tried, ['b', 'c']);
});

test('AbortSignal cancels attack, saves progress and calls onAbort', async () => {
    const temp = makeTemp();
    const controller = new AbortController();
    const f = new FakeDecrypt(temp.archivePath, {}, { progressDir: temp.progressDir });
    let abortInfo = null;
    const result = await f.dictionaryAttack({
        dictionary: ['a', 'b', 'c', 'd'], includeCommonPasswords: false,
        saveProgress: true, loadProgress: true,
        signal: controller.signal,
        onAttempt: (password) => {
            if (password === 'b') controller.abort();
        },
        onAbort: (info) => {
            abortInfo = info;
        }
    });
    assert.equal(result, null);
    assert.ok(abortInfo);
    assert.equal(abortInfo.attempts, 1);
    assert.deepEqual(f.tried, ['a']);
    const saved = f.progressManager.loadProgress();
    assert.equal(saved.data.attempts.dictionary, 1);
});

test('option validation and no mutation of caller options', async () => {
    const temp = makeTemp();
    const make = () => new FakeDecrypt(temp.archivePath, {}, { progressDir: temp.progressDir });

    await assert.rejects(() => make().bruteForceAttack({ minLength: 0, saveProgress: false, loadProgress: false }), /minLength/);
    await assert.rejects(() => make().bruteForceAttack({ maxLength: 101, saveProgress: false, loadProgress: false }), /maxLength/);
    await assert.rejects(() => make().bruteForceAttack({ minLength: 5, maxLength: 3, saveProgress: false, loadProgress: false }), /minLength/);
    await assert.rejects(() => make().dictionaryAttack({ progressInterval: 0, saveProgress: false, loadProgress: false }), /progressInterval/);
    await assert.rejects(() => make().dictionaryAttack({ workers: 0, saveProgress: false, loadProgress: false }), /workers/);
    await assert.rejects(() => make().dictionaryAttack({ maxAttempts: 0, saveProgress: false, loadProgress: false }), /maxAttempts/);
    await assert.rejects(() => make().dictionaryAttack({ delay: -1, saveProgress: false, loadProgress: false }), /delay/);
    await assert.rejects(() => make().dictionaryAttack(null), /Options must be an object/);

    const options = { charset: 'numbers', minLength: 1, maxLength: 1, saveProgress: false, loadProgress: false };
    await make().bruteForceAttack(options);
    assert.deepEqual(options, { charset: 'numbers', minLength: 1, maxLength: 1, saveProgress: false, loadProgress: false });
});

test('instance reuse resets state and recomputes dictionary info', async () => {
    const temp = makeTemp();
    const f = new FakeDecrypt(temp.archivePath, {}, { progressDir: temp.progressDir });
    await f.dictionaryAttack({ dictionary: ['a'], includeCommonPasswords: false, saveProgress: false, loadProgress: false });
    const firstHash = f._internal.dictionaryInfo.hash;
    await f.dictionaryAttack({ dictionary: ['b', 'c'], includeCommonPasswords: false, saveProgress: false, loadProgress: false });
    assert.notEqual(f._internal.dictionaryInfo.hash, firstHash);
    assert.equal(f._internal.dictionaryInfo.length, 2);
});

test('target initialization error calls onFailure with info and keeps target-specific progress', async () => {
    const temp = makeTemp();
    const f = new FakeDecrypt(temp.archivePath, { initError: 'Target file missing.txt not found in archive' }, { progressDir: temp.progressDir });
    let info = null;
    const result = await f.dictionaryAttack({
        dictionary: ['a'], includeCommonPasswords: false,
        saveProgress: true, loadProgress: true,
        onFailure: (failureInfo) => {
            info = failureInfo;
        }
    });
    assert.equal(result, null);
    assert.equal(info.attempts, 0);
});

test('common passwords cache, partial nested options and sequential numbers', () => {
    const opts = {
        sequential: false, repeated: false, patterns: false, commonWords: false,
        birthdayOptions: { startYear: 2000, endYear: 2000 }
    };
    const s1 = commonPasswords.generateCommonPasswords(opts);
    const s2 = commonPasswords.generateCommonPasswords(opts);
    assert.ok(s1.has('01012000'));
    assert.notEqual(s1, s2);
    assert.deepEqual([...s1], [...s2]);

    const seq = commonPasswords.generateSequentialNumbers(9, 10);
    assert.ok(seq.has('123456789'));
    assert.ok(seq.has('1234567891'));
});

test('ZIP fast ZipCrypto check integration', { skip: !fs.existsSync(path.join(__dirname, '..', 'files', 'test3.zip')) }, async () => {
    const temp = makeTemp();
    const wrapper = new ArchiveDecryptWrapper(path.join(__dirname, '..', 'files', 'test3.zip'), {
        silent: true,
        progressDir: temp.progressDir
    });
    const result = await wrapper.dictionaryAttack({
        dictionary: ['0000', '1234'],
        includeCommonPasswords: false,
        saveProgress: false,
        loadProgress: false
    });
    assert.equal(result, '1234');
});

test('RAR integration', { skip: !fs.existsSync(path.join(__dirname, '..', 'files', 'test.rar')) }, async () => {
    const temp = makeTemp();
    const wrapper = new ArchiveDecryptWrapper(path.join(__dirname, '..', 'files', 'test.rar'), {
        silent: true,
        progressDir: temp.progressDir
    });
    const result = await wrapper.dictionaryAttack({
        dictionary: ['0000', '2345'],
        includeCommonPasswords: false,
        saveProgress: false,
        loadProgress: false
    });
    assert.equal(result, '2345');
});

test('parallel worker dictionary attack', { skip: !fs.existsSync(path.join(__dirname, '..', 'files', 'test3.zip')) }, async () => {
    const temp = makeTemp();
    const wrapper = new ArchiveDecryptWrapper(path.join(__dirname, '..', 'files', 'test3.zip'), {
        silent: true,
        progressDir: temp.progressDir
    });
    let successAttempts = null;
    const result = await wrapper.dictionaryAttack({
        dictionary: ['0000', '1234'],
        includeCommonPasswords: false,
        workers: 2,
        saveProgress: true,
        loadProgress: true,
        onSuccess: (password, attempts) => {
            successAttempts = attempts;
        }
    });
    assert.equal(result, '1234');
    assert.ok(successAttempts >= 1);
});

test('parallel worker brute-force attack', { skip: !fs.existsSync(path.join(__dirname, '..', 'files', 'test3.zip')) }, async () => {
    const temp = makeTemp();
    const wrapper = new ArchiveDecryptWrapper(path.join(__dirname, '..', 'files', 'test3.zip'), {
        silent: true,
        progressDir: temp.progressDir
    });
    const result = await wrapper.bruteForceAttack({
        charset: 'numbers',
        minLength: 1,
        maxLength: 4,
        workers: 2,
        saveProgress: false,
        loadProgress: false
    });
    assert.equal(result, '1234');
});

test('parallel worker hybrid attack', { skip: !fs.existsSync(path.join(__dirname, '..', 'files', 'test3.zip')) }, async () => {
    const temp = makeTemp();
    const wrapper = new ArchiveDecryptWrapper(path.join(__dirname, '..', 'files', 'test3.zip'), {
        silent: true,
        progressDir: temp.progressDir
    });
    const result = await wrapper.hybridAttack({
        dictionary: ['1234'],
        includeCommonPasswords: false,
        charset: 'numbers',
        minLength: 1,
        maxLength: 2,
        workers: 2,
        saveProgress: false,
        loadProgress: false
    });
    assert.equal(result, '1234');
});

test('parallel worker abort saves progress and resumes', { skip: !fs.existsSync(path.join(__dirname, '..', 'files', 'test3.zip')) }, async () => {
    const temp = makeTemp();
    const fixture = path.join(__dirname, '..', 'files', 'test3.zip');
    const controller = new AbortController();
    let abortInfo = null;

    const wrapper1 = new ArchiveDecryptWrapper(fixture, { silent: true, progressDir: temp.progressDir });
    const result1 = await wrapper1.dictionaryAttack({
        dictionary: ['a', 'b', 'c', 'd', '1234'],
        includeCommonPasswords: false,
        workers: 2,
        delay: 100,
        saveProgress: true,
        loadProgress: true,
        signal: controller.signal,
        onAttempt: () => {
            if (!controller.signal.aborted) controller.abort();
        },
        onAbort: (info) => {
            abortInfo = info;
        }
    });
    assert.equal(result1, null);
    assert.ok(abortInfo);
    assert.equal(fs.readdirSync(temp.progressDir).length, 1);

    const wrapper2 = new ArchiveDecryptWrapper(fixture, { silent: true, progressDir: temp.progressDir });
    const result2 = await wrapper2.dictionaryAttack({
        dictionary: ['a', 'b', 'c', 'd', '1234'],
        includeCommonPasswords: false,
        workers: 2,
        saveProgress: true,
        loadProgress: true
    });
    assert.equal(result2, '1234');
    assert.equal(fs.readdirSync(temp.progressDir).length, 0);
});
