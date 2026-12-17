const { test, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const crypto = require('crypto');
const zlib = require('zlib');

const ArchiveDecrypt = require('../src/ArchiveDecrypt');
const ArchiveDecryptWrapper = require('../index');
const ZipDecrypt = require('../src/zip');
const RarDecrypt = require('../src/rar');
const zipCrypto = require('adm-zip/methods/zipcrypto');
const utils = require('../src/utils');
const commonPasswords = require('../src/commonPasswords');
const ProgressManager = require('../src/progress');
const { buildSharedSkipSet, createSkipLookup } = require('../src/skipSet');

const TEST_CRC_TABLE = new Uint32Array(256);
for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) {
        c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
    }
    TEST_CRC_TABLE[n] = c >>> 0;
}

function testCrc32(buffer) {
    let crc = 0xffffffff;
    for (let i = 0; i < buffer.length; i++) {
        crc = TEST_CRC_TABLE[(crc ^ buffer[i]) & 0xff] ^ (crc >>> 8);
    }
    return (crc ^ 0xffffffff) >>> 0;
}

// Build a minimal multi-file ZipCrypto-encrypted ZIP archive for tests
function createEncryptedZip(files, password) {
    const localParts = [];
    const centralParts = [];
    const entries = [];
    let offset = 0;

    for (const file of files) {
        const data = Buffer.from(file.data);
        const nameBuf = Buffer.from(file.name, 'utf8');
        const crc = testCrc32(data);
        const encrypted = zipCrypto.encrypt(data, { crc }, password);

        const local = Buffer.alloc(30 + nameBuf.length);
        local.writeUInt32LE(0x04034b50, 0);
        local.writeUInt16LE(20, 4);
        local.writeUInt16LE(0x1, 6);
        local.writeUInt16LE(0, 8);
        local.writeUInt32LE(crc, 14);
        local.writeUInt32LE(encrypted.length, 18);
        local.writeUInt32LE(data.length, 22);
        local.writeUInt16LE(nameBuf.length, 26);
        nameBuf.copy(local, 30);

        entries.push({ nameBuf, crc, encryptedLength: encrypted.length, dataLength: data.length, offset });
        localParts.push(local, encrypted);
        offset += local.length + encrypted.length;
    }

    const centralOffset = offset;
    for (const entry of entries) {
        const central = Buffer.alloc(46 + entry.nameBuf.length);
        central.writeUInt32LE(0x02014b50, 0);
        central.writeUInt16LE(20, 4);
        central.writeUInt16LE(20, 6);
        central.writeUInt16LE(0x1, 8);
        central.writeUInt16LE(0, 10);
        central.writeUInt32LE(entry.crc, 16);
        central.writeUInt32LE(entry.encryptedLength, 20);
        central.writeUInt32LE(entry.dataLength, 24);
        central.writeUInt16LE(entry.nameBuf.length, 28);
        central.writeUInt32LE(entry.offset, 42);
        entry.nameBuf.copy(central, 46);
        centralParts.push(central);
        offset += central.length;
    }

    const eocd = Buffer.alloc(22);
    eocd.writeUInt32LE(0x06054b50, 0);
    eocd.writeUInt16LE(entries.length, 8);
    eocd.writeUInt16LE(entries.length, 10);
    eocd.writeUInt32LE(offset - centralOffset, 12);
    eocd.writeUInt32LE(centralOffset, 16);

    return Buffer.concat([...localParts, ...centralParts, eocd]);
}

function aesCtrCryptTest(key, input) {
    const output = Buffer.allocUnsafe(input.length);
    const cipher = crypto.createCipheriv(`aes-${key.length * 8}-ecb`, key, null);
    cipher.setAutoPadding(false);
    const counter = Buffer.alloc(16);
    counter[0] = 1;
    let offset = 0;
    while (offset < input.length) {
        const blocks = Math.min(256, Math.ceil((input.length - offset) / 16));
        const counters = Buffer.allocUnsafe(blocks * 16);
        for (let block = 0; block < blocks; block++) {
            counter.copy(counters, block * 16);
            for (let i = 0; i < 16; i++) {
                counter[i] = (counter[i] + 1) & 0xff;
                if (counter[i] !== 0) break;
            }
        }
        const keystream = cipher.update(counters);
        const bytes = Math.min(input.length - offset, blocks * 16);
        for (let i = 0; i < bytes; i++) {
            output[offset + i] = input[offset + i] ^ keystream[i];
        }
        offset += bytes;
    }
    cipher.final();
    return output;
}

// Build a minimal WinZip AES (AE-1 / AE-2) encrypted ZIP archive for tests
function createAesEncryptedZip(files, password, { strength = 3, version = 2, method = 8 } = {}) {
    const saltLength = strength === 1 ? 8 : (strength === 2 ? 12 : 16);
    const keyLength = saltLength * 2;
    const localParts = [];
    const centralParts = [];
    const entries = [];
    let offset = 0;

    for (const file of files) {
        const data = Buffer.from(file.data);
        const nameBuf = Buffer.from(file.name, 'utf8');
        const compressed = method === 0 ? data : zlib.deflateRawSync(data);
        const salt = crypto.randomBytes(saltLength);
        const derived = crypto.pbkdf2Sync(Buffer.from(password, 'utf8'), salt, 1000, 2 * keyLength + 2, 'sha1');
        const encryptionKey = derived.subarray(0, keyLength);
        const authKey = derived.subarray(keyLength, 2 * keyLength);
        const verifier = derived.subarray(2 * keyLength, 2 * keyLength + 2);
        const ciphertext = aesCtrCryptTest(encryptionKey, compressed);
        const authCode = crypto.createHmac('sha1', authKey).update(ciphertext).digest().subarray(0, 10);
        const payload = Buffer.concat([salt, verifier, ciphertext, authCode]);
        const crcField = version === 2 ? 0 : testCrc32(data);

        const aesExtraData = Buffer.alloc(7);
        aesExtraData.writeUInt16LE(version, 0);
        aesExtraData.write('AE', 2, 'ascii');
        aesExtraData.writeUInt8(strength, 4);
        aesExtraData.writeUInt16LE(method, 5);
        const extra = Buffer.alloc(4 + aesExtraData.length);
        extra.writeUInt16LE(0x9901, 0);
        extra.writeUInt16LE(aesExtraData.length, 2);
        aesExtraData.copy(extra, 4);

        const flags = 0x41; // encrypted + strong encryption
        const local = Buffer.alloc(30 + nameBuf.length + extra.length);
        local.writeUInt32LE(0x04034b50, 0);
        local.writeUInt16LE(51, 4);
        local.writeUInt16LE(flags, 6);
        local.writeUInt16LE(99, 8);
        local.writeUInt32LE(crcField, 14);
        local.writeUInt32LE(payload.length, 18);
        local.writeUInt32LE(data.length, 22);
        local.writeUInt16LE(nameBuf.length, 26);
        local.writeUInt16LE(extra.length, 28);
        nameBuf.copy(local, 30);
        extra.copy(local, 30 + nameBuf.length);

        entries.push({
            nameBuf,
            extra,
            flags,
            crcField,
            encryptedLength: payload.length,
            dataLength: data.length,
            offset
        });
        localParts.push(local, payload);
        offset += local.length + payload.length;
    }

    const centralOffset = offset;
    for (const entry of entries) {
        const central = Buffer.alloc(46 + entry.nameBuf.length + entry.extra.length);
        central.writeUInt32LE(0x02014b50, 0);
        central.writeUInt16LE(51, 4);
        central.writeUInt16LE(51, 6);
        central.writeUInt16LE(entry.flags, 8);
        central.writeUInt16LE(99, 10);
        central.writeUInt32LE(entry.crcField, 16);
        central.writeUInt32LE(entry.encryptedLength, 20);
        central.writeUInt32LE(entry.dataLength, 24);
        central.writeUInt16LE(entry.nameBuf.length, 28);
        central.writeUInt16LE(entry.extra.length, 30);
        central.writeUInt32LE(entry.offset, 42);
        entry.nameBuf.copy(central, 46);
        entry.extra.copy(central, 46 + entry.nameBuf.length);
        centralParts.push(central);
        offset += central.length;
    }

    const eocd = Buffer.alloc(22);
    eocd.writeUInt32LE(0x06054b50, 0);
    eocd.writeUInt16LE(entries.length, 8);
    eocd.writeUInt16LE(entries.length, 10);
    eocd.writeUInt32LE(offset - centralOffset, 12);
    eocd.writeUInt32LE(centralOffset, 16);

    return Buffer.concat([...localParts, ...centralParts, eocd]);
}

const tempDirs = [];

function makeTemp() {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'archive-decrypt-test-'));
    tempDirs.push(dir);
    const archivePath = path.join(dir, 'archive.zip');
    fs.writeFileSync(archivePath, 'dummy-archive');
    const progressDir = path.join(dir, 'progress');
    return { dir, archivePath, progressDir };
}

function fixturePath(name) {
    const local = path.join(__dirname, '..', 'files', name);
    if (fs.existsSync(local)) return local;
    return path.join(__dirname, 'fixtures', name);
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

test('ZIP fast ZipCrypto check integration', { skip: !fs.existsSync(fixturePath('test3.zip')) }, async () => {
    const temp = makeTemp();
    const wrapper = new ArchiveDecryptWrapper(fixturePath('test3.zip'), {
        silent: true,
        progressDir: temp.progressDir
    });
    const result = await wrapper.dictionaryAttack({
        dictionary: ['0000', '1234'],
        includeCommonPasswords: false,
        targetFileName: 'test.txt',
        saveProgress: false,
        loadProgress: false
    });
    assert.equal(result, '1234');
});

test('ZIP AES real fixture entry (AE-2) verification', { skip: !fs.existsSync(fixturePath('test3.zip')) }, async () => {
    const temp = makeTemp();
    const wrapper = new ArchiveDecryptWrapper(fixturePath('test3.zip'), {
        silent: true,
        progressDir: temp.progressDir
    });
    const result = await wrapper.dictionaryAttack({
        dictionary: ['0000', '1234', '3456'],
        includeCommonPasswords: false,
        targetFileName: '2.txt',
        saveProgress: false,
        loadProgress: false
    });
    assert.equal(result, '3456');
});

test('RAR integration', { skip: !fs.existsSync(fixturePath('test.rar')) }, async () => {
    const temp = makeTemp();
    const wrapper = new ArchiveDecryptWrapper(fixturePath('test.rar'), {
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

test('parallel worker dictionary attack', { skip: !fs.existsSync(fixturePath('test3.zip')) }, async () => {
    const temp = makeTemp();
    const wrapper = new ArchiveDecryptWrapper(fixturePath('test3.zip'), {
        silent: true,
        progressDir: temp.progressDir
    });
    let successAttempts = null;
    const result = await wrapper.dictionaryAttack({
        dictionary: ['0000', '1234'],
        includeCommonPasswords: false,
        targetFileName: 'test.txt',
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

test('parallel worker brute-force attack', { skip: !fs.existsSync(fixturePath('test3.zip')) }, async () => {
    const temp = makeTemp();
    const wrapper = new ArchiveDecryptWrapper(fixturePath('test3.zip'), {
        silent: true,
        progressDir: temp.progressDir
    });
    const result = await wrapper.bruteForceAttack({
        charset: 'numbers',
        minLength: 1,
        maxLength: 4,
        targetFileName: 'test.txt',
        workers: 2,
        saveProgress: false,
        loadProgress: false
    });
    assert.equal(result, '1234');
});

test('parallel worker hybrid attack', { skip: !fs.existsSync(fixturePath('test3.zip')) }, async () => {
    const temp = makeTemp();
    const wrapper = new ArchiveDecryptWrapper(fixturePath('test3.zip'), {
        silent: true,
        progressDir: temp.progressDir
    });
    const result = await wrapper.hybridAttack({
        dictionary: ['1234'],
        includeCommonPasswords: false,
        charset: 'numbers',
        minLength: 1,
        maxLength: 2,
        targetFileName: 'test.txt',
        workers: 2,
        saveProgress: false,
        loadProgress: false
    });
    assert.equal(result, '1234');
});

test('parallel worker abort saves progress and resumes', { skip: !fs.existsSync(fixturePath('test3.zip')) }, async () => {
    const temp = makeTemp();
    const fixture = fixturePath('test3.zip');
    const controller = new AbortController();
    let abortInfo = null;

    const wrapper1 = new ArchiveDecryptWrapper(fixture, { silent: true, progressDir: temp.progressDir });
    const result1 = await wrapper1.dictionaryAttack({
        dictionary: ['a', 'b', 'c', 'd', '1234'],
        includeCommonPasswords: false,
        targetFileName: 'test.txt',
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
        targetFileName: 'test.txt',
        workers: 2,
        saveProgress: true,
        loadProgress: true
    });
    assert.equal(result2, '1234');
    assert.equal(fs.readdirSync(temp.progressDir).length, 0);
});

test('parallel worker ZIP AES dictionary attack', { skip: !fs.existsSync(fixturePath('test3.zip')) }, async () => {
    const temp = makeTemp();
    const wrapper = new ArchiveDecryptWrapper(fixturePath('test3.zip'), {
        silent: true,
        progressDir: temp.progressDir
    });
    const result = await wrapper.dictionaryAttack({
        dictionary: ['0000', '3456'],
        includeCommonPasswords: false,
        targetFileName: '2.txt',
        workers: 2,
        saveProgress: false,
        loadProgress: false
    });
    assert.equal(result, '3456');
});

test('parallel worker RAR dictionary attack', { skip: !fs.existsSync(fixturePath('test.rar')) }, async () => {
    const temp = makeTemp();
    const wrapper = new ArchiveDecryptWrapper(fixturePath('test.rar'), {
        silent: true,
        progressDir: temp.progressDir
    });
    const result = await wrapper.dictionaryAttack({
        dictionary: ['0000', '2345'],
        includeCommonPasswords: false,
        workers: 2,
        saveProgress: false,
        loadProgress: false
    });
    assert.equal(result, '2345');
});

test('ZIP false positive header match is rejected by full verification', { skip: !fs.existsSync(fixturePath('test3.zip')) }, () => {
    const temp = makeTemp();
    const decryptor = new ZipDecrypt(fixturePath('test3.zip'), {
        silent: true,
        progressDir: temp.progressDir
    });
    decryptor.options = { ...decryptor.options, targetFileName: 'test.txt' };
    decryptor.initializeTargetFile();

    let candidate = null;
    for (let i = 0; i < 5000; i++) {
        const password = `fp-${i}`;
        if (decryptor._checkHeaderPassword(decryptor.fastCheck, password)) {
            candidate = password;
            break;
        }
    }
    assert.ok(candidate, 'expected to find a wrong password passing the header check');
    const result = decryptor.decryptFile(decryptor.targetFile, candidate);
    assert.equal(result.status, false);
    assert.equal(result.message, 'password_error');
});

test('multi-file ZIP header cross-check and full verify', async () => {
    const temp = makeTemp();
    const zipPath = path.join(temp.dir, 'multi.zip');
    const zipBuffer = createEncryptedZip([
        { name: 'a.txt', data: Buffer.from('hello world 123456') },
        { name: 'b.txt', data: Buffer.from('second file content here') }
    ], 'secret');
    fs.writeFileSync(zipPath, zipBuffer);

    const decryptor = new ZipDecrypt(zipPath, { silent: true, progressDir: temp.progressDir });
    decryptor.initializeTargetFile();
    assert.ok(decryptor.fastCheck);
    assert.ok(decryptor.secondaryChecks.length >= 1);

    let falsePositive = null;
    for (let i = 0; i < 5000; i++) {
        const password = `cand-${i}`;
        if (decryptor._checkHeaderPassword(decryptor.fastCheck, password)) {
            falsePositive = password;
            break;
        }
    }
    assert.ok(falsePositive, 'expected a primary header false positive');
    assert.equal(decryptor.decryptFile(decryptor.targetFile, falsePositive).status, false);

    const wrapper = new ArchiveDecryptWrapper(zipPath, { silent: true, progressDir: temp.progressDir });
    const result = await wrapper.dictionaryAttack({
        dictionary: ['wrong', 'secret'],
        includeCommonPasswords: false,
        saveProgress: false,
        loadProgress: false
    });
    assert.equal(result, 'secret');
});

test('concurrent attacks on the same instance are rejected', async () => {
    const temp = makeTemp();
    const controller = new AbortController();
    const decryptor = new FakeDecrypt(temp.archivePath, {}, { progressDir: temp.progressDir });
    const first = decryptor.dictionaryAttack({
        dictionary: ['a', 'b', 'c'],
        includeCommonPasswords: false,
        delay: 50,
        saveProgress: false,
        loadProgress: false,
        signal: controller.signal
    });
    await assert.rejects(
        () => decryptor.dictionaryAttack({ dictionary: ['x'], includeCommonPasswords: false, saveProgress: false, loadProgress: false }),
        /already running/
    );
    controller.abort();
    assert.equal(await first, null);

    const fixture = fixturePath('test3.zip');
    if (fs.existsSync(fixture)) {
        const wrapper = new ArchiveDecryptWrapper(fixture, { silent: true, progressDir: temp.progressDir });
        const wrapperController = new AbortController();
        const wrapperFirst = wrapper.dictionaryAttack({
            dictionary: ['a', '1234'],
            includeCommonPasswords: false,
            delay: 50,
            saveProgress: false,
            loadProgress: false,
            signal: wrapperController.signal
        });
        await assert.rejects(
            () => wrapper.dictionaryAttack({ dictionary: ['x'], includeCommonPasswords: false, saveProgress: false, loadProgress: false }),
            /already running/
        );
        wrapperController.abort();
        assert.equal(await wrapperFirst, null);
    }
});

test('AbortSignal interrupts delay sleep promptly', async () => {
    const temp = makeTemp();
    const controller = new AbortController();
    const decryptor = new FakeDecrypt(temp.archivePath, {}, { progressDir: temp.progressDir });
    const start = Date.now();
    const result = await decryptor.dictionaryAttack({
        dictionary: ['a', 'b', 'c'],
        includeCommonPasswords: false,
        delay: 5000,
        saveProgress: false,
        loadProgress: false,
        signal: controller.signal,
        onAttempt: (password, attempts) => {
            if (attempts === 1) setTimeout(() => controller.abort(), 20);
        }
    });
    const elapsed = Date.now() - start;
    assert.equal(result, null);
    assert.ok(elapsed < 1000, `expected prompt abort, took ${elapsed}ms`);
});

test('onProgress is invoked as a throttled progress callback', async () => {
    const temp = makeTemp();
    const decryptor = new FakeDecrypt(temp.archivePath, {}, { progressDir: temp.progressDir });
    let attemptCalls = 0;
    let progressCalls = 0;
    const result = await decryptor.dictionaryAttack({
        dictionary: ['a', 'b', 'c'],
        includeCommonPasswords: false,
        delay: 60,
        saveProgress: false,
        loadProgress: false,
        onAttempt: () => { attemptCalls++; },
        onProgress: () => { progressCalls++; }
    });
    assert.equal(result, null);
    assert.equal(attemptCalls, 3);
    assert.ok(progressCalls >= 1);
});

test('ZIP AES AE-2 (256-bit, deflated) decryption and verification', async () => {
    const temp = makeTemp();
    const zipPath = path.join(temp.dir, 'aes-ae2.zip');
    const content = Buffer.from('winzip aes ae-2 test content '.repeat(40));
    fs.writeFileSync(zipPath, createAesEncryptedZip([{ name: 'secret.txt', data: content }], 'aes-pass', {
        strength: 3, version: 2, method: 8
    }));

    const decryptor = new ZipDecrypt(zipPath, { silent: true, progressDir: temp.progressDir });
    decryptor.initializeTargetFile();
    assert.equal(decryptor.fastCheck.kind, 'aes');
    assert.equal(decryptor.decryptFile(decryptor.targetFile, 'wrong').status, false);
    assert.equal(decryptor.decryptFile(decryptor.targetFile, 'aes-pass').status, true);

    const wrapper = new ArchiveDecryptWrapper(zipPath, { silent: true, progressDir: temp.progressDir });
    const result = await wrapper.dictionaryAttack({
        dictionary: ['wrong', 'aes-pass'],
        includeCommonPasswords: false,
        saveProgress: false,
        loadProgress: false
    });
    assert.equal(result, 'aes-pass');
});

test('ZIP AES AE-1 (128-bit, stored) decryption and verification', async () => {
    const temp = makeTemp();
    const zipPath = path.join(temp.dir, 'aes-ae1.zip');
    const content = Buffer.from('winzip aes ae-1 stored content');
    fs.writeFileSync(zipPath, createAesEncryptedZip([{ name: 'stored.txt', data: content }], 'legacy-pass', {
        strength: 1, version: 1, method: 0
    }));

    const decryptor = new ZipDecrypt(zipPath, { silent: true, progressDir: temp.progressDir });
    decryptor.initializeTargetFile();
    assert.equal(decryptor.fastCheck.kind, 'aes');
    assert.equal(decryptor.decryptFile(decryptor.targetFile, 'wrong').status, false);
    assert.equal(decryptor.decryptFile(decryptor.targetFile, 'legacy-pass').status, true);
});

test('shared skip set exact lookup', () => {
    const shared = buildSharedSkipSet(['a', '1234', '密码', 'ab']);
    const lookup = createSkipLookup(shared);
    assert.equal(lookup('a'), true);
    assert.equal(lookup('1234'), true);
    assert.equal(lookup('密码'), true);
    assert.equal(lookup('ab'), true);
    assert.equal(lookup('abc'), false);
    assert.equal(lookup('12'), false);
    assert.equal(lookup('密码x'), false);
    assert.equal(lookup(''), false);
    assert.equal(createSkipLookup(null), null);
});

test('ZIP AES AE-2 192-bit with Unicode password', async () => {
    const temp = makeTemp();
    const zipPath = path.join(temp.dir, 'aes-192.zip');
    const password = '密码🔑abc';
    fs.writeFileSync(zipPath, createAesEncryptedZip(
        [{ name: 'unicode.txt', data: Buffer.from('unicode aes content '.repeat(20)) }],
        password,
        { strength: 2, version: 2, method: 8 }
    ));

    const decryptor = new ZipDecrypt(zipPath, { silent: true, progressDir: temp.progressDir });
    decryptor.initializeTargetFile();
    assert.equal(decryptor.fastCheck.kind, 'aes');
    assert.equal(decryptor.decryptFile(decryptor.targetFile, 'wrong').status, false);
    assert.equal(decryptor.decryptFile(decryptor.targetFile, password).status, true);
});

test('ZIP auto target prefers ZipCrypto over AES in mixed archives', { skip: !fs.existsSync(fixturePath('test3.zip')) }, () => {
    const temp = makeTemp();
    const decryptor = new ZipDecrypt(fixturePath('test3.zip'), {
        silent: true,
        progressDir: temp.progressDir
    });
    decryptor.initializeTargetFile();
    assert.equal(decryptor.targetFile.entryName, 'test.txt');
    assert.equal(decryptor.fastCheck.kind, 'zipcrypto');
});

test('ProgressManager cleans stale temporary progress files', () => {
    const temp = makeTemp();
    const manager = new ProgressManager(temp.archivePath, temp.progressDir, { warn() {} });
    fs.mkdirSync(temp.progressDir, { recursive: true });
    const staleFile = `${manager.progressFile}.tmp-123-stale`;
    const freshFile = `${manager.progressFile}.tmp-456-fresh`;
    fs.writeFileSync(staleFile, 'stale');
    fs.writeFileSync(freshFile, 'fresh');
    const oldTime = new Date(Date.now() - 120000);
    fs.utimesSync(staleFile, oldTime, oldTime);

    new ProgressManager(temp.archivePath, temp.progressDir, { warn() {} });
    assert.equal(fs.existsSync(staleFile), false);
    assert.equal(fs.existsSync(freshFile), true);
});

test('header-encrypted RAR reports fatal error when target file is missing', async () => {
    const temp = makeTemp();
    const rarPath = path.join(temp.dir, 'header-encrypted-target.rar');
    fs.writeFileSync(rarPath, 'dummy-rar');

    const extractor = {
        _password: '',
        getFileList() {
            if (this._password !== 'secret') {
                const error = new Error('Wrong password is specified');
                error.reason = this._password ? 'ERAR_BAD_PASSWORD' : 'ERAR_MISSING_PASSWORD';
                throw error;
            }
            function* headers() {
                yield {
                    name: 'secret.txt',
                    flags: { encrypted: true, solid: false, directory: false },
                    packSize: 10,
                    unpSize: 20
                };
            }
            return {
                arcHeader: { flags: { headerEncrypted: true } },
                fileHeaders: headers()
            };
        },
        extract() {
            throw new Error('extract pre-check unavailable');
        }
    };

    const decryptor = new RarDecrypt(rarPath, { silent: true, progressDir: temp.progressDir });
    decryptor.rarExtractor = extractor;
    await decryptor.initializeTargetFile();
    assert.equal(decryptor.headerEncrypted, true);

    let failureInfo = null;
    const result = await decryptor.dictionaryAttack({
        dictionary: ['secret'],
        includeCommonPasswords: false,
        targetFileName: 'missing.txt',
        saveProgress: false,
        loadProgress: false,
        onFailure: (info) => { failureInfo = info; }
    });
    assert.equal(result, null);
    assert.ok(failureInfo);
    assert.equal(failureInfo.attempts, 0);
});

test('parallel worker hybrid attack with skip lookup', async () => {
    const temp = makeTemp();
    const zipPath = path.join(temp.dir, 'hybrid-skip.zip');
    fs.writeFileSync(zipPath, createEncryptedZip([{ name: 'p.txt', data: Buffer.from('password 5') }], '5'));

    const wrapper = new ArchiveDecryptWrapper(zipPath, { silent: true, progressDir: temp.progressDir });
    const result = await wrapper.hybridAttack({
        dictionary: ['0'],
        includeCommonPasswords: false,
        charset: 'numbers',
        minLength: 1,
        maxLength: 1,
        workers: 2,
        saveProgress: false,
        loadProgress: false
    });
    assert.equal(result, '5');
});

test('header-encrypted RAR verifies passwords via encrypted headers', async () => {
    const temp = makeTemp();
    const rarPath = path.join(temp.dir, 'header-encrypted.rar');
    fs.writeFileSync(rarPath, 'dummy-rar');

    class FakeHeaderEncryptedExtractor {
        constructor() {
            this._password = '';
            this.listCalls = 0;
        }
        getFileList() {
            this.listCalls++;
            if (this._password !== 'secret') {
                const error = new Error('Wrong password is specified');
                error.reason = this._password ? 'ERAR_BAD_PASSWORD' : 'ERAR_MISSING_PASSWORD';
                throw error;
            }
            function* headers() {
                yield {
                    name: 'secret.txt',
                    flags: { encrypted: true, solid: false, directory: false },
                    packSize: 10,
                    unpSize: 20
                };
            }
            return {
                arcHeader: { flags: { headerEncrypted: true } },
                fileHeaders: headers()
            };
        }
        extract() {
            throw new Error('extract should not be called for header-encrypted archives');
        }
    }

    const decryptor = new RarDecrypt(rarPath, { silent: true, progressDir: temp.progressDir });
    decryptor.rarExtractor = new FakeHeaderEncryptedExtractor();
    await decryptor.initializeTargetFile();
    assert.equal(decryptor.headerEncrypted, true);
    assert.equal(decryptor.decryptFile(null, 'wrong').status, false);
    assert.equal(decryptor.decryptFile(null, 'wrong').message, 'password_error');
    assert.equal(decryptor.decryptFile(null, 'secret').status, true);

    const result = await decryptor.dictionaryAttack({
        dictionary: ['wrong', 'secret'],
        includeCommonPasswords: false,
        saveProgress: false,
        loadProgress: false
    });
    assert.equal(result, 'secret');
});
