const fs = require('fs');
const zlib = require('zlib');
const crypto = require('crypto');
const AdmZip = require('adm-zip');
const ArchiveDecrypt = require('./ArchiveDecrypt');

const AES_METHOD = 99;
const STORED_METHOD = 0;
const DEFLATED_METHOD = 8;
const LOCAL_HEADER_SIGNATURE = 0x04034b50;
const AES_EXTRA_ID = 0x9901;
const hasNativeCrc32 = typeof zlib.crc32 === 'function';

// CRC32 lookup table used by ZipCrypto key derivation and fallback CRC calculation
const CRC_TABLE = new Uint32Array(256);
for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) {
        c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
    }
    CRC_TABLE[n] = c >>> 0;
}

function computeCrc32(buffer) {
    if (hasNativeCrc32) {
        return zlib.crc32(buffer) >>> 0;
    }
    let crc = 0xffffffff;
    for (let i = 0; i < buffer.length; i++) {
        crc = CRC_TABLE[(crc ^ buffer[i]) & 0xff] ^ (crc >>> 8);
    }
    return (crc ^ 0xffffffff) >>> 0;
}

function resolveArchiveBuffer(archiveBuffer) {
    if (!archiveBuffer) return null;
    if (Buffer.isBuffer(archiveBuffer)) return archiveBuffer;
    if (archiveBuffer instanceof ArrayBuffer
        || (typeof SharedArrayBuffer !== 'undefined' && archiveBuffer instanceof SharedArrayBuffer)) {
        return Buffer.from(archiveBuffer);
    }
    if (ArrayBuffer.isView(archiveBuffer)) {
        return Buffer.from(archiveBuffer.buffer, archiveBuffer.byteOffset, archiveBuffer.byteLength);
    }
    return null;
}

function findExtraField(extraBuffer, targetId) {
    if (!extraBuffer || typeof extraBuffer.length !== 'number') return null;
    let offset = 0;
    while (offset + 4 <= extraBuffer.length) {
        const id = extraBuffer.readUInt16LE(offset);
        const size = extraBuffer.readUInt16LE(offset + 2);
        offset += 4;
        if (offset + size > extraBuffer.length) break;
        if (id === targetId) {
            return extraBuffer.slice(offset, offset + size);
        }
        offset += size;
    }
    return null;
}

/**
 * WinZip AES uses AES-CTR with a 128-bit little-endian counter starting at 1.
 * Node's built-in CTR mode increments the counter in big-endian order, so we
 * generate the keystream via AES-ECB blocks instead.
 */
function aesCtrCrypt(key, input) {
    const output = Buffer.allocUnsafe(input.length);
    const cipher = crypto.createCipheriv(`aes-${key.length * 8}-ecb`, key, null);
    cipher.setAutoPadding(false);

    const counter = Buffer.alloc(16);
    counter[0] = 1;
    const batchBlocks = 256;
    const counterBatch = Buffer.allocUnsafe(batchBlocks * 16);

    let offset = 0;
    while (offset < input.length) {
        const remaining = input.length - offset;
        const blocks = Math.min(batchBlocks, Math.ceil(remaining / 16));
        for (let block = 0; block < blocks; block++) {
            counter.copy(counterBatch, block * 16);
            for (let i = 0; i < 16; i++) {
                counter[i] = (counter[i] + 1) & 0xff;
                if (counter[i] !== 0) break;
            }
        }
        const keystream = cipher.update(counterBatch.subarray(0, blocks * 16));
        const bytes = Math.min(remaining, blocks * 16);
        for (let i = 0; i < bytes; i++) {
            output[offset + i] = input[offset + i] ^ keystream[i];
        }
        offset += bytes;
    }
    cipher.final();
    return output;
}

class ZipDecrypt extends ArchiveDecrypt {
    constructor(zipPath, globalOptions = {}) {
        super(zipPath, globalOptions);
        const providedBuffer = resolveArchiveBuffer(globalOptions && globalOptions.archiveBuffer);
        this.zipBuffer = providedBuffer || fs.readFileSync(zipPath);
        this.zip = new AdmZip(this.zipBuffer);
        this.entries = this.zip.getEntries();
        this.fastCheck = null;
        this.secondaryChecks = [];
        this._passwordErrorResult = null;
        this._successResult = null;
        this.isSyncDecryptor = true;
    }

    _readLocalHeaderInfo(entry) {
        try {
            const buffer = this.zipBuffer;
            const header = entry.header;
            const offset = header.offset;
            if (offset < 0 || offset + 30 > buffer.length) return null;
            if (buffer.readUInt32LE(offset) !== LOCAL_HEADER_SIGNATURE) return null;
            const fileNameLength = buffer.readUInt16LE(offset + 26);
            const extraLength = buffer.readUInt16LE(offset + 28);
            const nameEnd = offset + 30 + fileNameLength;
            const extraEnd = nameEnd + extraLength;
            if (extraEnd > buffer.length) return null;
            const compressedSize = header.compressedSize;
            if (extraEnd + compressedSize > buffer.length) return null;
            return {
                header,
                offset,
                dataOffset: extraEnd,
                compressedSize,
                localExtra: buffer.slice(nameEnd, extraEnd)
            };
        } catch (_) {
            return null;
        }
    }

    _parseAesExtra(entry, localInfo = null) {
        const info = localInfo || this._readLocalHeaderInfo(entry);
        if (!info) return null;
        let extra = findExtraField(info.localExtra, AES_EXTRA_ID);
        if (!extra && entry.extra && typeof entry.extra.length === 'number') {
            extra = findExtraField(entry.extra, AES_EXTRA_ID);
        }
        if (!extra || extra.length < 7) return null;
        return {
            version: extra.readUInt16LE(0),
            vendor: extra.slice(2, 4).toString('ascii'),
            strength: extra.readUInt8(4),
            method: extra.readUInt16LE(5)
        };
    }

    _getAesInfo(entry) {
        const aesInfo = this._parseAesExtra(entry);
        if (!aesInfo) return null;
        if (aesInfo.vendor !== 'AE') return null;
        if (aesInfo.version !== 1 && aesInfo.version !== 2) return null;
        if (aesInfo.strength !== 1 && aesInfo.strength !== 2 && aesInfo.strength !== 3) return null;
        if (aesInfo.method !== STORED_METHOD && aesInfo.method !== DEFLATED_METHOD) return null;
        return aesInfo;
    }

    _assertSupportedMethod(entry) {
        const method = entry.header.method;
        if (method === AES_METHOD) {
            const aesInfo = this._getAesInfo(entry);
            if (!aesInfo) {
                throw new Error('Unsupported or malformed ZIP AES encryption metadata');
            }
            return;
        }
        if (method !== STORED_METHOD && method !== DEFLATED_METHOD) {
            throw new Error(`Unsupported ZIP compression method: ${method}`);
        }
    }

    _buildZipCryptoCheck(entry) {
        try {
            const header = entry.header;
            if (!header.encrypted) return null;
            const localInfo = this._readLocalHeaderInfo(entry);
            if (!localInfo) return null;
            const { dataOffset, compressedSize } = localInfo;
            if (compressedSize < 12) return null;
            const buffer = this.zipBuffer;
            return {
                kind: 'zipcrypto',
                headerBytes: buffer.slice(dataOffset, dataOffset + 12),
                payloadOffset: dataOffset + 12,
                payloadLength: compressedSize - 12,
                uncompressedSize: header.size,
                method: header.method,
                crc: header.crc >>> 0,
                verifyByte: (header.flags & 0x8) === 0x8 ? header.timeHighByte : (header.crc >>> 24)
            };
        } catch (_) {
            return null;
        }
    }

    _buildEntryCheck(entry) {
        const method = entry.header.method;
        if (method === AES_METHOD) {
            const aesInfo = this._getAesInfo(entry);
            if (!aesInfo) return null;
            const localInfo = this._readLocalHeaderInfo(entry);
            if (!localInfo) return null;
            const { dataOffset, compressedSize } = localInfo;
            const saltLength = aesInfo.strength === 1 ? 8 : (aesInfo.strength === 2 ? 12 : 16);
            const keyLength = saltLength * 2;
            if (compressedSize < saltLength + 2 + 10) return null;
            const buffer = this.zipBuffer;
            const cipherOffset = dataOffset + saltLength + 2;
            return {
                kind: 'aes',
                aesVersion: aesInfo.version,
                strength: aesInfo.strength,
                actualMethod: aesInfo.method,
                saltLength,
                keyLength,
                salt: buffer.slice(dataOffset, dataOffset + saltLength),
                verifier: buffer.slice(dataOffset + saltLength, dataOffset + saltLength + 2),
                cipherOffset,
                cipherLength: compressedSize - saltLength - 2 - 10,
                authCode: buffer.slice(dataOffset + compressedSize - 10, dataOffset + compressedSize),
                uncompressedSize: entry.header.size,
                crc: entry.header.crc >>> 0
            };
        }
        return this._buildZipCryptoCheck(entry);
    }

    _prepareFastCheck(entry) {
        this.fastCheck = null;
        this.secondaryChecks = [];
        this._passwordErrorResult = null;
        this._successResult = null;

        const check = this._buildEntryCheck(entry);
        if (!check) return;

        this.fastCheck = check;
        this._passwordErrorResult = { status: false, file: entry, message: 'password_error' };
        this._successResult = { status: true, file: entry, message: 'success' };
        if (check.kind === 'aes') {
            this.logger.info('AES-encrypted ZIP detected: PBKDF2 verification is slow; use workers/--workers for parallel speedup');
        }

        // Secondary cross-checks are cheap only for ZipCrypto entries
        if (check.kind === 'zipcrypto' && this.options.multiFileValidate !== false) {
            const others = this.entries.filter(other => (
                !other.isDirectory
                && other !== entry
                && other.header.encrypted
                && other.header.size > 0
                && (other.header.method === STORED_METHOD || other.header.method === DEFLATED_METHOD)
            ));
            for (const other of others) {
                if (this.secondaryChecks.length >= 2) break;
                const secondary = this._buildZipCryptoCheck(other);
                if (secondary) this.secondaryChecks.push(secondary);
            }
        }
    }

    /**
     * Verify password against a precomputed ZipCrypto header.
     * Returns key state on match, or null on mismatch/non-string password.
     */
    _checkHeaderPassword(check, password) {
        if (!check || check.kind !== 'zipcrypto' || typeof password !== 'string') return null;

        const headerBytes = check.headerBytes;
        let k0 = 0x12345678;
        let k1 = 0x23456789;
        let k2 = 0x34567890;

        let isAscii = true;
        for (let i = 0; i < password.length; i++) {
            const code = password.charCodeAt(i);
            if (code > 0x7f) {
                isAscii = false;
                break;
            }
            k0 = (CRC_TABLE[(k0 ^ code) & 0xff] ^ (k0 >>> 8)) >>> 0;
            k1 = (Math.imul((k1 + (k0 & 0xff)) >>> 0, 134775813) + 1) >>> 0;
            k2 = (CRC_TABLE[(k2 ^ (k1 >>> 24)) & 0xff] ^ (k2 >>> 8)) >>> 0;
        }

        if (!isAscii) {
            k0 = 0x12345678;
            k1 = 0x23456789;
            k2 = 0x34567890;
            const bytes = Buffer.from(password);
            for (let i = 0; i < bytes.length; i++) {
                const code = bytes[i];
                k0 = (CRC_TABLE[(k0 ^ code) & 0xff] ^ (k0 >>> 8)) >>> 0;
                k1 = (Math.imul((k1 + (k0 & 0xff)) >>> 0, 134775813) + 1) >>> 0;
                k2 = (CRC_TABLE[(k2 ^ (k1 >>> 24)) & 0xff] ^ (k2 >>> 8)) >>> 0;
            }
        }

        for (let i = 0; i < 12; i++) {
            const temp = (k2 | 2) >>> 0;
            const keyByte = (Math.imul(temp, temp ^ 1) >>> 8) & 0xff;
            const decoded = headerBytes[i] ^ keyByte;
            k0 = (CRC_TABLE[(k0 ^ decoded) & 0xff] ^ (k0 >>> 8)) >>> 0;
            k1 = (Math.imul((k1 + (k0 & 0xff)) >>> 0, 134775813) + 1) >>> 0;
            k2 = (CRC_TABLE[(k2 ^ (k1 >>> 24)) & 0xff] ^ (k2 >>> 8)) >>> 0;
            if (i === 11) {
                return decoded === check.verifyByte ? { k0, k1, k2 } : null;
            }
        }
        return null;
    }

    _fastCheckPassword(password) {
        if (!this.fastCheck) return true;
        if (typeof password !== 'string') return true;
        if (this.fastCheck.kind === 'aes') {
            return this._verifyAesPassword(this.fastCheck, password).status === true;
        }
        return this._checkHeaderPassword(this.fastCheck, password) !== null;
    }

    /**
     * Full verification continuing from the key state after the 12-byte header:
     * decrypt payload, inflate (if needed), and compare CRC32.
     */
    _fullVerify(state) {
        const check = this.fastCheck;
        try {
            const payload = this.zipBuffer.slice(check.payloadOffset, check.payloadOffset + check.payloadLength);
            const plain = Buffer.allocUnsafe(check.payloadLength);
            let k0 = state.k0;
            let k1 = state.k1;
            let k2 = state.k2;

            for (let i = 0; i < payload.length; i++) {
                const temp = (k2 | 2) >>> 0;
                const keyByte = (Math.imul(temp, temp ^ 1) >>> 8) & 0xff;
                const decoded = payload[i] ^ keyByte;
                plain[i] = decoded;
                k0 = (CRC_TABLE[(k0 ^ decoded) & 0xff] ^ (k0 >>> 8)) >>> 0;
                k1 = (Math.imul((k1 + (k0 & 0xff)) >>> 0, 134775813) + 1) >>> 0;
                k2 = (CRC_TABLE[(k2 ^ (k1 >>> 24)) & 0xff] ^ (k2 >>> 8)) >>> 0;
            }

            let data;
            if (check.method === STORED_METHOD) {
                if (plain.length !== check.uncompressedSize) {
                    return this._passwordErrorResult;
                }
                data = plain;
            } else if (check.method === DEFLATED_METHOD) {
                data = zlib.inflateRawSync(plain, {
                    maxOutputLength: Math.max(1, check.uncompressedSize)
                });
            } else {
                return this._passwordErrorResult;
            }

            if (computeCrc32(data) !== check.crc) {
                return this._passwordErrorResult;
            }
            return this._successResult;
        } catch (_) {
            return this._passwordErrorResult;
        }
    }

    /**
     * WinZip AES (AE-1 / AE-2) verification:
     * PBKDF2-HMAC-SHA1 key derivation -> 2-byte verifier -> HMAC-SHA1 over ciphertext.
     * AE-1 additionally stores CRC and is verified by decrypting/decompressing.
     */
    _verifyAesPassword(check, password) {
        try {
            const derived = crypto.pbkdf2Sync(
                Buffer.from(password, 'utf8'),
                check.salt,
                1000,
                2 * check.keyLength + 2,
                'sha1'
            );
            const verifierOffset = 2 * check.keyLength;
            if (derived[verifierOffset] !== check.verifier[0]
                || derived[verifierOffset + 1] !== check.verifier[1]) {
                return this._passwordErrorResult;
            }

            const encryptionKey = derived.subarray(0, check.keyLength);
            const authKey = derived.subarray(check.keyLength, 2 * check.keyLength);
            const ciphertext = this.zipBuffer.subarray(check.cipherOffset, check.cipherOffset + check.cipherLength);

            const hmac = crypto.createHmac('sha1', authKey).update(ciphertext).digest().subarray(0, 10);
            if (!crypto.timingSafeEqual(hmac, check.authCode)) {
                return this._passwordErrorResult;
            }

            // AE-2 stores 0 in the CRC field; AE-1 stores the real CRC and must be verified
            if (check.crc !== 0) {
                const compressed = aesCtrCrypt(encryptionKey, ciphertext);
                let data;
                if (check.actualMethod === STORED_METHOD) {
                    if (compressed.length !== check.uncompressedSize) {
                        return this._passwordErrorResult;
                    }
                    data = compressed;
                } else if (check.actualMethod === DEFLATED_METHOD) {
                    data = zlib.inflateRawSync(compressed, {
                        maxOutputLength: Math.max(1, check.uncompressedSize)
                    });
                } else {
                    return this._passwordErrorResult;
                }
                if (computeCrc32(data) !== check.crc) {
                    return this._passwordErrorResult;
                }
            }

            return this._successResult;
        } catch (_) {
            return this._passwordErrorResult;
        }
    }

    initializeTargetFile() {
        this.targetFile = null;
        this.fastCheck = null;
        this.secondaryChecks = [];
        this._passwordErrorResult = null;
        this._successResult = null;
        const fileEntries = this.entries.filter(entry => !entry.isDirectory);

        if (this.options.targetFileName) {
            this.targetFile = fileEntries.find(entry => entry.entryName === this.options.targetFileName) || null;
            if (!this.targetFile) {
                throw new Error(`Target file ${this.options.targetFileName} not found in archive`);
            }
            if (!this.targetFile.header.encrypted) {
                throw new Error(`Target file ${this.options.targetFileName} is not encrypted`);
            }
            this._assertSupportedMethod(this.targetFile);
            if (this.targetFile.header.size === 0) {
                throw new Error(`Target file ${this.options.targetFileName} is empty and cannot be used for reliable password verification`);
            }
            this._prepareFastCheck(this.targetFile);
            return;
        }

        // Choose the smallest encrypted non-empty file to speed up validation.
        // Prefer ZipCrypto entries over AES when both exist, because AES PBKDF2
        // verification is orders of magnitude more expensive per candidate.
        let bestZipCrypto = null;
        let bestZipCryptoCost = Infinity;
        let bestAes = null;
        let bestAesCost = Infinity;
        let unsupportedMethod = null;
        for (const entry of fileEntries) {
            if (!entry.header.encrypted) continue;
            const method = entry.header.method;
            if (method === AES_METHOD) {
                if (!this._getAesInfo(entry)) {
                    unsupportedMethod = 'AES';
                    continue;
                }
            } else if (method !== STORED_METHOD && method !== DEFLATED_METHOD) {
                unsupportedMethod = method;
                continue;
            }
            if (entry.header.size === 0) continue;

            const cost = entry.header.compressedSize + entry.header.size;
            if (method === AES_METHOD) {
                if (cost < bestAesCost) {
                    bestAesCost = cost;
                    bestAes = entry;
                }
            } else if (cost < bestZipCryptoCost) {
                bestZipCryptoCost = cost;
                bestZipCrypto = entry;
            }
        }
        this.targetFile = bestZipCrypto || bestAes;

        if (!this.targetFile) {
            if (unsupportedMethod === 'AES') {
                throw new Error('Unsupported or malformed ZIP AES encryption metadata');
            }
            if (unsupportedMethod !== null) {
                throw new Error(`Unsupported ZIP compression method: ${unsupportedMethod}`);
            }
            throw new Error('No non-empty encrypted files found in archive');
        }
        this._prepareFastCheck(this.targetFile);
        this.logger.info(`\nTarget file found: ${this.targetFile.entryName} (size: ${this.targetFile.header.size})`);
    }

    decryptFile(file, password) {
        // Fast path: ZipCrypto header check / AES verifier, plus full verification
        // without throwing exceptions.
        if (this.fastCheck && file === this.targetFile && typeof password === 'string') {
            if (this.fastCheck.kind === 'aes') {
                return this._verifyAesPassword(this.fastCheck, password);
            }
            const state = this._checkHeaderPassword(this.fastCheck, password);
            if (!state) {
                return this._passwordErrorResult;
            }
            for (const secondary of this.secondaryChecks) {
                if (!this._checkHeaderPassword(secondary, password)) {
                    return this._passwordErrorResult;
                }
            }
            return this._fullVerify(state);
        }

        try {
            file.getData(password);
            return {
                status: true,
                file,
                message: 'success'
            };
        } catch (error) {
            const message = error && error.message ? error.message : '';
            // In some cases, the error password may cause the zlib to throw a Z_DATA_ERROR error
            if (message === 'ADM-ZIP: Wrong Password'
                || error?.code === 'Z_DATA_ERROR'
                || message.includes('invalid stored block lengths')
                || message.includes('too many length or distance codes')
                || message.includes('CRC32 checksum failed')
                || message.includes('unexpected end of file')
            ) {
                return {
                    status: false,
                    file,
                    message: 'password_error'
                };
            }
            this.logger.error('Error during extraction:', message);
            return {
                status: false,
                file,
                message: 'unexpected_error',
                extra: message
            };
        }
    }
}

module.exports = ZipDecrypt;
