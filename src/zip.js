const fs = require('fs');
const AdmZip = require('adm-zip');
const ArchiveDecrypt = require('./ArchiveDecrypt');

const AES_METHOD = 99;
const STORED_METHOD = 0;
const DEFLATED_METHOD = 8;
const LOCAL_HEADER_SIGNATURE = 0x04034b50;

// CRC32 lookup table used by ZipCrypto key derivation
const CRC_TABLE = new Uint32Array(256);
for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) {
        c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
    }
    CRC_TABLE[n] = c >>> 0;
}

class ZipDecrypt extends ArchiveDecrypt {
    constructor(zipPath, globalOptions = {}) {
        super(zipPath, globalOptions);
        this.zipBuffer = fs.readFileSync(zipPath);
        this.zip = new AdmZip(this.zipBuffer);
        this.entries = this.zip.getEntries();
        this.fastCheck = null;
    }

    _assertSupportedMethod(entry) {
        const method = entry.header.method;
        if (method === AES_METHOD) {
            throw new Error('AES-encrypted ZIP archives are not supported');
        }
        if (method !== STORED_METHOD && method !== DEFLATED_METHOD) {
            throw new Error(`Unsupported ZIP compression method: ${method}`);
        }
    }

    _prepareFastCheck(entry) {
        this.fastCheck = null;
        try {
            const header = entry.header;
            if (!header.encrypted) return;
            const buffer = this.zipBuffer;
            const offset = header.offset;
            if (offset < 0 || offset + 30 > buffer.length) return;
            if (buffer.readUInt32LE(offset) !== LOCAL_HEADER_SIGNATURE) return;
            const fileNameLength = buffer.readUInt16LE(offset + 26);
            const extraLength = buffer.readUInt16LE(offset + 28);
            const dataOffset = offset + 30 + fileNameLength + extraLength;
            if (dataOffset + 12 > buffer.length) return;
            this.fastCheck = {
                headerBytes: buffer.slice(dataOffset, dataOffset + 12),
                verifyByte: (header.flags & 0x8) === 0x8 ? header.timeHighByte : (header.crc >>> 24)
            };
        } catch (_) {
            this.fastCheck = null;
        }
    }

    _fastCheckPassword(password) {
        const check = this.fastCheck;
        if (!check || typeof password !== 'string') return true;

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
                return decoded === check.verifyByte;
            }
        }
        return false;
    }

    initializeTargetFile() {
        this.targetFile = null;
        this.fastCheck = null;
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

        // Choose the smallest encrypted non-empty file to speed up validation
        let smallestCost = Infinity;
        let hasAesEncrypted = false;
        let unsupportedMethod = null;
        for (const entry of fileEntries) {
            if (!entry.header.encrypted) continue;
            const method = entry.header.method;
            if (method === AES_METHOD) {
                hasAesEncrypted = true;
                continue;
            }
            if (method !== STORED_METHOD && method !== DEFLATED_METHOD) {
                unsupportedMethod = method;
                continue;
            }
            if (entry.header.size === 0) continue;

            const cost = entry.header.compressedSize + entry.header.size;
            if (cost < smallestCost) {
                smallestCost = cost;
                this.targetFile = entry;
            }
        }

        if (!this.targetFile) {
            if (hasAesEncrypted) {
                throw new Error('AES-encrypted ZIP archives are not supported');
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
        // Fast ZipCrypto header check avoids throwing and full decompression for wrong passwords
        if (this.fastCheck && !this._fastCheckPassword(password)) {
            return {
                status: false,
                file,
                message: 'password_error'
            };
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
