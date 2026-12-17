const unrar = require('node-unrar-js');
const fs = require('fs');
const ArchiveDecrypt = require('./ArchiveDecrypt');

class RarDecrypt extends ArchiveDecrypt {
    constructor(rarPath, globalOptions = {}) {
        super(rarPath, globalOptions);
        const providedBuffer = globalOptions && globalOptions.archiveBuffer;
        if (providedBuffer instanceof ArrayBuffer
            || (typeof SharedArrayBuffer !== 'undefined' && providedBuffer instanceof SharedArrayBuffer)) {
            this.buffer = providedBuffer;
        } else if (ArrayBuffer.isView(providedBuffer)) {
            this.buffer = (providedBuffer.byteOffset === 0 && providedBuffer.byteLength === providedBuffer.buffer.byteLength)
                ? providedBuffer.buffer
                : providedBuffer.buffer.slice(providedBuffer.byteOffset, providedBuffer.byteOffset + providedBuffer.byteLength);
        } else {
            const fileBuffer = fs.readFileSync(rarPath);
            // Avoid an extra copy when the Buffer already owns its exact ArrayBuffer
            this.buffer = (fileBuffer.byteOffset === 0 && fileBuffer.byteLength === fileBuffer.buffer.byteLength)
                ? fileBuffer.buffer
                : fileBuffer.buffer.slice(fileBuffer.byteOffset, fileBuffer.byteOffset + fileBuffer.byteLength);
        }
        this.rarExtractor = null;
        this.headerEncrypted = false;
        this.isSyncDecryptor = true;
    }

    _listArchive(extractor = this.rarExtractor) {
        const list = extractor.getFileList();
        return {
            arcHeader: list.arcHeader,
            headers: [...list.fileHeaders]
        };
    }

    async initializeTargetFile() {
        if (!this.rarExtractor) {
            this.rarExtractor = await unrar.createExtractorFromData({
                data: this.buffer
            });
        }

        this.headerEncrypted = false;
        let archive;
        try {
            archive = this._listArchive();
        } catch (error) {
            if (error.reason === 'ERAR_MISSING_PASSWORD' || error.reason === 'ERAR_BAD_PASSWORD') {
                this.headerEncrypted = true;
                this.targetFile = null;
                this.logger.info('Header-encrypted RAR archive detected; verifying passwords against encrypted headers');
                return;
            }
            throw error;
        }
        if (archive.arcHeader?.flags?.headerEncrypted) {
            this.headerEncrypted = true;
            this.targetFile = null;
            this.logger.info('Header-encrypted RAR archive detected; verifying passwords against encrypted headers');
            return;
        }

        const fileHeaders = archive.headers;
        const allFiles = fileHeaders.filter(header => !header.flags.directory);
        const encryptedFiles = allFiles.filter(header => header.flags.encrypted);

        if (this.options.targetFileName) {
            const target = allFiles.find(header => header.name === this.options.targetFileName);
            if (!target) {
                throw new Error(`Target file ${this.options.targetFileName} not found in archive`);
            }
            if (!target.flags.encrypted) {
                throw new Error(`Target file ${this.options.targetFileName} is not encrypted`);
            }
            if (target.unpSize === 0) {
                throw new Error(`Target file ${this.options.targetFileName} is empty and cannot be used for reliable password verification`);
            }
            this.targetFile = target.name;
            this.logger.info(`Target encrypted file found: ${target.name} (size: ${target.packSize})`);
            return;
        }

        let smallestCost = Infinity;
        let targetFile = null;
        for (const header of encryptedFiles) {
            if (header.unpSize === 0) continue;
            const cost = header.packSize + header.unpSize;
            if (cost < smallestCost) {
                smallestCost = cost;
                targetFile = header.name;
            }
        }

        if (!targetFile) {
            throw new Error('No non-empty encrypted files found in archive');
        }
        this.targetFile = targetFile;
        this.logger.info(`Target encrypted file found: ${targetFile} (size: ${smallestCost})`);
    }

    _setExtractorPassword(password) {
        if (this.rarExtractor && Object.prototype.hasOwnProperty.call(this.rarExtractor, '_password')) {
            this.rarExtractor._password = password;
            return this.rarExtractor;
        }
        // Fallback if a future node-unrar-js version stops exposing the writable _password field
        return unrar.createExtractorFromData({ data: this.buffer, password });
    }

    /**
     * Fast header password pre-check: opens the archive with the password and
     * immediately closes it without reading file headers. If unrar cannot
     * decide at open time, fall through to the authoritative full header list.
     */
    _quickHeaderCheck(extractor, password) {
        try {
            const result = extractor.extract({ files: [], password });
            if (result && result.files) {
                for (const _file of result.files) {
                    // consume generator to ensure the archive is closed
                }
            }
            return true;
        } catch (error) {
            if (error.reason === 'ERAR_BAD_PASSWORD' || error.reason === 'ERAR_MISSING_PASSWORD') {
                return false;
            }
            return true;
        }
    }

    _classifyHeaderError(error, file) {
        if (error && error.fatal) throw error;
        if (error.reason === 'ERAR_BAD_PASSWORD' || error.reason === 'ERAR_MISSING_PASSWORD') {
            return {
                status: false,
                file,
                message: 'password_error'
            };
        }
        this.logger.error('Error during header decryption:', error.reason, error.message);
        return {
            status: false,
            file,
            message: 'unexpected_error',
            extra: error.message
        };
    }

    _verifyHeaderFull(extractor, file) {
        try {
            const archive = this._listArchive(extractor);
            if (this.options.targetFileName) {
                const exists = archive.headers.some(header => !header.flags.directory && header.name === this.options.targetFileName);
                if (!exists) {
                    const error = new Error(`Target file ${this.options.targetFileName} not found in archive`);
                    error.fatal = true;
                    throw error;
                }
            }
            return {
                status: true,
                file: file ?? null,
                message: 'success'
            };
        } catch (error) {
            return this._classifyHeaderError(error, file);
        }
    }

    _decryptHeaderPassword(file, password) {
        let extractor;
        try {
            extractor = this._setExtractorPassword(password);
        } catch (error) {
            return this._classifyHeaderError(error, file);
        }

        if (extractor && typeof extractor.then === 'function') {
            return extractor.then(resolvedExtractor => {
                if (!this._quickHeaderCheck(resolvedExtractor, password)) {
                    return {
                        status: false,
                        file,
                        message: 'password_error'
                    };
                }
                return this._verifyHeaderFull(resolvedExtractor, file);
            }).catch(error => this._classifyHeaderError(error, file));
        }

        if (!this._quickHeaderCheck(extractor, password)) {
            return {
                status: false,
                file,
                message: 'password_error'
            };
        }
        return this._verifyHeaderFull(extractor, file);
    }

    decryptFile(file, password) {
        if (this.headerEncrypted) {
            return this._decryptHeaderPassword(file, password);
        }

        try {
            const result = this.rarExtractor.extract({
                files: [file],
                password: password
            });
            // IMPORTANT: if we ignore iterating the generator, extraction errors are not thrown
            // and a wrong password would be considered correct.
            for (const _extractedFile of result.files) {
                // consume generator to force extraction and CRC verification
            }
            return {
                status: true,
                file,
                message: 'success'
            };
        } catch (error) {
            if (error.reason === 'ERAR_BAD_PASSWORD' || error.reason === 'ERAR_MISSING_PASSWORD') {
                return {
                    status: false,
                    file,
                    message: 'password_error'
                };
            }
            this.logger.error('Error during extraction:', error.reason, error.message);
            return {
                status: false,
                file,
                message: 'unexpected_error',
                extra: error.message
            };
        }
    }
}

module.exports = RarDecrypt;
