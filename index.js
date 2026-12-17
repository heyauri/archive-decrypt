const path = require('path');
const ZipDecrypt = require('./src/zip');
const RarDecrypt = require('./src/rar');

class ArchiveDecryptWrapper {
    constructor(archivePath, options = {}) {
        this.archivePath = archivePath;
        this.globalOptions = options || {};
        this.decryptor = null;
        this._activeRunner = null;

        const ext = path.extname(archivePath).toLowerCase();
        if (ext !== '.zip' && ext !== '.rar') {
            throw new Error(`Unsupported archive format: ${ext}`);
        }
    }

    _getDecryptor() {
        if (!this.decryptor) {
            const ext = path.extname(this.archivePath).toLowerCase();
            if (ext === '.zip') {
                this.decryptor = new ZipDecrypt(this.archivePath, this.globalOptions);
            } else if (ext === '.rar') {
                this.decryptor = new RarDecrypt(this.archivePath, this.globalOptions);
            } else {
                throw new Error(`Unsupported archive format: ${ext}`);
            }
        }
        return this.decryptor;
    }

    async _runParallel(mode, options) {
        const ParallelRunner = require('./src/parallel');
        const runner = new ParallelRunner(this.archivePath, this.globalOptions);
        this._activeRunner = runner;
        try {
            return await runner.run(mode, options);
        } finally {
            this._activeRunner = null;
        }
    }

    // Dictionary attack
    async dictionaryAttack(options = {}) {
        if ((options.workers || 1) > 1) {
            return this._runParallel('dictionary', options);
        }
        return this._getDecryptor().dictionaryAttack(options);
    }

    // Brute force attack
    async bruteForceAttack(options = {}) {
        if ((options.workers || 1) > 1) {
            return this._runParallel('bruteForce', options);
        }
        return this._getDecryptor().bruteForceAttack(options);
    }

    // Hybrid attack (dictionary + brute force)
    async hybridAttack(options = {}) {
        if ((options.workers || 1) > 1) {
            return this._runParallel('hybrid', options);
        }
        return this._getDecryptor().hybridAttack(options);
    }

    // Save current attack progress (used by CLI signal handlers)
    saveProgress() {
        if (this._activeRunner) return this._activeRunner.saveProgress();
        if (this.decryptor) return this.decryptor.saveProgress();
        return false;
    }
}

// Export module
module.exports = ArchiveDecryptWrapper;
