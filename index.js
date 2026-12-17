const path = require('path');
const ZipDecrypt = require('./src/zip');
const RarDecrypt = require('./src/rar');

class ArchiveDecryptWrapper {
    constructor(archivePath, options = {}) {
        this.archivePath = archivePath;
        this.globalOptions = options || {};
        this.decryptor = null;
        this._activeRunner = null;
        this._runningAttack = false;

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

    _acquireRun() {
        if (this._runningAttack) {
            throw new Error('An attack is already running on this instance');
        }
        this._runningAttack = true;
    }

    _releaseRun() {
        this._runningAttack = false;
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
        this._acquireRun();
        try {
            if ((options.workers || 1) > 1) {
                return await this._runParallel('dictionary', options);
            }
            return await this._getDecryptor().dictionaryAttack(options);
        } finally {
            this._releaseRun();
        }
    }

    // Brute force attack
    async bruteForceAttack(options = {}) {
        this._acquireRun();
        try {
            if ((options.workers || 1) > 1) {
                return await this._runParallel('bruteForce', options);
            }
            return await this._getDecryptor().bruteForceAttack(options);
        } finally {
            this._releaseRun();
        }
    }

    // Hybrid attack (dictionary + brute force)
    async hybridAttack(options = {}) {
        this._acquireRun();
        try {
            if ((options.workers || 1) > 1) {
                return await this._runParallel('hybrid', options);
            }
            return await this._getDecryptor().hybridAttack(options);
        } finally {
            this._releaseRun();
        }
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
