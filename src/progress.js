const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

class ProgressManager {
    constructor(archivePath, progressDir = '.progress', logger = null) {
        this.archivePath = archivePath;
        this.progressDir = progressDir;
        this.logger = logger || console;
        this.archiveHash = this._generateArchiveHash();
        this.progressFile = path.join(this.progressDir, `${this.archiveHash}.json`);
        this._cleanupStaleTempFiles();
    }

    _cleanupStaleTempFiles() {
        try {
            if (!fs.existsSync(this.progressDir)) return;
            const prefix = `${path.basename(this.progressFile)}.tmp-`;
            const now = Date.now();
            for (const name of fs.readdirSync(this.progressDir)) {
                if (!name.startsWith(prefix)) continue;
                const fullPath = path.join(this.progressDir, name);
                try {
                    const stats = fs.statSync(fullPath);
                    if (now - stats.mtimeMs > 60000) {
                        fs.unlinkSync(fullPath);
                    }
                } catch (_) {
                    // ignore individual cleanup errors
                }
            }
        } catch (_) {
            // ignore cleanup errors
        }
    }

    _generateArchiveHash() {
        const stats = fs.statSync(this.archivePath);
        const hashInput = `${this.archivePath}-${stats.size}-${stats.mtimeMs}`;
        return crypto.createHash('sha256').update(hashInput).digest('hex');
    }

    saveProgress(data) {
        const progressData = {
            ...data,
            timestamp: Date.now(),
            archivePath: this.archivePath
        };
        const tmpFile = `${this.progressFile}.tmp-${process.pid}-${Date.now()}-${Math.random().toString(36).slice(2, 10)}`;

        // Atomic write: write to a temporary file then rename to avoid corrupted progress
        try {
            if (!fs.existsSync(this.progressDir)) {
                fs.mkdirSync(this.progressDir, { recursive: true });
            }
            fs.writeFileSync(tmpFile, JSON.stringify(progressData, null, 2));
            fs.renameSync(tmpFile, this.progressFile);
        } catch (err) {
            try {
                if (fs.existsSync(tmpFile)) fs.unlinkSync(tmpFile);
            } catch (_) {
                // ignore cleanup errors
            }
            this.logger.warn('Failed to save progress:', err);
        }
    }

    loadProgress() {
        if (!fs.existsSync(this.progressFile)) {
            return null;
        }
        try {
            const data = fs.readFileSync(this.progressFile, 'utf8');
            if (!data || data.trim() === '') {
                this.logger.warn('Progress file is empty, ignoring');
                return null;
            }
            const parsed = JSON.parse(data);
            if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
                this.logger.warn('Progress file is malformed, ignoring');
                return null;
            }
            if (typeof parsed.mode !== 'string' || !parsed.options || typeof parsed.options !== 'object') {
                this.logger.warn('Progress file is missing required fields, ignoring');
                return null;
            }
            if (parsed.data !== undefined && (typeof parsed.data !== 'object' || parsed.data === null)) {
                this.logger.warn('Progress file data is malformed, ignoring');
                return null;
            }
            return parsed;
        } catch (error) {
            this.logger.warn('Failed to load progress file:', error.message);
            return null;
        }
    }

    clearProgress() {
        try {
            if (fs.existsSync(this.progressFile)) {
                fs.unlinkSync(this.progressFile);
            }
        } catch (error) {
            this.logger.warn('Failed to clear progress file:', error.message);
        }
    }

    hasProgress() {
        return fs.existsSync(this.progressFile);
    }
}

module.exports = ProgressManager;
