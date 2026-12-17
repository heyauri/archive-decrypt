const fs = require('fs');
const path = require('path');
const { Worker } = require('worker_threads');
const ArchiveDecrypt = require('./ArchiveDecrypt');
const utils = require('./utils');
const { buildSharedSkipSet } = require('./skipSet');

const WORKER_SCRIPT = path.join(__dirname, 'worker.js');
const ATTEMPT_EMIT_INTERVAL_MS = 200;
// Each shared counter occupies its own 64-byte cache line to avoid false sharing
const COUNTER_STRIDE = 8;

class ParallelRunner {
    constructor(archivePath, globalOptions = {}) {
        this.archivePath = archivePath;
        this.globalOptions = globalOptions || {};
        this.coordinator = new ArchiveDecrypt(archivePath, this.globalOptions);
        this.logger = this.coordinator.logger;
        this.workerCount = 1;
        this.currentPhase = null;
        this._workerAttempts = {
            dictionary: [],
            bruteForce: []
        };
        this._dictionaryPasswords = null;
        this._poolWorkers = [];
        this._pool = null;
        this._countsBuffer = null;
        this._counts = null;
        this._sharedArchive = null;
        this._sharedSkipSet = null;
        this._targetLogged = false;
        this._requestCounter = 0;
    }

    _sum(values) {
        return values.reduce((total, value) => total + value, 0);
    }

    _updateInternalAttempts() {
        this.coordinator._internal.attempts.dictionary = this._sum(this._workerAttempts.dictionary);
        this.coordinator._internal.attempts.bruteForce = this._sum(this._workerAttempts.bruteForce);
    }

    _saveSnapshot(phase) {
        const coordinator = this.coordinator;
        const opts = coordinator.options;
        if (!opts.saveProgress) return false;
        this.currentPhase = phase;
        coordinator.decryptPhase = phase;
        this._updateInternalAttempts();
        const progressData = coordinator._createProgressData(opts);
        progressData.data = {
            dictionaryInfo: coordinator._internal.dictionaryInfo,
            attempts: coordinator._internal.attempts,
            total: coordinator._internal.total,
            workerAttempts: {
                dictionary: [...this._workerAttempts.dictionary],
                bruteForce: [...this._workerAttempts.bruteForce]
            }
        };
        try {
            coordinator.progressManager.saveProgress(progressData);
            coordinator.lastProgressSave = Date.now();
            return true;
        } catch (err) {
            this.logger.warn('Failed to save progress:', err.message);
            return false;
        }
    }

    saveProgress() {
        if (!this.coordinator.options.saveProgress) return false;
        if (!this.currentPhase) return false;
        return this._saveSnapshot(this.currentPhase);
    }

    _readSharedArchive() {
        if (this._sharedArchive) return this._sharedArchive;
        const data = fs.readFileSync(this.archivePath);
        const shared = new SharedArrayBuffer(data.byteLength);
        new Uint8Array(shared).set(data);
        this._sharedArchive = shared;
        return shared;
    }

    _ensurePool() {
        if (this._poolWorkers.length > 0) return;

        const workerCount = this.workerCount;
        this._countsBuffer = new SharedArrayBuffer(workerCount * 2 * COUNTER_STRIDE * 8);
        this._counts = new Float64Array(this._countsBuffer);
        const archiveBuffer = this._readSharedArchive();
        const workerGlobalOptions = {
            silent: true,
            progressDir: this.globalOptions.progressDir,
            archiveBuffer
        };

        for (let i = 0; i < workerCount; i++) {
            const worker = new Worker(WORKER_SCRIPT, {
                workerData: {
                    archivePath: this.archivePath,
                    globalOptions: workerGlobalOptions,
                    countsBuffer: this._countsBuffer,
                    workerCount,
                    skipSet: this._sharedSkipSet
                }
            });
            const entry = { worker, handler: null };
            worker.on('message', (msg) => {
                if (entry.handler) entry.handler(msg);
            });
            worker.on('error', (error) => {
                if (entry.handler) entry.handler({ type: 'workerError', error });
                else this.logger.warn('Worker error:', error.message);
            });
            worker.on('exit', (code) => {
                if (entry.handler) entry.handler({ type: 'workerExit', code });
            });
            this._poolWorkers.push(entry);
        }
        this._pool = true;
    }

    async _terminatePool() {
        const entries = this._poolWorkers;
        this._poolWorkers = [];
        this._pool = null;
        this._counts = null;
        this._countsBuffer = null;
        this._sharedArchive = null;
        this._sharedSkipSet = null;
        for (const entry of entries) {
            entry.handler = null;
        }
        await Promise.allSettled(entries.map(entry => entry.worker.terminate()));
    }

    async _runPhase(phase) {
        const coordinator = this.coordinator;
        const opts = coordinator.options;
        const workerCount = this.workerCount;
        const signal = opts.signal;
        const startAttemptsArray = phase === 'dictionary'
            ? this._workerAttempts.dictionary
            : this._workerAttempts.bruteForce;
        const total = phase === 'dictionary'
            ? coordinator._internal.total.dictionary
            : coordinator._internal.total.bruteForce;
        const rawMaxAttempts = opts.maxAttempts;
        const maxAttempts = (rawMaxAttempts === null || rawMaxAttempts === undefined || rawMaxAttempts === Infinity)
            ? Infinity
            : rawMaxAttempts;
        const progressTotal = Math.min(total, maxAttempts);
        const phaseStartTime = Date.now();
        const phaseStartAttempts = this._sum(startAttemptsArray);
        const phaseOffset = phase === 'dictionary' ? 0 : workerCount;
        let lastEmitTime = 0;

        this._ensurePool();
        for (let i = 0; i < workerCount; i++) {
            this._counts[(phaseOffset + i) * COUNTER_STRIDE] = startAttemptsArray[i];
        }

        const requestId = ++this._requestCounter;
        let settled = false;
        let finishedCount = 0;
        let resolvePhase;
        let rejectPhase;
        const promise = new Promise((resolve, reject) => {
            resolvePhase = resolve;
            rejectPhase = reject;
        });

        let onAbortSignal;
        const finish = (result, isError = false) => {
            if (settled) return;
            settled = true;
            if (signal && onAbortSignal) {
                signal.removeEventListener('abort', onAbortSignal);
            }
            for (const entry of this._poolWorkers) {
                entry.handler = null;
            }
            if (isError) rejectPhase(result);
            else resolvePhase(result);
        };
        onAbortSignal = () => {
            finish({ aborted: true });
        };

        if (signal && signal.aborted) {
            finish({ aborted: true });
            return promise;
        }
        if (signal) {
            signal.addEventListener('abort', onAbortSignal, { once: true });
        }

        const baseWorkerOptions = {
            ...opts,
            saveProgress: false,
            loadProgress: false,
            workers: 1,
            skipDictionaryDuplicates: false
        };
        delete baseWorkerOptions.onAttempt;
        delete baseWorkerOptions.onProgress;
        delete baseWorkerOptions.onSuccess;
        delete baseWorkerOptions.onFailure;
        delete baseWorkerOptions.onAbort;
        delete baseWorkerOptions.signal;

        const globalLimit = Number.isFinite(progressTotal) ? progressTotal : Infinity;
        const dictionaryList = this._dictionaryPasswords;
        const workerSettled = new Array(workerCount).fill(false);

        for (let i = 0; i < workerCount; i++) {
            let workerOptions;
            if (phase === 'dictionary') {
                const slice = [];
                if (dictionaryList) {
                    for (let index = i; index < globalLimit && index < dictionaryList.length; index += workerCount) {
                        slice.push(dictionaryList[index]);
                    }
                }
                delete baseWorkerOptions.dictionary;
                workerOptions = {
                    ...baseWorkerOptions,
                    _preparedList: slice,
                    _skipDictionaryInfo: true,
                    _shard: {
                        index: 0,
                        count: 1,
                        startAttempt: startAttemptsArray[i]
                    }
                };
            } else {
                delete baseWorkerOptions.dictionary;
                workerOptions = {
                    ...baseWorkerOptions,
                    _shard: {
                        index: i,
                        count: workerCount,
                        startAttempt: startAttemptsArray[i]
                    }
                };
            }

            const entry = this._poolWorkers[i];
            entry.handler = (msg) => {
                if (settled || !msg || typeof msg !== 'object') return;
                if (msg.requestId !== undefined && msg.requestId !== requestId) return;

                if (msg.type === 'progress') {
                    const attempts = (Number.isFinite(msg.attempts) && msg.attempts >= 0)
                        ? msg.attempts
                        : startAttemptsArray[i];
                    startAttemptsArray[i] = attempts;
                    this._updateInternalAttempts();

                    const now = Date.now();
                    if (opts.saveProgress && now - coordinator.lastProgressSave > opts.progressInterval) {
                        this._saveSnapshot(phase);
                    }

                    const progressCallback = opts.onProgress || opts.onAttempt;
                    if (progressCallback && now - lastEmitTime >= ATTEMPT_EMIT_INTERVAL_MS) {
                        lastEmitTime = now;
                        const phaseAttempts = this._sum(startAttemptsArray);
                        const displayAttempts = phaseAttempts + 1;
                        const elapsed = (now - phaseStartTime) / 1000;
                        const sessionAttempts = Math.max(0, phaseAttempts - phaseStartAttempts);
                        const speed = elapsed > 0 ? (sessionAttempts / elapsed).toFixed(1) : 0;
                        const remaining = progressTotal - displayAttempts;
                        let eta = null;
                        if (Number.isFinite(progressTotal) && remaining > 0 && Number(speed) > 0) {
                            eta = utils.formatETA(Math.ceil(remaining / Number(speed)));
                        }
                        progressCallback(msg.password || '', displayAttempts, {
                            speed,
                            eta,
                            total: progressTotal
                        });
                    }
                } else if (msg.type === 'target') {
                    if (!this._targetLogged) {
                        this._targetLogged = true;
                        this.logger.info(`Target file found: ${msg.target}`);
                    }
                } else if (msg.type === 'success') {
                    workerSettled[i] = true;
                    // Sync final counts from shared memory so other workers' attempts are not undercounted
                    for (let w = 0; w < workerCount; w++) {
                        const shared = this._counts[(phaseOffset + w) * COUNTER_STRIDE];
                        if (Number.isFinite(shared) && shared >= startAttemptsArray[w]) {
                            startAttemptsArray[w] = shared;
                        }
                    }
                    startAttemptsArray[i] = (Number.isFinite(msg.attempts) && msg.attempts >= 0)
                        ? msg.attempts
                        : startAttemptsArray[i];
                    this._updateInternalAttempts();
                    finish({ found: true, password: msg.password });
                } else if (msg.type === 'done') {
                    workerSettled[i] = true;
                    startAttemptsArray[i] = (Number.isFinite(msg.attempts) && msg.attempts >= 0)
                        ? msg.attempts
                        : startAttemptsArray[i];
                    this._updateInternalAttempts();
                    finishedCount++;
                    if (finishedCount >= workerCount) {
                        finish({ found: false });
                    }
                } else if (msg.type === 'error') {
                    workerSettled[i] = true;
                    finish(new Error(msg.message || 'Worker error'), true);
                } else if (msg.type === 'workerError') {
                    finish(msg.error || new Error('Worker error'), true);
                } else if (msg.type === 'workerExit') {
                    if (!workerSettled[i]) {
                        finish(new Error(`Worker ${i} exited unexpectedly with code ${msg.code}`), true);
                    }
                }
            };

            entry.worker.postMessage({
                type: 'run',
                requestId,
                phase,
                options: workerOptions,
                startAttempt: startAttemptsArray[i],
                workerIndex: i,
                phaseOffset
            });
        }

        return promise;
    }

    async run(mode, options = {}) {
        const coordinator = this.coordinator;
        coordinator._beginAttack(mode, options);
        const opts = coordinator.options;
        const workerCount = opts.workers;
        this.workerCount = workerCount;
        const signal = opts.signal;
        const { onSuccess, onFailure, onAbort } = opts;

        let dictionaryPasswords = null;
        if (mode === 'dictionary' || mode === 'hybrid') {
            dictionaryPasswords = coordinator._getDictionaryPasswords();
        }
        if (mode === 'bruteForce' || mode === 'hybrid') {
            coordinator._getBruteForceTotal();
        }
        this._dictionaryPasswords = dictionaryPasswords;
        this._sharedSkipSet = (mode === 'hybrid' && opts.skipDictionaryDuplicates && dictionaryPasswords)
            ? buildSharedSkipSet(dictionaryPasswords)
            : null;
        this._targetLogged = false;

        const workerAttempts = {
            dictionary: new Array(workerCount).fill(0),
            bruteForce: new Array(workerCount).fill(0)
        };

        if (opts.loadProgress) {
            const loaded = coordinator.progressManager.loadProgress();
            if (loaded && coordinator._validateProgress(loaded, mode, opts)) {
                const restored = coordinator._restoreProgressData(loaded);
                const savedWorkerAttempts = restored && restored.workerAttempts;
                const validArrays = savedWorkerAttempts &&
                    Array.isArray(savedWorkerAttempts.dictionary) && savedWorkerAttempts.dictionary.length === workerCount &&
                    Array.isArray(savedWorkerAttempts.bruteForce) && savedWorkerAttempts.bruteForce.length === workerCount;
                if (restored && validArrays) {
                    workerAttempts.dictionary = savedWorkerAttempts.dictionary.map(v => (Number.isFinite(v) && v >= 0 ? v : 0));
                    workerAttempts.bruteForce = savedWorkerAttempts.bruteForce.map(v => (Number.isFinite(v) && v >= 0 ? v : 0));
                    coordinator._internal = { ...coordinator._internal, ...restored };
                    this.logger.info(`Resuming parallel attack (dictionary: ${this._sum(workerAttempts.dictionary)}, bruteForce: ${this._sum(workerAttempts.bruteForce)})`);
                } else {
                    this.logger.warn('Progress was not created with the same worker count, starting from scratch');
                    coordinator._clearProgress();
                }
            } else if (loaded) {
                this.logger.warn('Progress validation failed, starting from scratch');
                coordinator._clearProgress();
            }
        }

        this._workerAttempts = workerAttempts;
        this._updateInternalAttempts();

        const runStartTime = Date.now();
        const initialAttempts = this._sum(workerAttempts.dictionary) + this._sum(workerAttempts.bruteForce);
        coordinator.startTiming();

        const totalReportedAttempts = () =>
            this._sum(workerAttempts.dictionary) + this._sum(workerAttempts.bruteForce);
        const finalInfo = () => {
            const elapsed = (Date.now() - runStartTime) / 1000;
            const attempts = totalReportedAttempts();
            const sessionAttempts = Math.max(0, attempts - initialAttempts);
            const speed = elapsed > 0 ? (sessionAttempts / elapsed).toFixed(1) : 0;
            return { elapsed, speed, attempts };
        };
        const handleAbort = (phase) => {
            this._saveSnapshot(phase);
            const info = finalInfo();
            if (onAbort) onAbort(info);
            return null;
        };
        const handleSuccess = (password) => {
            coordinator._clearProgress();
            const info = finalInfo();
            if (onSuccess) onSuccess(password, info.attempts, { elapsed: info.elapsed, speed: info.speed });
            return password;
        };
        const handleFailure = () => {
            coordinator._clearProgress();
            const info = finalInfo();
            if (onFailure) onFailure(info);
            return null;
        };

        let phase;
        if (mode === 'hybrid') {
            const dictionaryDone = this._sum(workerAttempts.dictionary) >= coordinator._internal.total.dictionary;
            phase = dictionaryDone ? 'bruteForce' : 'dictionary';
        } else if (mode === 'dictionary') {
            phase = 'dictionary';
        } else {
            phase = 'bruteForce';
        }
        this.currentPhase = phase;
        coordinator.decryptPhase = phase;
        this.logger.info(`Running ${mode} attack with ${workerCount} worker threads...`);

        if (signal && signal.aborted) {
            this._saveSnapshot(phase);
            const info = finalInfo();
            if (onAbort) onAbort(info);
            await this._terminatePool();
            return null;
        }

        try {
            if (phase === 'dictionary') {
                const result = await this._runPhase('dictionary');
                if (result.aborted) return handleAbort('dictionary');
                if (result.found) return handleSuccess(result.password);
                if (mode === 'dictionary') return handleFailure();
                this._saveSnapshot('dictionary');
                this.logger.info('Dictionary attack failed, moving to bruteForce attack');
                phase = 'bruteForce';
                this.currentPhase = phase;
                coordinator.decryptPhase = phase;
            }

            if (mode === 'bruteForce' || mode === 'hybrid') {
                const result = await this._runPhase('bruteForce');
                if (result.aborted) return handleAbort('bruteForce');
                if (result.found) return handleSuccess(result.password);
                return handleFailure();
            }
            return null;
        } catch (error) {
            this._saveSnapshot(this.currentPhase || phase);
            throw error;
        } finally {
            await this._terminatePool();
            this._dictionaryPasswords = null;
        }
    }
}

module.exports = ParallelRunner;
