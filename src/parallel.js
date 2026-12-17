const path = require('path');
const { Worker } = require('worker_threads');
const ArchiveDecrypt = require('./ArchiveDecrypt');
const utils = require('./utils');

const WORKER_SCRIPT = path.join(__dirname, 'worker.js');
const ATTEMPT_EMIT_INTERVAL_MS = 200;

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
        let lastEmitTime = 0;

        const workers = [];
        let settled = false;
        let finishedCount = 0;
        let resolvePhase;
        let rejectPhase;
        const promise = new Promise((resolve, reject) => {
            resolvePhase = resolve;
            rejectPhase = reject;
        });

        let onAbortSignal;
        const cleanupWorkers = async () => {
            await Promise.allSettled(workers.map(worker => worker.terminate()));
            workers.length = 0;
        };
        const finish = async (result, isError = false) => {
            if (settled) return;
            settled = true;
            if (signal && onAbortSignal) {
                signal.removeEventListener('abort', onAbortSignal);
            }
            await cleanupWorkers();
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

        const baseWorkerOptions = {
            ...opts,
            saveProgress: false,
            loadProgress: false,
            workers: 1,
            skipDictionaryDuplicates: false
        };
        delete baseWorkerOptions.onAttempt;
        delete baseWorkerOptions.onSuccess;
        delete baseWorkerOptions.onFailure;
        delete baseWorkerOptions.onAbort;
        delete baseWorkerOptions.signal;
        if (phase === 'bruteForce') {
            delete baseWorkerOptions.dictionary;
        }
        const workerGlobalOptions = {
            silent: true,
            progressDir: this.globalOptions.progressDir
        };

        if (signal) {
            signal.addEventListener('abort', onAbortSignal, { once: true });
        }

        for (let i = 0; i < workerCount; i++) {
            const workerOptions = {
                ...baseWorkerOptions,
                _shard: {
                    index: i,
                    count: workerCount,
                    startAttempt: startAttemptsArray[i]
                }
            };
            const worker = new Worker(WORKER_SCRIPT, {
                workerData: {
                    archivePath: this.archivePath,
                    phase,
                    options: workerOptions,
                    startAttempt: startAttemptsArray[i],
                    globalOptions: workerGlobalOptions
                }
            });
            workers.push(worker);
            let workerSettled = false;

            worker.on('message', (msg) => {
                if (settled || !msg || typeof msg !== 'object') return;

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

                    if (opts.onAttempt && now - lastEmitTime >= ATTEMPT_EMIT_INTERVAL_MS) {
                        lastEmitTime = now;
                        const phaseAttempts = this._sum(startAttemptsArray);
                        const elapsed = (now - phaseStartTime) / 1000;
                        const sessionAttempts = Math.max(0, phaseAttempts - phaseStartAttempts);
                        const speed = elapsed > 0 ? (sessionAttempts / elapsed).toFixed(1) : 0;
                        const remaining = progressTotal - phaseAttempts;
                        let eta = null;
                        if (Number.isFinite(progressTotal) && remaining > 0 && Number(speed) > 0) {
                            eta = utils.formatETA(Math.ceil(remaining / Number(speed)));
                        }
                        opts.onAttempt(msg.password || '', phaseAttempts, {
                            speed,
                            eta,
                            total: progressTotal
                        });
                    }
                } else if (msg.type === 'success') {
                    workerSettled = true;
                    startAttemptsArray[i] = (Number.isFinite(msg.attempts) && msg.attempts >= 0)
                        ? msg.attempts
                        : startAttemptsArray[i];
                    this._updateInternalAttempts();
                    finish({ found: true, password: msg.password });
                } else if (msg.type === 'done') {
                    workerSettled = true;
                    startAttemptsArray[i] = (Number.isFinite(msg.attempts) && msg.attempts >= 0)
                        ? msg.attempts
                        : startAttemptsArray[i];
                    this._updateInternalAttempts();
                    finishedCount++;
                    if (finishedCount >= workerCount) {
                        finish({ found: false });
                    }
                } else if (msg.type === 'error') {
                    workerSettled = true;
                    finish(new Error(msg.message || 'Worker error'), true);
                }
            });

            worker.on('error', (error) => {
                finish(error, true);
            });

            worker.on('exit', (code) => {
                if (settled) return;
                if (code !== 0) {
                    finish(new Error(`Worker ${i} exited with code ${code}`), true);
                    return;
                }
                setImmediate(() => {
                    if (!settled && !workerSettled) {
                        finish(new Error(`Worker ${i} exited without result`), true);
                    }
                });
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
        const { onAttempt, onSuccess, onFailure, onAbort } = opts;

        if (mode === 'dictionary' || mode === 'hybrid') {
            const {
                dictionary = [],
                includeCommonPasswords = true,
                commonPasswordsOptions = {}
            } = opts;
            const dictionaryPasswords = coordinator._buildCombinedPasswords(dictionary, includeCommonPasswords, commonPasswordsOptions);
            coordinator._setDictionaryInfo(dictionaryPasswords, dictionary.length);
        }
        if (mode === 'bruteForce' || mode === 'hybrid') {
            const charset = coordinator._getEffectiveCharset(opts);
            if (typeof charset !== 'string' || charset.length === 0) {
                throw new Error('charset must be a non-empty string');
            }
            opts.charset = charset;
            const { minLength = 1, maxLength = 10 } = opts;
            let total = 0;
            for (let i = minLength; i <= maxLength; i++) {
                total += Math.pow(charset.length, i);
            }
            coordinator._internal.total.bruteForce = total;
        }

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
            return handleAbort(phase);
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
        }
    }
}

module.exports = ParallelRunner;
