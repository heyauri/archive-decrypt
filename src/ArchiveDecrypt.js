// Archive file decryption base class

const utils = require('./utils');
const ProgressManager = require('./progress');
const commonPasswords = require('./commonPasswords');
const crypto = require('crypto');

const CHARSET_PRESETS = {
    lowercase: 'abcdefghijklmnopqrstuvwxyz',
    uppercase: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
    numbers: '0123456789',
    symbols: ' !@#$%^&*()_+-=[]{}|;:\'",./<>?',
    all: 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789 !@#$%^&*()_+-=[]{}|;:\'",./<>?',
    alphanumeric: 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789'
};

const DEFAULT_BRUTE_FORCE_CHARSET = CHARSET_PRESETS.alphanumeric;

const DEFAULT_OPTIONS = {
    targetFileName: null,
    charset: null,
    minLength: 1,
    maxLength: 10,
    maxAttempts: Infinity,
    ignoreUnexpectedError: true,
    saveProgress: false,
    loadProgress: false,
    progressInterval: 60000,
    includeCommonPasswords: true,
    commonPasswordsOptions: {
        sequential: true,
        repeated: true,
        birthdays: true,
        patterns: true,
        commonWords: true
    },
    delay: 0,
    workers: 1,
    skipDictionaryDuplicates: true,
    multiFileValidate: true
};

const EVENT_LOOP_YIELD_INTERVAL_MS = 5;
const PROGRESS_CALLBACK_INTERVAL_MS = 200;

class ArchiveDecrypt {
    constructor(archivePath, globalOptions = {}) {
        const safeGlobalOptions = globalOptions || {};
        this.archivePath = archivePath;
        this.logger = utils.createLogger(safeGlobalOptions.logger, safeGlobalOptions.silent);
        this.decryptMode = null;
        this.decryptPhase = null;
        this.progressManager = new ProgressManager(
            archivePath,
            safeGlobalOptions.progressDir || '.progress',
            this.logger
        );
        this.options = this._createDefaultOptions();
        this._internal = this._createInternalState();
        this.targetFile = null;
        this.startTime = null;
        this.stats = null;
        this.lastProgressSave = 0;
        this._elapsedBeforeCurrentPhase = 0;
        this._runningAttack = false;
        this.isSyncDecryptor = false;
    }

    _createDefaultOptions() {
        return {
            ...DEFAULT_OPTIONS,
            commonPasswordsOptions: { ...DEFAULT_OPTIONS.commonPasswordsOptions }
        };
    }

    _createInternalState() {
        return {
            dictionaryInfo: {
                hash: null,
                length: null,
            },
            attempts: {
                dictionary: 0,
                bruteForce: 0,
            },
            total: {
                dictionary: 0,
                bruteForce: 0,
            }
        };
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

    /**
     * Reset per-attack state so an instance can be safely reused
     */
    _beginAttack(mode, options = {}) {
        if (Object.prototype.toString.call(options) !== '[object Object]') {
            throw new Error('Options must be an object');
        }
        this.decryptMode = mode;
        this.decryptPhase = null;

        const definedOptions = {};
        for (const [key, value] of Object.entries(options)) {
            if (value !== undefined) {
                definedOptions[key] = value;
            }
        }

        this.options = {
            ...DEFAULT_OPTIONS,
            ...definedOptions,
            commonPasswordsOptions: {
                ...DEFAULT_OPTIONS.commonPasswordsOptions,
                ...(definedOptions.commonPasswordsOptions || {})
            }
        };
        this._validateAttackOptions(this.options);

        this._internal = this._createInternalState();
        this.targetFile = null;
        this.startTime = null;
        this.stats = null;
        this.lastProgressSave = 0;
        this._elapsedBeforeCurrentPhase = 0;
    }

    /**
     * Build the deduplicated password list for dictionary attacks
     */
    _buildCombinedPasswords(dictionary, includeCommonPasswords, commonPasswordsOptions) {
        const combined = new Set(dictionary);
        if (includeCommonPasswords) {
            const commonPwds = commonPasswords.getCommonPasswordsArray(commonPasswordsOptions);
            for (const pwd of commonPwds) {
                combined.add(pwd);
            }
        }
        return [...combined];
    }

    _setDictionaryInfo(passwordArray, originalDictionaryLength) {
        const hash = crypto.createHash('sha256');
        if (passwordArray.length > 0) {
            hash.update(passwordArray[0]);
            for (let i = 1; i < passwordArray.length; i++) {
                hash.update('\n');
                hash.update(passwordArray[i]);
            }
        }
        this._internal.dictionaryInfo.hash = hash.digest('hex');
        this._internal.dictionaryInfo.length = originalDictionaryLength;
        this._internal.total.dictionary = passwordArray.length;
    }

    _getDictionaryPasswords() {
        const {
            dictionary = [],
            includeCommonPasswords = true,
            commonPasswordsOptions = {}
        } = this.options;
        const list = this._buildCombinedPasswords(dictionary, includeCommonPasswords, commonPasswordsOptions);
        this._setDictionaryInfo(list, dictionary.length);
        return list;
    }

    _getBruteForceTotal() {
        const charset = this._getEffectiveCharset(this.options);
        if (typeof charset !== 'string' || charset.length === 0) {
            throw new Error('charset must be a non-empty string');
        }
        this.options.charset = charset;

        const {
            minLength = DEFAULT_OPTIONS.minLength,
            maxLength = DEFAULT_OPTIONS.maxLength
        } = this.options;

        let total = 0;
        for (let i = minLength; i <= maxLength; i++) {
            total += Math.pow(charset.length, i);
        }
        this._internal.total.bruteForce = total;
        return { charset, minLength, maxLength, total };
    }

    /**
     * Normalize charset preset name to its character string
     */
    _normalizeCharset(charset) {
        if (!charset) return charset;
        return CHARSET_PRESETS[charset] || charset;
    }

    /**
     * Expand preset and remove duplicate characters
     */
    _prepareCharset(charset) {
        const normalized = this._normalizeCharset(charset);
        if (typeof normalized !== 'string') return normalized;
        return [...new Set(normalized)].join('');
    }

    _getEffectiveCharset(options) {
        const raw = options.charset;
        return this._prepareCharset(raw === null || raw === undefined ? DEFAULT_BRUTE_FORCE_CHARSET : raw);
    }

    /**
     * Get charset preset name from value
     */
    _getCharsetPresetName(charset) {
        if (!charset) return charset;
        if (CHARSET_PRESETS[charset]) return charset;
        for (const [presetName, presetValue] of Object.entries(CHARSET_PRESETS)) {
            if (charset === presetValue) return presetName;
        }
        return charset;
    }

    /**
     * Sanitize loaded progress data to avoid crashes on malformed/corrupted files
     */
    _restoreProgressData(loadedProgress) {
        const loadedData = loadedProgress.data;
        if (!loadedData || typeof loadedData !== 'object') return null;
        const attempts = loadedData.attempts;
        if (!attempts || typeof attempts !== 'object') return null;

        const sanitizeCount = (value) => (Number.isFinite(value) && value >= 0 ? value : 0);
        const sanitized = {
            dictionaryInfo: {
                ...this._internal.dictionaryInfo,
                ...(loadedData.dictionaryInfo && typeof loadedData.dictionaryInfo === 'object' ? loadedData.dictionaryInfo : {})
            },
            attempts: {
                dictionary: sanitizeCount(attempts.dictionary),
                bruteForce: sanitizeCount(attempts.bruteForce)
            },
            total: {
                ...this._internal.total,
                ...(loadedData.total && typeof loadedData.total === 'object' ? loadedData.total : {})
            }
        };
        if (loadedData.workerAttempts && typeof loadedData.workerAttempts === 'object') {
            sanitized.workerAttempts = loadedData.workerAttempts;
        }
        return sanitized;
    }

    /**
     * Validate dictionary info from progress
     */
    _validateDictionaryProgress(loadedProgress) {
        const loadedDictInfo = loadedProgress.data?.dictionaryInfo || loadedProgress.dictionaryInfo;
        if (!loadedDictInfo || loadedDictInfo.hash !== this._internal.dictionaryInfo.hash) {
            this.logger.warn('Dictionary has changed, cannot resume progress');
            return false;
        }
        if (loadedDictInfo.length !== this._internal.dictionaryInfo.length) {
            this.logger.warn('Dictionary length has changed, cannot resume progress');
            return false;
        }
        return true;
    }

    /**
     * Validate brute force parameters from progress
     */
    _validateBruteForceProgress(loadedProgress, options) {
        const loadedCharset = this._prepareCharset(loadedProgress.options?.charset);
        const currentCharset = this._getEffectiveCharset(options);

        if (loadedCharset !== currentCharset) {
            this.logger.warn('Charset has changed, cannot resume progress');
            return false;
        }
        const loadedMinLength = loadedProgress.options?.minLength ?? DEFAULT_OPTIONS.minLength;
        const loadedMaxLength = loadedProgress.options?.maxLength ?? DEFAULT_OPTIONS.maxLength;
        const currentMinLength = options.minLength ?? DEFAULT_OPTIONS.minLength;
        const currentMaxLength = options.maxLength ?? DEFAULT_OPTIONS.maxLength;

        if (loadedMinLength !== currentMinLength) {
            this.logger.warn('minLength has changed, cannot resume progress');
            return false;
        }
        if (loadedMaxLength !== currentMaxLength) {
            this.logger.warn('maxLength has changed, cannot resume progress');
            return false;
        }
        return true;
    }

    _validateCommonProgressOptions(loadedProgress, options) {
        const loadedOptions = loadedProgress.options || {};
        const loadedTarget = loadedOptions.targetFileName ?? null;
        const currentTarget = options.targetFileName ?? null;
        if (loadedTarget !== currentTarget) {
            this.logger.warn('targetFileName has changed, cannot resume progress');
            return false;
        }
        const loadedIgnore = loadedOptions.ignoreUnexpectedError ?? DEFAULT_OPTIONS.ignoreUnexpectedError;
        const currentIgnore = options.ignoreUnexpectedError ?? DEFAULT_OPTIONS.ignoreUnexpectedError;
        if (loadedIgnore !== currentIgnore) {
            this.logger.warn('ignoreUnexpectedError has changed, cannot resume progress');
            return false;
        }
        return true;
    }

    /**
     * Validate loaded progress
     */
    _validateProgress(loadedProgress, expectedMode, options) {
        if (!loadedProgress) return false;
        if (loadedProgress.mode !== expectedMode) return false;
        if (!this._validateCommonProgressOptions(loadedProgress, options)) return false;

        if (expectedMode === 'hybrid') {
            return this._validateDictionaryProgress(loadedProgress) &&
                this._validateBruteForceProgress(loadedProgress, options);
        }

        if (expectedMode === 'dictionary') {
            return this._validateDictionaryProgress(loadedProgress);
        }

        if (expectedMode === 'bruteForce') {
            return this._validateBruteForceProgress(loadedProgress, options);
        }

        return true;
    }

    /**
     * Create progress data object
     */
    _createProgressData(options) {
        const {
            dictionary,
            signal,
            _shard,
            _preparedList,
            _skipDictionaryInfo,
            _shouldSkipFn,
            ...safeOptions
        } = options;
        const saveOptions = { ...safeOptions };
        saveOptions.charset = this._getCharsetPresetName(saveOptions.charset);
        // Handle Infinity for JSON serialization
        if (saveOptions.maxAttempts === Infinity) {
            saveOptions.maxAttempts = null;
        }

        return {
            mode: this.decryptMode,
            decryptPhase: this.decryptPhase,
            options: saveOptions,
            data: this._internal
        };
    }

    /**
     * Validate attack options
     */
    _validateAttackOptions(options) {
        this.checkOptions(options);

        const minLength = options.minLength ?? DEFAULT_OPTIONS.minLength;
        const maxLength = options.maxLength ?? DEFAULT_OPTIONS.maxLength;
        if (!Number.isInteger(minLength) || minLength < 1) {
            throw new Error('minLength must be an integer of at least 1');
        }
        if (!Number.isInteger(maxLength) || maxLength > 100) {
            throw new Error('maxLength must be an integer of at most 100');
        }
        if (minLength > maxLength) {
            throw new Error('minLength must be less than or equal to maxLength');
        }

        if (options.maxAttempts !== undefined && options.maxAttempts !== null && options.maxAttempts !== Infinity) {
            if (!Number.isInteger(options.maxAttempts) || options.maxAttempts < 1) {
                throw new Error('maxAttempts must be a positive integer');
            }
        }

        if (options.delay !== undefined) {
            if (!Number.isFinite(options.delay) || options.delay < 0) {
                throw new Error('delay must be a non-negative number');
            }
        }

        if (options.progressInterval !== undefined) {
            if (!Number.isFinite(options.progressInterval) || options.progressInterval <= 0) {
                throw new Error('progressInterval must be a positive number');
            }
        }

        if (options.workers !== undefined) {
            if (!Number.isInteger(options.workers) || options.workers < 1) {
                throw new Error('workers must be a positive integer');
            }
        }

        return true;
    }

    checkOptions(options) {
        if (Object.prototype.toString.call(options) !== '[object Object]') {
            throw new Error('Options must be an object');
        }
    }

    /**
     * Save progress and handle errors
     */
    _saveProgress() {
        try {
            const progressData = this._createProgressData(this.options);
            this.progressManager.saveProgress(progressData);
            this.lastProgressSave = Date.now();
        } catch (err) {
            this.logger.warn('Failed to save progress:', err.message);
        }
    }

    /**
     * Public progress save hook for CLI signal handlers
     */
    saveProgress() {
        if (!this.options.saveProgress) return false;
        this._saveProgress();
        return true;
    }

    _clearProgress() {
        if (!this.options.saveProgress && !this.options.loadProgress) return;
        try {
            this.progressManager.clearProgress();
        } catch (err) {
            this.logger.warn('Failed to clear progress:', err.message);
        }
    }

    tryPassword(password) {
        try {
            const result = this.decryptFile(this.targetFile, password);
            if (result && typeof result.then === 'function') {
                return result.catch(error => {
                    this.logger.error(error);
                    if (error.fatal || !this.options.ignoreUnexpectedError) throw error;
                    return undefined;
                });
            }
            return result;
        } catch (error) {
            this.logger.error(error);
            if (error.fatal || !this.options.ignoreUnexpectedError) throw error;
            return undefined;
        }
    }

    tryPasswordSync(password) {
        try {
            return this.decryptFile(this.targetFile, password);
        } catch (error) {
            this.logger.error(error);
            if (error.fatal || !this.options.ignoreUnexpectedError) throw error;
            return undefined;
        }
    }

    async initializeTargetFile() {
        // Base class doesn't need to do anything, let subclasses override
    }

    validateDelay(delay) {
        return Math.max(delay, 0);
    }

    startTiming() {
        this.startTime = Date.now();
        this.lastProgressSave = this.startTime;
        this.stats = {
            startTime: this.startTime,
            attempts: 0,
            success: null
        };
    }

    getElapsedTime() {
        return Date.now() - this.startTime;
    }

    getSpeed(attempts, elapsedMs = null) {
        const elapsed = (elapsedMs === null ? this.getElapsedTime() : elapsedMs) / 1000;
        return elapsed > 0 ? (attempts / elapsed).toFixed(1) : 0;
    }

    getETA(attempts, total, offset = 0, elapsedMs = null) {
        if (!Number.isFinite(total) || total <= 0) return null;
        const actualAttempts = attempts - offset;
        const elapsed = (elapsedMs === null ? this.getElapsedTime() : elapsedMs) / 1000;
        const speed = elapsed > 0 ? actualAttempts / elapsed : 0;
        const remaining = total - attempts;
        if (speed <= 0 || remaining <= 0) return null;
        const seconds = Math.ceil(remaining / speed);
        return utils.formatETA(seconds);
    }

    _getReportedAttempts(mode, attempts) {
        if (this.decryptMode === 'hybrid' && mode === 'bruteForce') {
            return (this._internal.attempts.dictionary || 0) + attempts;
        }
        return attempts;
    }

    _getReportedElapsedSeconds() {
        return ((this._elapsedBeforeCurrentPhase || 0) + this.getElapsedTime()) / 1000;
    }

    async _attack(options, passwordGenerator, total, { isLastPhase = true, shouldSkip = null } = {}) {
        const {
            maxAttempts: rawMaxAttempts = Infinity,
            delay = 0,
            onAttempt,
            onProgress,
            onSuccess,
            onFailure,
            onAbort,
            signal
        } = options;
        // Handle null or undefined from JSON serialization
        const maxAttempts = (rawMaxAttempts === null || rawMaxAttempts === undefined || rawMaxAttempts === Infinity) ? Infinity : rawMaxAttempts;
        const safeDelay = this.validateDelay(delay);
        const mode = this.decryptPhase || this.decryptMode;

        try {
            await this.initializeTargetFile();
        } catch (error) {
            this.logger.error(`Failed to initialize target file: ${error.message}`);
            // Keep progress for target-specific issues (e.g. typo in targetFileName) so it can be resumed later
            if (!/target file|not encrypted|empty/i.test(error.message || '')) {
                this._clearProgress();
            }
            const info = { elapsed: 0, speed: 0, attempts: this._getReportedAttempts(mode, 0) };
            if (onFailure) onFailure(info);
            return null;
        }

        let startAttempts = 0;
        if (this.decryptMode === 'hybrid') {
            startAttempts = this._internal.attempts[mode] || 0;
        } else if (this.options.loadProgress) {
            const loadedProgress = this.progressManager.loadProgress();
            if (this._validateProgress(loadedProgress, mode, this.options)) {
                if (loadedProgress.data) {
                    const restored = this._restoreProgressData(loadedProgress);
                    if (restored) {
                        this._internal = { ...this._internal, ...restored };
                        startAttempts = this._internal.attempts[mode] || 0;
                        this.logger.info(`Resuming from progress: ${startAttempts} attempts done`);
                    } else {
                        this.logger.warn('Progress data is malformed, starting from scratch');
                        this._clearProgress();
                        this._internal.attempts[mode] = 0;
                    }
                } else {
                    // Backward compatibility
                    startAttempts = loadedProgress.attempts || 0;
                    this._internal.attempts[mode] = startAttempts;
                    this.logger.info(`Resuming from progress: ${startAttempts} attempts done`);
                }
            } else if (loadedProgress) {
                this.logger.warn('Progress validation failed, starting from scratch');
                this._clearProgress();
                this._internal.attempts[mode] = 0;
            }
        }

        this.startTiming();
        const actualTotal = Math.min(total, maxAttempts);
        const generator = passwordGenerator(startAttempts);
        let completed = startAttempts;

        const finishAborted = () => {
            this.stats.success = false;
            if (this.options.saveProgress) {
                this._saveProgress();
            }
            const info = {
                elapsed: this._getReportedElapsedSeconds(),
                speed: this.getSpeed(completed - startAttempts),
                attempts: this._getReportedAttempts(mode, completed)
            };
            if (onAbort) onAbort(info);
            return null;
        };

        const sleepWithAbort = (ms) => new Promise(resolve => {
            if (!signal) {
                setTimeout(resolve, ms);
                return;
            }
            if (signal.aborted) {
                resolve();
                return;
            }
            let timer;
            const handleAbort = () => {
                clearTimeout(timer);
                resolve();
            };
            timer = setTimeout(() => {
                signal.removeEventListener('abort', handleAbort);
                resolve();
            }, ms);
            signal.addEventListener('abort', handleAbort, { once: true });
        });

        if (signal && signal.aborted) {
            return finishAborted();
        }

        // Reusable info view for per-attempt callbacks
        let currentAttemptNumber = startAttempts + 1;
        let currentCompleted = startAttempts;
        let infoAttemptStamp = -1;
        let infoElapsedMs = 0;
        const self = this;
        const getInfoElapsedMs = () => {
            if (infoAttemptStamp !== currentAttemptNumber) {
                infoAttemptStamp = currentAttemptNumber;
                infoElapsedMs = self.getElapsedTime();
            }
            return infoElapsedMs;
        };
        const attemptInfo = {
            total: actualTotal,
            get speed() {
                return self.getSpeed(currentCompleted - startAttempts, getInfoElapsedMs());
            },
            get eta() {
                return self.getETA(currentAttemptNumber, actualTotal, startAttempts, getInfoElapsedMs());
            }
        };

        // Adaptive time-slice checking: fast loops check rarely, slow loops check every attempt
        let timeCheckCounter = 0;
        let checkEvery = 1;
        let lastCheckTime = Date.now();
        let lastYieldTime = lastCheckTime;
        let lastProgressCallbackTime = 0;

        for (const password of generator) {
            if (completed >= maxAttempts) break;
            if (signal && signal.aborted) {
                return finishAborted();
            }

            timeCheckCounter++;
            if (timeCheckCounter >= checkEvery) {
                const now = Date.now();
                const avgMs = (now - lastCheckTime) / timeCheckCounter;
                timeCheckCounter = 0;
                lastCheckTime = now;
                if (avgMs < 0.5) {
                    checkEvery = Math.min(64, checkEvery * 2);
                } else if (avgMs > 2) {
                    checkEvery = 1;
                }

                if (now - lastYieldTime >= EVENT_LOOP_YIELD_INTERVAL_MS) {
                    lastYieldTime = now;
                    await new Promise(resolve => setImmediate(resolve));
                    if (signal && signal.aborted) {
                        return finishAborted();
                    }
                }

                if (this.options.saveProgress && now - this.lastProgressSave > this.options.progressInterval) {
                    this._saveProgress();
                }

                if (onProgress && now - lastProgressCallbackTime >= PROGRESS_CALLBACK_INTERVAL_MS) {
                    lastProgressCallbackTime = now;
                    currentAttemptNumber = completed + 1;
                    currentCompleted = completed;
                    onProgress(password, currentAttemptNumber, attemptInfo);
                }
            }

            if (shouldSkip && shouldSkip(password)) {
                completed++;
                this._internal.attempts[mode] = completed;
                this.stats.attempts = completed;
                continue;
            }

            const attemptNumber = completed + 1;
            currentAttemptNumber = attemptNumber;
            currentCompleted = completed;
            if (onAttempt) {
                onAttempt(password, attemptNumber, attemptInfo);
            }

            if (signal && signal.aborted) {
                return finishAborted();
            }

            try {
                let result;
                if (this.isSyncDecryptor) {
                    result = this.tryPasswordSync(password);
                } else {
                    result = this.tryPassword(password);
                }
                if (result && typeof result.then === 'function') {
                    result = await result;
                }

                if (result?.status === true) {
                    completed++;
                    this._internal.attempts[mode] = completed;
                    this.stats.attempts = completed;
                    this.stats.success = true;
                    const reportedAttempts = this._getReportedAttempts(mode, attemptNumber);
                    const elapsed = this._getReportedElapsedSeconds();
                    const speed = this.getSpeed(completed - startAttempts);
                    this._clearProgress();
                    if (onSuccess) {
                        onSuccess(password, reportedAttempts, { elapsed, speed });
                    }
                    return password;
                }

                if (result?.message === 'unexpected_error' && (result.fatal || !this.options.ignoreUnexpectedError)) {
                    throw new Error(`Unexpected error occurred while decrypting file with password ${password}: ${result.extra}`);
                }
            } catch (error) {
                this.logger.error('ArchiveDecrypt encountered attack error:', error);
                if (this.options.saveProgress) {
                    this._saveProgress();
                }
                const info = {
                    elapsed: this._getReportedElapsedSeconds(),
                    speed: this.getSpeed(completed - startAttempts),
                    attempts: this._getReportedAttempts(mode, completed)
                };
                if (onFailure) onFailure(info);
                return null;
            }

            completed++;
            this._internal.attempts[mode] = completed;
            this.stats.attempts = completed;

            if (safeDelay > 0) {
                await sleepWithAbort(safeDelay);
                if (signal && signal.aborted) {
                    return finishAborted();
                }
            }
        }

        if (!isLastPhase) {
            this._elapsedBeforeCurrentPhase = (this._elapsedBeforeCurrentPhase || 0) + this.getElapsedTime();
            if (this.options.saveProgress) {
                this._saveProgress();
            }
            return null;
        }

        this.stats.success = false;
        const info = {
            elapsed: this._getReportedElapsedSeconds(),
            speed: this.getSpeed(completed - startAttempts),
            attempts: this._getReportedAttempts(mode, completed)
        };
        this._clearProgress();
        if (onFailure) onFailure(info);
        return null;
    }

    async _runDictionaryAttack({ isLastPhase = true, passwordArray = null } = {}) {
        this.decryptPhase = 'dictionary';
        let list = passwordArray;
        if (!list && this.options._preparedList) {
            list = this.options._preparedList;
            if (!this.options._skipDictionaryInfo) {
                this._setDictionaryInfo(list, list.length);
            }
        }
        if (!list) {
            list = this._getDictionaryPasswords();
        }

        const shard = this.options._shard;
        if (shard) {
            const { index, count, startAttempt } = shard;
            const rawMaxAttempts = this.options.maxAttempts;
            const actualMaxAttempts = (rawMaxAttempts === null || rawMaxAttempts === undefined || rawMaxAttempts === Infinity) ? Infinity : rawMaxAttempts;
            const globalLimit = actualMaxAttempts === Infinity ? list.length : Math.min(list.length, actualMaxAttempts);
            const startGlobal = index + startAttempt * count;
            let workerTotal = 0;
            if (startGlobal < globalLimit) {
                workerTotal = Math.floor((globalLimit - 1 - startGlobal) / count) + 1;
            }
            const passwordGenerator = (localStart = 0) => (function* () {
                let g = startGlobal + localStart * count;
                for (let yielded = localStart; g < globalLimit; yielded++, g += count) {
                    yield list[g];
                }
            })();
            return this._attack(this.options, passwordGenerator, workerTotal, { isLastPhase });
        }

        const total = list.length;
        const passwordGenerator = (startIndex = 0) => (function* () {
            for (let i = startIndex; i < list.length; i++) {
                yield list[i];
            }
        })();

        return this._attack(this.options, passwordGenerator, total, { isLastPhase });
    }

    async dictionaryAttack(options = {}) {
        this._acquireRun();
        try {
            this._beginAttack('dictionary', options);
            return await this._runDictionaryAttack({ isLastPhase: true });
        } finally {
            this._releaseRun();
        }
    }

    async _runBruteForceAttack({ isLastPhase = true, shouldSkip = null } = {}) {
        this.decryptPhase = 'bruteForce';
        const effectiveSkip = shouldSkip || this.options._shouldSkipFn || null;
        const { charset, minLength, maxLength, total } = this._getBruteForceTotal();

        const { maxAttempts = Infinity } = this.options;
        const actualMaxAttempts = (maxAttempts === null || maxAttempts === undefined || maxAttempts === Infinity) ? Infinity : maxAttempts;
        const shard = this.options._shard;

        if (shard) {
            const { index, count, startAttempt } = shard;
            const globalLimit = actualMaxAttempts === Infinity ? total : Math.min(total, actualMaxAttempts);
            const startGlobal = index + startAttempt * count;
            let workerTotal;
            if (!Number.isFinite(globalLimit)) {
                workerTotal = Infinity;
            } else if (startGlobal >= globalLimit) {
                workerTotal = 0;
            } else {
                workerTotal = Math.floor((globalLimit - 1 - startGlobal) / count) + 1;
            }
            const passwordGenerator = (localStart = 0) => {
                const remaining = workerTotal === Infinity ? Infinity : Math.max(0, workerTotal - localStart);
                const firstIndex = startGlobal + localStart * count;
                return utils.generatePasswords(charset, minLength, maxLength, remaining, firstIndex, count);
            };
            return this._attack(this.options, passwordGenerator, workerTotal, { isLastPhase, shouldSkip: effectiveSkip });
        }

        const passwordGenerator = (startIndex = 0) => {
            const remaining = actualMaxAttempts === Infinity ? Infinity : Math.max(0, actualMaxAttempts - startIndex);
            return utils.generatePasswords(charset, minLength, maxLength, remaining, startIndex, 1);
        };

        return this._attack(this.options, passwordGenerator, total, { isLastPhase, shouldSkip: effectiveSkip });
    }

    async bruteForceAttack(options = {}) {
        this._acquireRun();
        try {
            this._beginAttack('bruteForce', options);
            return await this._runBruteForceAttack({ isLastPhase: true });
        } finally {
            this._releaseRun();
        }
    }

    async hybridAttack(options = {}) {
        this._acquireRun();
        try {
            this._beginAttack('hybrid', options);

            const dictionaryPasswords = this._getDictionaryPasswords();
            const dictionarySet = this.options.skipDictionaryDuplicates ? new Set(dictionaryPasswords) : null;

            let hasValidProgress = false;
            if (this.options.loadProgress) {
                const loadedProgress = this.progressManager.loadProgress();
                if (loadedProgress?.mode === 'hybrid') {
                    if (this._validateProgress(loadedProgress, 'hybrid', this.options)) {
                        if (loadedProgress.data) {
                            const restored = this._restoreProgressData(loadedProgress);
                            if (restored) {
                                this._internal = { ...this._internal, ...restored };
                                this.decryptPhase = loadedProgress.decryptPhase || 'dictionary';
                                hasValidProgress = true;
                                this.logger.info(`Resuming hybrid attack from ${this.decryptPhase} phase (dictionary: ${this._internal.attempts.dictionary}, bruteForce: ${this._internal.attempts.bruteForce})`);
                            } else {
                                this.logger.warn('Progress data is malformed, starting from scratch');
                                this._clearProgress();
                            }
                        } else {
                            this.decryptPhase = loadedProgress.decryptPhase || 'dictionary';
                            this._internal.attempts.dictionary = loadedProgress.dictAttempts || 0;
                            this._internal.attempts.bruteForce = loadedProgress.bruteAttempts || 0;
                            hasValidProgress = true;
                            this.logger.info(`Resuming hybrid attack from ${this.decryptPhase} phase (dictionary: ${this._internal.attempts.dictionary}, bruteForce: ${this._internal.attempts.bruteForce})`);
                        }
                    } else {
                        this.logger.warn('Hybrid progress validation failed, starting from scratch');
                        this._clearProgress();
                    }
                }
            }

            if (!hasValidProgress) {
                this._internal.attempts.dictionary = 0;
                this._internal.attempts.bruteForce = 0;
            }

            // Check if dictionary attack was not completed even if decryptPhase says bruteForce
            if (this._internal.attempts.dictionary < this._internal.total.dictionary) {
                this.logger.info(`Dictionary attack not completed (${this._internal.attempts.dictionary}/${this._internal.total.dictionary}), finishing it first...`);
                this.decryptPhase = 'dictionary';
            } else {
                this.decryptPhase = 'bruteForce';
            }

            if (this.decryptPhase === 'dictionary') {
                const dictResult = await this._runDictionaryAttack({ isLastPhase: false, passwordArray: dictionaryPasswords });
                if (dictResult) return dictResult;
                if (this.options.signal?.aborted) return null;
                this.logger.info('Dictionary attack failed, moving to bruteForce attack');
            }

            this.decryptPhase = 'bruteForce';
            const shouldSkip = dictionarySet ? (pwd) => dictionarySet.has(pwd) : null;
            return await this._runBruteForceAttack({ isLastPhase: true, shouldSkip });
        } finally {
            this._releaseRun();
        }
    }
}

module.exports = ArchiveDecrypt;
module.exports.CHARSET_PRESETS = CHARSET_PRESETS;
module.exports.DEFAULT_OPTIONS = DEFAULT_OPTIONS;
