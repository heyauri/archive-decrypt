// Utility functions module

/**
 * Iteratively generate passwords to avoid memory issues.
 * Supports O(1) seeking to startIndex and strided sharding via stride.
 * @param {string} charset - Character set
 * @param {number} minLength - Minimum password length
 * @param {number} maxLength - Maximum password length
 * @param {number} maxAttempts - Maximum number of passwords to yield
 * @param {number} startIndex - Global index of the first password to yield
 * @param {number} stride - Step between global indices (default 1)
 * @returns {Generator<string>} - Password generator
 */
function* generatePasswords(charset, minLength, maxLength, maxAttempts, startIndex = 0, stride = 1) {
    if (!charset || charset.length === 0) return;
    if (maxAttempts <= 0) return;
    if (!Number.isInteger(stride) || stride < 1) {
        throw new Error('stride must be a positive integer');
    }

    const chars = Array.from(charset);
    const base = chars.length;
    if (base === 0) return;

    let skipped = 0;
    let yielded = 0;

    for (let length = minLength; length <= maxLength; length++) {
        if (yielded >= maxAttempts) return;

        const count = Math.pow(base, length);
        const blockStart = skipped;
        const blockEnd = skipped + count;

        if (startIndex >= blockEnd) {
            skipped += count;
            continue;
        }

        let firstGlobal;
        if (startIndex > blockStart) {
            firstGlobal = startIndex;
        } else {
            const remainder = ((startIndex - blockStart) % stride + stride) % stride;
            firstGlobal = blockStart + remainder;
        }
        if (firstGlobal >= blockEnd) {
            skipped += count;
            continue;
        }

        const offsetInBlock = firstGlobal - blockStart;
        const indices = new Array(length).fill(0);
        let offset = offsetInBlock;
        for (let i = length - 1; i >= 0 && offset > 0; i--) {
            indices[i] = offset % base;
            offset = Math.floor(offset / base);
        }

        const passwordChars = new Array(length);
        let localOffset = offsetInBlock;
        while (localOffset < count && yielded < maxAttempts) {
            if (length === 1) {
                yield chars[indices[0]];
            } else {
                for (let i = 0; i < length; i++) {
                    passwordChars[i] = chars[indices[i]];
                }
                yield passwordChars.join('');
            }
            yielded++;

            localOffset += stride;
            if (localOffset >= count) break;

            // Advance the base-N odometer by stride
            let carry = stride;
            let position = length - 1;
            while (position >= 0 && carry > 0) {
                const sum = indices[position] + carry;
                indices[position] = sum % base;
                carry = Math.floor(sum / base);
                position--;
            }
            if (position < 0 && carry > 0) break;
        }

        skipped += count;
    }
}

function formatTime(seconds) {
    const mins = Math.floor(seconds / 60);
    const secs = seconds % 60;
    return `${mins > 0 ? `${mins}m ` : ''}${secs}s`;
}

function formatETA(seconds) {
    if (!Number.isFinite(seconds) || seconds < 0) return null;
    let result = '';
    if (seconds >= 86400) {
        const days = Math.floor(seconds / 86400);
        result += `${days}d `;
    }
    if (seconds >= 3600) {
        const hours = Math.floor((seconds % 86400) / 3600);
        result += `${hours}h `;
    }
    if (seconds >= 60) {
        const minutes = Math.floor((seconds % 3600) / 60);
        result += `${minutes}m `;
    }
    const secs = seconds % 60;
    result += `${secs}s`;
    return result.trim();
}

function renderProgressBar(percent, width = 30) {
    const filled = Math.round(percent * width);
    const bar = '█'.repeat(filled) + '░'.repeat(width - filled);
    return `[${bar}]`;
}

/**
 * Create a normalized logger that can be silenced or injected by library users
 * @param {object} logger - Logger-like object with info/log, warn, error
 * @param {boolean} silent - Disable all logging
 */
function createLogger(logger, silent = false) {
    if (silent) {
        return { info() {}, warn() {}, error() {} };
    }
    const target = logger || console;
    const info = typeof target.info === 'function'
        ? target.info.bind(target)
        : (typeof target.log === 'function' ? target.log.bind(target) : console.log.bind(console));
    const warn = typeof target.warn === 'function' ? target.warn.bind(target) : console.warn.bind(console);
    const error = typeof target.error === 'function' ? target.error.bind(target) : console.error.bind(console);
    return { info, warn, error };
}

module.exports = {
    generatePasswords,
    formatTime,
    formatETA,
    renderProgressBar,
    createLogger
};
