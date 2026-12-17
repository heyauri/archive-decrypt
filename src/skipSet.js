// Shared-memory exact string set used by worker threads to skip dictionary
// passwords that were already tried during the dictionary phase.

const EMPTY_SLOT = 0xffffffff;

function hashString(value) {
    let hash = 2166136261;
    for (let i = 0; i < value.length; i++) {
        hash ^= value.charCodeAt(i);
        hash = Math.imul(hash, 16777619);
    }
    return hash >>> 0;
}

function buildSharedSkipSet(strings) {
    if (!strings || strings.length === 0) return null;

    let totalChars = 0;
    for (const value of strings) {
        totalChars += value.length;
    }

    let tableSize = 16;
    while (tableSize < strings.length * 2) {
        tableSize *= 2;
    }

    const charsBuffer = new SharedArrayBuffer(totalChars * 2);
    const offsetsBuffer = new SharedArrayBuffer((strings.length + 1) * 4);
    const tableBuffer = new SharedArrayBuffer(tableSize * 4);

    const chars = new Uint16Array(charsBuffer);
    const offsets = new Uint32Array(offsetsBuffer);
    const table = new Uint32Array(tableBuffer);
    table.fill(EMPTY_SLOT);

    let offset = 0;
    for (let i = 0; i < strings.length; i++) {
        const value = strings[i];
        offsets[i] = offset;
        for (let j = 0; j < value.length; j++) {
            chars[offset++] = value.charCodeAt(j);
        }

        let slot = hashString(value) & (tableSize - 1);
        while (table[slot] !== EMPTY_SLOT) {
            slot = (slot + 1) & (tableSize - 1);
        }
        table[slot] = i;
    }
    offsets[strings.length] = offset;

    return {
        charsBuffer,
        offsetsBuffer,
        tableBuffer,
        tableSize,
        count: strings.length
    };
}

function createSkipLookup(shared) {
    if (!shared) return null;
    const chars = new Uint16Array(shared.charsBuffer);
    const offsets = new Uint32Array(shared.offsetsBuffer);
    const table = new Uint32Array(shared.tableBuffer);
    const mask = shared.tableSize - 1;

    return function shouldSkip(password) {
        const hash = hashString(password);
        let slot = hash & mask;
        while (true) {
            const index = table[slot];
            if (index === EMPTY_SLOT) return false;
            const start = offsets[index];
            const end = offsets[index + 1];
            if (end - start === password.length) {
                let equal = true;
                for (let i = 0; i < password.length; i++) {
                    if (chars[start + i] !== password.charCodeAt(i)) {
                        equal = false;
                        break;
                    }
                }
                if (equal) return true;
            }
            slot = (slot + 1) & mask;
        }
    };
}

module.exports = {
    buildSharedSkipSet,
    createSkipLookup
};
