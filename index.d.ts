declare namespace ArchiveDecrypt {
    interface Logger {
        info?: (...args: unknown[]) => void;
        log?: (...args: unknown[]) => void;
        warn?: (...args: unknown[]) => void;
        error?: (...args: unknown[]) => void;
    }

    interface ConstructorOptions {
        logger?: Logger;
        silent?: boolean;
        progressDir?: string;
    }

    interface AttemptInfo {
        readonly speed: string | number;
        readonly eta: string | null;
        readonly total: number;
    }

    interface SuccessInfo {
        elapsed: number;
        speed: string | number;
    }

    interface FailureInfo {
        elapsed: number;
        speed: string | number;
        attempts: number;
    }

    interface AbortInfo extends FailureInfo {}

    interface CommonAttackOptions {
        targetFileName?: string | null;
        maxAttempts?: number | null;
        delay?: number;
        ignoreUnexpectedError?: boolean;
        saveProgress?: boolean;
        loadProgress?: boolean;
        progressInterval?: number;
        workers?: number;
        multiFileValidate?: boolean;
        signal?: AbortSignal;
        onAttempt?: (password: string, attempts: number, info: AttemptInfo) => void;
        onProgress?: (password: string, attempts: number, info: AttemptInfo) => void;
        onSuccess?: (password: string, attempts: number, info: SuccessInfo) => void;
        onFailure?: (info: FailureInfo) => void;
        onAbort?: (info: AbortInfo) => void;
    }

    interface CommonPasswordsOptions {
        sequential?: boolean;
        sequentialOptions?: { minLength?: number; maxLength?: number };
        repeated?: boolean;
        repeatedOptions?: { minLength?: number; maxLength?: number };
        birthdays?: boolean;
        birthdayOptions?: { startYear?: number; endYear?: number };
        patterns?: boolean;
        commonWords?: boolean;
    }

    interface DictionaryAttackOptions extends CommonAttackOptions {
        dictionary?: string[];
        includeCommonPasswords?: boolean;
        commonPasswordsOptions?: CommonPasswordsOptions;
    }

    interface BruteForceAttackOptions extends CommonAttackOptions {
        charset?: string;
        minLength?: number;
        maxLength?: number;
    }

    interface HybridAttackOptions extends CommonAttackOptions {
        dictionary?: string[];
        includeCommonPasswords?: boolean;
        commonPasswordsOptions?: CommonPasswordsOptions;
        charset?: string;
        minLength?: number;
        maxLength?: number;
        skipDictionaryDuplicates?: boolean;
    }
}

declare class ArchiveDecrypt {
    constructor(archivePath: string, options?: ArchiveDecrypt.ConstructorOptions);
    dictionaryAttack(options?: ArchiveDecrypt.DictionaryAttackOptions): Promise<string | null>;
    bruteForceAttack(options?: ArchiveDecrypt.BruteForceAttackOptions): Promise<string | null>;
    hybridAttack(options?: ArchiveDecrypt.HybridAttackOptions): Promise<string | null>;
    saveProgress(): boolean;
}

export = ArchiveDecrypt;
