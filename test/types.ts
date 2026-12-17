import ArchiveDecrypt = require('../index');

const decryptor = new ArchiveDecrypt('archive.zip', {
    silent: true,
    progressDir: '.progress'
});

async function run(): Promise<void> {
    const controller = new AbortController();
    const result: string | null = await decryptor.bruteForceAttack({
        charset: 'numbers',
        minLength: 1,
        maxLength: 4,
        workers: 2,
        multiFileValidate: true,
        signal: controller.signal,
        onProgress: (password, attempts, info) => {
            const speed: string | number = info.speed;
            const eta: string | null = info.eta;
            void password;
            void attempts;
            void speed;
            void eta;
        },
        onSuccess: (password, attempts, info) => {
            void password;
            void attempts;
            void info.elapsed;
            void info.speed;
        },
        onFailure: (info) => {
            void info.attempts;
        },
        onAbort: (info) => {
            void info.elapsed;
        }
    });
    const hybridResult: string | null = await decryptor.hybridAttack({
        dictionary: ['1234'],
        includeCommonPasswords: false,
        skipDictionaryDuplicates: true,
        commonPasswordsOptions: {
            birthdays: false,
            birthdayOptions: { startYear: 1990 }
        }
    });
    void result;
    void hybridResult;
    void decryptor.saveProgress();
}

void run;
