/**
 * Оценка энтропии пароля (учебная эвристика в духе zxcvbn):
 * пул символов ^ длина минус штрафы за словарные/последовательные/повторяющиеся куски.
 */
const COMMON = new Set([
    "123456", "password", "12345678", "qwerty", "123456789", "12345", "1234",
    "111111", "1234567", "dragon", "football", "monkey", "letmein", "iloveyou",
    "admin", "welcome", "shadow", "master", "sunshine", "trustno1", "superman",
    "batman", "login", "princess", "starwars", "passw0rd", "solo", "hello",
    "freedom", "whatever", "qazwsx", "michael", "ninja", "mustang", "password1",
    "123123", "qwe123", "1q2w3e4r", "aa123456", "donald", "jordan", "hunter",
    "mickey", "charlie", "andrew", "matthew", "joshua", "daniel", "computer",
    "michelle", "jessica", "pepper", "1234567890", "zxcvbnm", "asdfgh", "killer",
    "george", "secret", "123qwe", "pokemon", "naruto", "lol123", "america",
    "privet", "parol", "sekret", "moscow", "russia", "admin123", "qwerty123",
    "love", "sex", "god", "football1", "dragon1", "monkey1", "shadow1",
]);
const DICT_WORDS = [
    "password", "qwerty", "admin", "dragon", "football", "monkey", "letmein",
    "shadow", "master", "sunshine", "superman", "batman", "princess", "privet",
    "moscow", "russia", "secret", "welcome", "freedom", "computer", "michael",
    "jessica", "hunter", "pokemon", "naruto", "killer", "login", "hello",
];
const SEQUENCES = [
    "abcdefghijklmnopqrstuvwxyz",
    "zyxwvutsrqponmlkjihgfedcba",
    "0123456789",
    "0987654321",
    "qwertyuiop",
    "poiuytrewq",
    "asdfghjkl",
    "zxcvbnm",
];
const LEET = {
    "0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s", "!": "i",
};
export function normalize(password) {
    return password.toLowerCase().replace(/[013457@$!]/g, (c) => LEET[c] ?? c);
}
function poolOf(password) {
    let pool = 0;
    if (/[a-z]/.test(password))
        pool += 26;
    if (/[A-Z]/.test(password))
        pool += 26;
    if (/[0-9]/.test(password))
        pool += 10;
    if (/[^A-Za-z0-9]/.test(password))
        pool += 33;
    if (/[^\x00-\x7F]/.test(password))
        pool += 32; // не-ASCII символы
    return pool;
}
function sequencePenalty(lowered) {
    let penalty = 0;
    for (const seq of SEQUENCES) {
        let run = 0;
        for (let i = 0; i < lowered.length; i++) {
            run = i > 0 && seq.includes(lowered[i]) && seq.indexOf(lowered[i]) === seq.indexOf(lowered[i - 1]) + 1
                ? run + 1
                : 1;
            if (run >= 4)
                penalty += 3;
        }
        if (penalty > 0)
            break; // одна самая длинная последовательность уже учтена штрафом выше
    }
    return penalty;
}
function repeatPenalty(password) {
    let penalty = 0;
    let run = 1;
    for (let i = 1; i <= password.length; i++) {
        if (password[i] === password[i - 1]) {
            run++;
        }
        else {
            if (run >= 3)
                penalty += (run - 2) * 4 + 4;
            run = 1;
        }
    }
    return penalty;
}
const LABELS = ["Очень слабый", "Слабый", "Средний", "Хороший", "Очень хороший"];
function scoreFor(bits) {
    if (bits < 30)
        return 0;
    if (bits < 45)
        return 1;
    if (bits < 65)
        return 2;
    if (bits < 90)
        return 3;
    return 4;
}
export function analyze(password) {
    const checks = {
        lengthOk: password.length >= 12,
        hasUpper: /[A-ZА-ЯЁ]/.test(password),
        hasLower: /[a-zа-яё]/.test(password),
        hasDigit: /[0-9]/.test(password),
        hasSymbol: /[^A-Za-zА-Яа-яЁё0-9]/.test(password),
        notCommon: true,
        noSequence: true,
    };
    if (password.length === 0) {
        return { entropyBits: 0, score: 0, label: LABELS[0], poolSize: 0, checks, tips: [] };
    }
    const normalized = normalize(password);
    const isCommon = COMMON.has(password.toLowerCase()) || COMMON.has(normalized);
    checks.notCommon = !isCommon;
    const pool = poolOf(password);
    let bits = password.length * Math.log2(Math.max(pool, 1));
    const seqPenalty = sequencePenalty(password.toLowerCase());
    checks.noSequence = seqPenalty === 0;
    bits -= seqPenalty;
    bits -= repeatPenalty(password);
    if (/(19|20)\d\d/.test(password))
        bits -= 4; // год в пароле предсказуем
    for (const word of DICT_WORDS) {
        if (normalized.includes(word))
            bits -= word.length * 2;
    }
    if (isCommon)
        bits = Math.min(bits, 10);
    bits = Math.max(0, Math.round(bits));
    const tips = [];
    if (isCommon)
        tips.push("Этот пароль есть в публичных утечках/рейтингах — его подберут первым.");
    if (password.length < 12)
        tips.push("Сделайте пароль длиннее: от 12 символов (лучше 16+).");
    if (!checks.hasUpper || !checks.hasLower)
        tips.push("Добавьте буквы в обоих регистрах.");
    if (!checks.hasDigit)
        tips.push("Добавьте цифры.");
    if (!checks.hasSymbol)
        tips.push("Добавьте спецсимволы (!@#$%^&* и т.п.).");
    if (!checks.noSequence)
        tips.push("Уберите последовательности вида abcd, 1234, qwerty.");
    if (/(.)\1\1/.test(password))
        tips.push("Избегайте повторов одного символа (aaa).");
    if (/(19|20)\d\d/.test(password))
        tips.push("Не используйте год — он легко угадывается.");
    if (!isCommon && normalized.length >= 4 && DICT_WORDS.some((w) => normalized.includes(w)))
        tips.push("Не используйте словарные слова целиком — их перебирают словарями.");
    const score = scoreFor(bits);
    return { entropyBits: bits, score, label: LABELS[score], poolSize: pool, checks, tips };
}
