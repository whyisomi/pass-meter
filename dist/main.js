import { analyze } from "./entropy.js";
const input = document.getElementById("pw");
const toggle = document.getElementById("toggle");
const scoreLabel = document.getElementById("scoreLabel");
const entropyVal = document.getElementById("entropyVal");
const tipsEl = document.getElementById("tips");
const breachedEl = document.getElementById("breached");
const segments = Array.from(document.querySelectorAll(".seg"));
const checkEls = {};
for (const id of ["lengthOk", "hasUpper", "hasLower", "hasDigit", "hasSymbol", "notCommon", "noSequence"]) {
    checkEls[id] = document.getElementById("c-" + id);
}
let debounce = 0;
let hibpAbort = null;
async function checkHibp(password) {
    breachedEl.textContent = "проверка…";
    breachedEl.className = "";
    if (!crypto?.subtle) {
        breachedEl.textContent = "недоступно (нужен HTTPS или localhost)";
        return;
    }
    hibpAbort?.abort();
    hibpAbort = new AbortController();
    try {
        const digest = await crypto.subtle.digest("SHA-1", new TextEncoder().encode(password));
        const hash = Array.from(new Uint8Array(digest))
            .map((b) => b.toString(16).padStart(2, "0"))
            .join("")
            .toUpperCase();
        const prefix = hash.slice(0, 5);
        const suffix = hash.slice(5);
        const resp = await fetch(`https://api.pwnedpasswords.com/range/${prefix}`, {
            signal: hibpAbort.signal,
        });
        if (!resp.ok)
            throw new Error(`HIBP HTTP ${resp.status}`);
        const body = await resp.text();
        let count = 0;
        for (const line of body.split("\n")) {
            const [sfx, cnt] = line.trim().split(":");
            if (sfx === suffix)
                count = Number(cnt) || 0;
        }
        if (count > 0) {
            breachedEl.textContent = `найден в утечках ${count.toLocaleString("ru-RU")} раз — срочно смените`;
            breachedEl.className = "bad";
        }
        else {
            breachedEl.textContent = "в утечках HIBP не найден";
            breachedEl.className = "good";
        }
    }
    catch (err) {
        if (err.name !== "AbortError") {
            breachedEl.textContent = "не удалось проверить (сеть недоступна)";
        }
    }
}
function render() {
    const password = input.value;
    const result = analyze(password);
    scoreLabel.textContent = password ? result.label : "Введите пароль";
    entropyVal.textContent = password ? `${result.entropyBits} бит` : "—";
    segments.forEach((seg, i) => {
        seg.className = "seg" + (password && i <= result.score ? ` on s${result.score}` : "");
    });
    for (const [key, el] of Object.entries(checkEls)) {
        const ok = result.checks[key];
        el.classList.toggle("ok", Boolean(password) && ok);
        el.classList.toggle("fail", Boolean(password) && !ok);
    }
    tipsEl.innerHTML = "";
    for (const tip of result.tips) {
        const li = document.createElement("li");
        li.textContent = tip;
        tipsEl.appendChild(li);
    }
    if (!password) {
        breachedEl.textContent = "—";
        breachedEl.className = "";
        return;
    }
    window.clearTimeout(debounce);
    debounce = window.setTimeout(() => void checkHibp(password), 350);
}
input.addEventListener("input", render);
toggle.addEventListener("change", () => {
    input.type = toggle.checked ? "text" : "password";
});
render();
