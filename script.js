// =============================
// Helpers and Classical Ciphers
// =============================

const ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";

function cleanText(text) {
    return (text || "")
        .toUpperCase()
        .split("")
        .filter(ch => ALPHABET.includes(ch))
        .join("");
}

function modInverse(a, m = 26) {
    a = ((a % m) + m) % m;
    for (let x = 1; x < m; x++) {
        if ((a * x) % m === 1) return x;
    }
    return null;
}

// --- Caesar ---

function caesarEncrypt(plaintext, key) {
    const pt = cleanText(plaintext);
    let res = "";
    for (const ch of pt) {
        const idx = (ALPHABET.indexOf(ch) + key) % 26;
        res += ALPHABET[idx];
    }
    return res;
}

function caesarDecrypt(ciphertext, key) {
    const ct = cleanText(ciphertext);
    let res = "";
    for (const ch of ct) {
        const idx = (ALPHABET.indexOf(ch) - key + 26) % 26;
        res += ALPHABET[idx];
    }
    return res;
}

function caesarBruteforce(ciphertext) {
    const ct = cleanText(ciphertext);
    let lines = [];
    for (let key = 0; key < 26; key++) {
        const pt = caesarDecrypt(ct, key);
        lines.push(`Key ${key.toString().padStart(2, " ")}: ${pt}`);
    }
    return lines.join("\n");
}

// --- Multiplicative ---

function multiplicativeEncrypt(plaintext, key) {
    const pt = cleanText(plaintext);
    let res = "";
    for (const ch of pt) {
        const x = ALPHABET.indexOf(ch);
        const y = (key * x) % 26;
        res += ALPHABET[y];
    }
    return res;
}

function multiplicativeDecrypt(ciphertext, key) {
    const inv = modInverse(key, 26);
    if (inv === null) throw new Error("Key has no inverse mod 26 (must be coprime to 26).");
    const ct = cleanText(ciphertext);
    let res = "";
    for (const ch of ct) {
        const y = ALPHABET.indexOf(ch);
        const x = (inv * y) % 26;
        res += ALPHABET[x];
    }
    return res;
}

// --- Affine ---

function affineEncrypt(plaintext, a, b) {
    if (modInverse(a, 26) === null) throw new Error("Key m must be coprime to 26.");
    const pt = cleanText(plaintext);
    let res = "";
    for (const ch of pt) {
        const x = ALPHABET.indexOf(ch);
        const y = (a * x + b) % 26;
        res += ALPHABET[y];
    }
    return res;
}

function affineDecrypt(ciphertext, a, b) {
    const invA = modInverse(a, 26);
    if (invA === null) throw new Error("Key m must be coprime to 26.");
    const ct = cleanText(ciphertext);
    let res = "";
    for (const ch of ct) {
        const y = ALPHABET.indexOf(ch);
        const x = (invA * (y - b)) % 26;
        const idx = ((x % 26) + 26) % 26;
        res += ALPHABET[idx];
    }
    return res;
}

// --- Vigenere ---

function vigenereEncrypt(plaintext, key) {
    const pt = cleanText(plaintext);
    key = cleanText(key);
    if (!key) throw new Error("Keyword must contain at least one letter.");
    let res = "";
    for (let i = 0; i < pt.length; i++) {
        const ch = pt[i];
        const k = key[i % key.length];
        const shift = ALPHABET.indexOf(k);
        const idx = (ALPHABET.indexOf(ch) + shift) % 26;
        res += ALPHABET[idx];
    }
    return res;
}

function vigenereDecrypt(ciphertext, key) {
    const ct = cleanText(ciphertext);
    key = cleanText(key);
    if (!key) throw new Error("Keyword must contain at least one letter.");
    let res = "";
    for (let i = 0; i < ct.length; i++) {
        const ch = ct[i];
        const k = key[i % key.length];
        const shift = ALPHABET.indexOf(k);
        const idx = (ALPHABET.indexOf(ch) - shift + 26) % 26;
        res += ALPHABET[idx];
    }
    return res;
}

// --- Autokey ---

function autokeyEncrypt(plaintext, key) {
    const pt = cleanText(plaintext);
    let baseKey = cleanText(key);
    if (!baseKey) throw new Error("Keyword must contain at least one letter.");
    const fullKey = baseKey + pt;
    let res = "";
    for (let i = 0; i < pt.length; i++) {
        const ch = pt[i];
        const k = fullKey[i];
        const shift = ALPHABET.indexOf(k);
        const idx = (ALPHABET.indexOf(ch) + shift) % 26;
        res += ALPHABET[idx];
    }
    return res;
}

function autokeyDecrypt(ciphertext, key) {
    const ct = cleanText(ciphertext);
    let baseKey = cleanText(key).split("");
    if (baseKey.length === 0) throw new Error("Keyword must contain at least one letter.");
    let res = [];
    for (let i = 0; i < ct.length; i++) {
        let k;
        if (i < baseKey.length) {
            k = baseKey[i];
        } else {
            k = res[i - baseKey.length];
        }
        const shift = ALPHABET.indexOf(k);
        const idx = (ALPHABET.indexOf(ct[i]) - shift + 26) % 26;
        const pch = ALPHABET[idx];
        res.push(pch);
    }
    return res.join("");
}

// --- Playfair ---

function playfairGenerateKeySquare(key) {
    key = cleanText(key).replace(/J/g, "I");
    const used = new Set();
    const square = [];
    for (const ch of (key + ALPHABET)) {
        if (ch === "J") continue;
        if (!used.has(ch)) {
            used.add(ch);
            square.push(ch);
        }
    }
    const matrix = [];
    for (let i = 0; i < 25; i += 5) {
        matrix.push(square.slice(i, i + 5));
    }
    return matrix;
}

function playfairFindPos(matrix, ch) {
    if (ch === "J") ch = "I";
    for (let r = 0; r < 5; r++) {
        for (let c = 0; c < 5; c++) {
            if (matrix[r][c] === ch) return [r, c];
        }
    }
    throw new Error("Character not in matrix");
}

function playfairPrepareText(text) {
    text = cleanText(text).replace(/J/g, "I");
    const pairs = [];
    let i = 0;
    while (i < text.length) {
        const a = text[i];
        if (i + 1 < text.length) {
            const b = text[i + 1];
            if (a === b) {
                pairs.push(a + "X");
                i += 1;
            } else {
                pairs.push(a + b);
                i += 2;
            }
        } else {
            pairs.push(a + "X");
            i += 1;
        }
    }
    return pairs;
}

function playfairEncrypt(plaintext, key) {
    const matrix = playfairGenerateKeySquare(key);
    const pairs = playfairPrepareText(plaintext);
    let res = "";
    for (const pair of pairs) {
        const a = pair[0], b = pair[1];
        const [r1, c1] = playfairFindPos(matrix, a);
        const [r2, c2] = playfairFindPos(matrix, b);
        if (r1 === r2) {
            res += matrix[r1][(c1 + 1) % 5];
            res += matrix[r2][(c2 + 1) % 5];
        } else if (c1 === c2) {
            res += matrix[(r1 + 1) % 5][c1];
            res += matrix[(r2 + 1) % 5][c2];
        } else {
            res += matrix[r1][c2];
            res += matrix[r2][c1];
        }
    }
    return res;
}

function playfairDecrypt(ciphertext, key) {
    const matrix = playfairGenerateKeySquare(key);
    let res = "";
    for (let i = 0; i < ciphertext.length; i += 2) {
        const a = ciphertext[i];
        const b = ciphertext[i + 1];
        const [r1, c1] = playfairFindPos(matrix, a);
        const [r2, c2] = playfairFindPos(matrix, b);
        if (r1 === r2) {
            res += matrix[r1][(c1 + 4) % 5]; // -1 mod 5
            res += matrix[r2][(c2 + 4) % 5];
        } else if (c1 === c2) {
            res += matrix[(r1 + 4) % 5][c1];
            res += matrix[(r2 + 4) % 5][c2];
        } else {
            res += matrix[r1][c2];
            res += matrix[r2][c1];
        }
    }
    return res;
}

// --- Columnar Transposition ---

function columnOrderFromKey(key) {
    key = (key || "").toUpperCase();
    const pairs = key.split("").map((ch, idx) => ({ ch, idx }));
    pairs.sort((a, b) => {
        if (a.ch < b.ch) return -1;
        if (a.ch > b.ch) return 1;
        return a.idx - b.idx; // stable for ties
    });
    const order = new Array(key.length);
    pairs.forEach((p, newPos) => {
        order[p.idx] = newPos;
    });
    return order;
}

function columnarEncrypt(plaintext, key) {
    key = (key || "").toUpperCase();
    if (!key.length) throw new Error("Keyword must not be empty.");
    const order = columnOrderFromKey(key);
    let pt = cleanText(plaintext);
    const cols = key.length;
    const rows = Math.ceil(pt.length / cols);
    pt = pt.padEnd(rows * cols, "X");
    const matrix = [];
    for (let r = 0; r < rows; r++) {
        matrix.push(pt.slice(r * cols, (r + 1) * cols).split(""));
    }
    let ciphertext = "";
    const colIndices = [...Array(cols).keys()];
    colIndices.sort((a, b) => order[a] - order[b]);
    for (const colIdx of colIndices) {
        for (let r = 0; r < rows; r++) {
            ciphertext += matrix[r][colIdx];
        }
    }
    return ciphertext;
}

function columnarDecrypt(ciphertext, key) {
    key = (key || "").toUpperCase();
    if (!key.length) throw new Error("Keyword must not be empty.");
    const order = columnOrderFromKey(key);
    const cols = key.length;
    const rows = Math.ceil(ciphertext.length / cols);
    const matrix = Array.from({ length: rows }, () => Array(cols).fill(""));
    let cIndex = 0;
    const colIndices = [...Array(cols).keys()];
    colIndices.sort((a, b) => order[a] - order[b]);
    for (const colIdx of colIndices) {
        for (let r = 0; r < rows; r++) {
            if (cIndex < ciphertext.length) {
                matrix[r][colIdx] = ciphertext[cIndex++];
            }
        }
    }
    let plaintext = "";
    for (let r = 0; r < rows; r++) {
        plaintext += matrix[r].join("");
    }
    return plaintext;
}

// =============================
//  Bletchley Park Baudot + XOR
// =============================

const BAUDOT_ENC = {
    'A': '11000', 'B': '10011', 'C': '01110', 'D': '10010',
    'E': '10000', 'F': '10110', 'G': '01011', 'H': '00101',
    'I': '01100', 'J': '11010', 'K': '11110', 'L': '01001',
    'M': '00111', 'N': '00110', 'O': '00011', 'P': '01101',
    'Q': '11101', 'R': '01010', 'S': '10100', 'T': '00001',
    'U': '11100', 'V': '01111', 'W': '11001', 'X': '10111',
    'Y': '10101', 'Z': '10001',
    '3': '00010', '4': '01000', '5': '11011',
    '8': '11111', '9': '00100',
    '/': '00000'
};

const BAUDOT_DEC = {};
for (const [k, v] of Object.entries(BAUDOT_ENC)) {
    BAUDOT_DEC[v] = k;
}

function baudotEncode(text) {
    text = (text || "").toUpperCase();
    let res = "";
    for (const ch of text) {
        if (BAUDOT_ENC[ch]) {
            res += BAUDOT_ENC[ch];
        }
    }
    return res;
}

function baudotDecode(bits) {
    bits = (bits || "").replace(/\s+/g, "");
    let res = "";
    for (let i = 0; i < bits.length; i += 5) {
        const chunk = bits.slice(i, i + 5);
        if (chunk.length < 5) break;
        res += BAUDOT_DEC[chunk] || "?";
    }
    return res;
}

function xorBitstrings(a, b) {
    a = (a || "").replace(/\s+/g, "");
    b = (b || "").replace(/\s+/g, "");
    const L = Math.min(a.length, b.length);
    let res = "";
    for (let i = 0; i < L; i++) {
        res += (a[i] !== b[i]) ? "1" : "0";
    }
    return res;
}

function baudotKnownPlainAttack(cipher1Bits, cipher2Bits, knownPlain1) {
    const p1Bits = baudotEncode(knownPlain1);
    const L = Math.min(
        cipher1Bits.replace(/\s+/g, "").length,
        cipher2Bits.replace(/\s+/g, "").length,
        p1Bits.length
    );
    let c1 = cipher1Bits.replace(/\s+/g, "").slice(0, L);
    let c2 = cipher2Bits.replace(/\s+/g, "").slice(0, L);
    const p1 = p1Bits.slice(0, L);
    const keyBits = xorBitstrings(c1, p1);
    const p2Bits = xorBitstrings(c2, keyBits);
    const recovered = baudotDecode(p2Bits);
    return recovered;
}

// =============================
//  UI Wiring
// =============================

document.addEventListener("DOMContentLoaded", () => {
    // Tabs
    const tabButtons = document.querySelectorAll(".tab-button");
    const tabContents = document.querySelectorAll(".tab-content");

    tabButtons.forEach(btn => {
        btn.addEventListener("click", () => {
            const tab = btn.dataset.tab;
            tabButtons.forEach(b => b.classList.remove("active"));
            tabContents.forEach(sec => sec.classList.remove("active"));
            btn.classList.add("active");
            document.getElementById(tab).classList.add("active");
        });
    });

    // Classical cipher controls
    const cipherSelect = document.getElementById("cipherSelect");
    const modeSelect = document.getElementById("modeSelect");
    const key1Wrapper = document.getElementById("key1Wrapper");
    const key2Wrapper = document.getElementById("key2Wrapper");
    const key1Label = document.getElementById("key1Label");
    const key2Label = document.getElementById("key2Label");
    const key1Input = document.getElementById("key1Input");
    const key2Input = document.getElementById("key2Input");
    const inputText = document.getElementById("inputText");
    const outputClassical = document.getElementById("outputClassical");
    const runClassical = document.getElementById("runClassical");

    function updateKeyFields() {
        const cipher = cipherSelect.value.toLowerCase();
        const mode = modeSelect.value;

        // Hide both by default
        key1Wrapper.classList.add("hidden");
        key2Wrapper.classList.add("hidden");
        key1Input.value = "";
        key2Input.value = "";

        if (cipher === "caesar") {
            if (mode === "Bruteforce (Caesar only)") {
                // no keys
                return;
            }
            key1Wrapper.classList.remove("hidden");
            key1Label.textContent = "Key";
            key1Input.placeholder = "Integer shift 0–25";
            return;
        }

        if (cipher === "multiplicative") {
            key1Wrapper.classList.remove("hidden");
            key1Label.textContent = "Key";
            key1Input.placeholder = "Integer m (coprime to 26)";
            return;
        }

        if (cipher === "affine") {
            key1Wrapper.classList.remove("hidden");
            key2Wrapper.classList.remove("hidden");
            key1Label.textContent = "Key m";
            key2Label.textContent = "Key a";
            key1Input.placeholder = "Integer m (coprime to 26)";
            key2Input.placeholder = "Integer a (additive)";
            return;
        }

        if (["vigenere", "autokey", "playfair", "columnar"].includes(cipher)) {
            key1Wrapper.classList.remove("hidden");
            key1Label.textContent = "Keyword";
            key1Input.placeholder = "Alphabetic keyword / phrase";
            return;
        }
    }


    cipherSelect.addEventListener("change", updateKeyFields);
    modeSelect.addEventListener("change", updateKeyFields);
    updateKeyFields();

    runClassical.addEventListener("click", () => {
        const cipher = cipherSelect.value.toLowerCase();
        const mode = modeSelect.value;
        const text = inputText.value || "";
        const k1 = key1Input.value || "";
        const k2 = key2Input.value || "";
        try {
            let result = "";
            if (cipher === "caesar") {
                if (mode === "Bruteforce (Caesar only)") {
                    result = caesarBruteforce(text);
                } else {
                    const key = parseInt(k1, 10);
                    if (Number.isNaN(key)) throw new Error("Key must be an integer.");
                    if (mode === "Encrypt") result = caesarEncrypt(text, key);
                    else result = caesarDecrypt(text, key);
                }
            } else if (cipher === "multiplicative") {
                const key = parseInt(k1, 10);
                if (Number.isNaN(key)) throw new Error("Key must be an integer.");
                if (mode === "Encrypt") result = multiplicativeEncrypt(text, key);
                else result = multiplicativeDecrypt(text, key);
            } else if (cipher === "affine") {
                const m = parseInt(k1, 10);
                const a = parseInt(k2, 10);
                if (Number.isNaN(m) || Number.isNaN(a)) {
                    throw new Error("Both Key m and Key a must be integers.");
                }
                if (mode === "Encrypt") result = affineEncrypt(text, m, a);
                else result = affineDecrypt(text, m, a);
            } else if (cipher === "vigenere") {
                if (mode === "Encrypt") result = vigenereEncrypt(text, k1);
                else result = vigenereDecrypt(text, k1);
            } else if (cipher === "autokey") {
                if (mode === "Encrypt") result = autokeyEncrypt(text, k1);
                else result = autokeyDecrypt(text, k1);
            } else if (cipher === "playfair") {
                if (mode === "Encrypt") result = playfairEncrypt(text, k1);
                else result = playfairDecrypt(text, k1);
            } else if (cipher === "columnar") {
                if (mode === "Encrypt") result = columnarEncrypt(text, k1);
                else result = columnarDecrypt(text, k1);
            } else {
                result = "Unknown cipher.";
            }
            outputClassical.value = result;
        } catch (e) {
            outputClassical.value = "Error: " + e.message;
        }
    });

    // Baudot wiring
    const baudotOp = document.getElementById("baudotOp");
    const text1 = document.getElementById("text1");
    const text2 = document.getElementById("text2");
    const bits1 = document.getElementById("bits1");
    const bits2 = document.getElementById("bits2");
    const outputBaudot = document.getElementById("outputBaudot");
    const runBaudot = document.getElementById("runBaudot");

    const text1Wrapper = document.getElementById("text1Wrapper");
    const text2Wrapper = document.getElementById("text2Wrapper");
    const bits1Wrapper = document.getElementById("bits1Wrapper");
    const bits2Wrapper = document.getElementById("bits2Wrapper");

    function updateBaudotFields() {
        const op = baudotOp.value;

        // Hide all fields first
        text1Wrapper.classList.add("hidden");
        text2Wrapper.classList.add("hidden");
        bits1Wrapper.classList.add("hidden");
        bits2Wrapper.classList.add("hidden");

        if (op === "Encode text to Baudot bits") {
            text1Wrapper.classList.remove("hidden");

        } else if (op === "Decode Baudot bits to text") {
            bits1Wrapper.classList.remove("hidden");

        } else if (op === "XOR two Baudot bitstrings") {
            bits1Wrapper.classList.remove("hidden");
            bits2Wrapper.classList.remove("hidden");

        } else if (op === "Two-time pad known-plaintext attack") {
            text1Wrapper.classList.remove("hidden");
            bits1Wrapper.classList.remove("hidden");
            bits2Wrapper.classList.remove("hidden");
        }
    }

    baudotOp.addEventListener("change", updateBaudotFields);
    updateBaudotFields();



    runBaudot.addEventListener("click", () => {
        const op = baudotOp.value;
        const t1 = text1.value || "";
        const t2 = text2.value || "";
        const b1 = bits1.value || "";
        const b2 = bits2.value || "";
        try {
            let result = "";
            if (op === "Encode text to Baudot bits") {
                if (!t1) throw new Error("Enter text in Text 1.");
                result = baudotEncode(t1);
            } else if (op === "Decode Baudot bits to text") {
                if (!b1) throw new Error("Enter a 5-bit string in Bits 1.");
                result = baudotDecode(b1);
            } else if (op === "XOR two Baudot bitstrings") {
                if (!b1 || !b2) throw new Error("Enter both Bits 1 and Bits 2.");
                const bitsResult = xorBitstrings(b1, b2);
                const decoded = baudotDecode(bitsResult);
                result = bitsResult + "\nDecoded (Baudot): " + decoded;
            }

            else if (op === "Two-time pad known-plaintext attack") {
                if (!t1 || !b1 || !b2) {
                    throw new Error("Need Text 1 (P1) and both ciphertext bitstrings (Bits 1 = C1, Bits 2 = C2).");
                }
                const rec = baudotKnownPlainAttack(b1, b2, t1);
                result = "Recovered P2 (approx): " + rec;
            } else {
                result = "Unknown operation.";
            }
            outputBaudot.value = result;
        } catch (e) {
            outputBaudot.value = "Error: " + e.message;
        }
    });
});
