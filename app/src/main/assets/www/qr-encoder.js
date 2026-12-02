/**
 * Pure JavaScript ISO/IEC 18004 QR Code Encoder (Byte mode, EC Level M, Versions 1-10).
 * 100% offline, zero dependencies, generates genuine scannable QR codes with Reed-Solomon
 * GF(256) error correction, proper finder/alignment/timing/format/version patterns, and
 * optimal mask penalty selection.
 */
(function (global) {
    'use strict';

    // GF(256) lookup tables for primitive polynomial x^8 + x^4 + x^3 + x^2 + 1 (0x11D)
    const GF_EXP = new Uint8Array(512);
    const GF_LOG = new Uint8Array(256);
    (function initGalois() {
        let x = 1;
        for (let i = 0; i < 255; i++) {
            GF_EXP[i] = x;
            GF_LOG[x] = i;
            x <<= 1;
            if (x & 0x100) x ^= 0x11D;
        }
        for (let i = 255; i < 512; i++) {
            GF_EXP[i] = GF_EXP[i - 255];
        }
    })();

    function gfMul(a, b) {
        if (a === 0 || b === 0) return 0;
        return GF_EXP[GF_LOG[a] + GF_LOG[b]];
    }

    function rsGeneratorPoly(degree) {
        let poly = [1];
        for (let i = 0; i < degree; i++) {
            const next = new Array(poly.length + 1).fill(0);
            const root = GF_EXP[i];
            for (let j = 0; j < poly.length; j++) {
                next[j] ^= poly[j];
                next[j + 1] ^= gfMul(poly[j], root);
            }
            poly = next;
        }
        return poly;
    }

    function rsRemainder(data, ecCount) {
        const gen = rsGeneratorPoly(ecCount);
        const rem = new Array(ecCount).fill(0);
        for (let i = 0; i < data.length; i++) {
            const factor = data[i] ^ rem[0];
            for (let j = 0; j < ecCount - 1; j++) {
                rem[j] = rem[j + 1];
            }
            rem[ecCount - 1] = 0;
            if (factor !== 0) {
                for (let j = 0; j < ecCount; j++) {
                    rem[j] ^= gfMul(gen[j + 1], factor);
                }
            }
        }
        return rem;
    }

    // EC Level M table (ISO/IEC 18004 Table 9):
    // [totalDataCodewords, ecPerBlock, g1Blocks, g1Data, g2Blocks, g2Data]
    const VERSION_M = [
        null,
        [16, 10, 1, 16, 0, 0],   // V1  (21x21)
        [28, 16, 1, 28, 0, 0],   // V2  (25x25)
        [44, 26, 1, 44, 0, 0],   // V3  (29x29)
        [64, 18, 2, 32, 0, 0],   // V4  (33x33)
        [86, 24, 2, 43, 0, 0],   // V5  (37x37)
        [108, 16, 4, 27, 0, 0],  // V6  (41x41)
        [124, 18, 4, 31, 0, 0],  // V7  (45x45)
        [154, 22, 2, 38, 2, 39], // V8  (49x49)
        [182, 22, 3, 36, 2, 37], // V9  (53x53)
        [216, 26, 4, 43, 1, 44]  // V10 (57x57)
    ];

    const ALIGN_POS = [
        null,
        [],
        [6, 18],
        [6, 22],
        [6, 26],
        [6, 30],
        [6, 34],
        [6, 22, 38],
        [6, 24, 42],
        [6, 26, 46],
        [6, 28, 50]
    ];

    function utf8Encode(str) {
        if (typeof TextEncoder !== 'undefined') {
            return Array.from(new TextEncoder().encode(str));
        }
        const out = [];
        for (let i = 0; i < str.length; i++) {
            let c = str.charCodeAt(i);
            if (c < 0x80) {
                out.push(c);
            } else if (c < 0x800) {
                out.push(0xC0 | (c >> 6), 0x80 | (c & 0x3F));
            } else {
                out.push(0xE0 | (c >> 12), 0x80 | ((c >> 6) & 0x3F), 0x80 | (c & 0x3F));
            }
        }
        return out;
    }

    function pickVersion(byteLen) {
        for (let v = 1; v <= 10; v++) {
            const totalData = VERSION_M[v][0];
            const headerBits = 4 + (v <= 9 ? 8 : 16);
            if (headerBits + byteLen * 8 <= totalData * 8) {
                return v;
            }
        }
        return 10;
    }

    function buildCodewords(bytes, ver) {
        const spec = VERSION_M[ver];
        const totalData = spec[0];
        const ecPerBlock = spec[1];
        const g1Blocks = spec[2];
        const g1Data = spec[3];
        const g2Blocks = spec[4];
        const g2Data = spec[5];

        const maxBytes = totalData - (ver <= 9 ? 2 : 3);
        const payload = bytes.length > maxBytes ? bytes.slice(0, maxBytes) : bytes;

        const bits = [];
        function pushBits(val, len) {
            for (let i = len - 1; i >= 0; i--) {
                bits.push((val >>> i) & 1);
            }
        }

        // Mode 0100 (Byte)
        pushBits(0b0100, 4);
        pushBits(payload.length, ver <= 9 ? 8 : 16);
        for (let i = 0; i < payload.length; i++) {
            pushBits(payload[i], 8);
        }

        const totalDataBits = totalData * 8;
        const term = Math.min(4, totalDataBits - bits.length);
        for (let i = 0; i < term; i++) bits.push(0);
        while (bits.length % 8 !== 0) bits.push(0);

        const dataCodewords = [];
        for (let i = 0; i < bits.length; i += 8) {
            let b = 0;
            for (let j = 0; j < 8; j++) b = (b << 1) | bits[i + j];
            dataCodewords.push(b);
        }

        const pads = [0xEC, 0x11];
        let pIdx = 0;
        while (dataCodewords.length < totalData) {
            dataCodewords.push(pads[pIdx & 1]);
            pIdx++;
        }

        // Split into Reed-Solomon blocks
        const dataBlocks = [];
        const ecBlocks = [];
        let offset = 0;
        for (let i = 0; i < g1Blocks; i++) {
            const blk = dataCodewords.slice(offset, offset + g1Data);
            offset += g1Data;
            dataBlocks.push(blk);
            ecBlocks.push(rsRemainder(blk, ecPerBlock));
        }
        for (let i = 0; i < g2Blocks; i++) {
            const blk = dataCodewords.slice(offset, offset + g2Data);
            offset += g2Data;
            dataBlocks.push(blk);
            ecBlocks.push(rsRemainder(blk, ecPerBlock));
        }

        // Interleave data codewords, then EC codewords
        const out = [];
        const maxDataLen = Math.max(g1Data, g2Data);
        for (let i = 0; i < maxDataLen; i++) {
            for (let b = 0; b < dataBlocks.length; b++) {
                if (i < dataBlocks[b].length) out.push(dataBlocks[b][i]);
            }
        }
        for (let i = 0; i < ecPerBlock; i++) {
            for (let b = 0; b < ecBlocks.length; b++) {
                out.push(ecBlocks[b][i]);
            }
        }
        return out;
    }

    function formatInfoBits(mask) {
        // EC Level M = 00 (0)
        const data = mask & 7;
        let rem = data << 10;
        for (let i = 4; i >= 0; i--) {
            if ((rem >>> (i + 10)) & 1) rem ^= 0x537 << i;
        }
        return ((data << 10) | rem) ^ 0x5412;
    }

    function versionInfoBits(ver) {
        let d = ver << 12;
        for (let i = 5; i >= 0; i--) {
            if ((d >>> (i + 12)) & 1) d ^= 0x1F25 << i;
        }
        return (ver << 12) | d;
    }

    function maskCondition(mask, r, c) {
        switch (mask) {
            case 0: return ((r + c) % 2) === 0;
            case 1: return (r % 2) === 0;
            case 2: return (c % 3) === 0;
            case 3: return ((r + c) % 3) === 0;
            case 4: return ((Math.floor(r / 2) + Math.floor(c / 3)) % 2) === 0;
            case 5: return (((r * c) % 2) + ((r * c) % 3)) === 0;
            case 6: return ((((r * c) % 2) + ((r * c) % 3)) % 2) === 0;
            case 7: return ((((r + c) % 2) + ((r * c) % 3)) % 2) === 0;
            default: return false;
        }
    }

    function buildBaseMatrix(ver) {
        const size = ver * 4 + 17;
        const modules = Array.from({ length: size }, () => new Uint8Array(size));
        const isFunc = Array.from({ length: size }, () => new Uint8Array(size));

        function setFunc(r, c, dark) {
            if (r >= 0 && r < size && c >= 0 && c < size) {
                modules[r][c] = dark ? 1 : 0;
                isFunc[r][c] = 1;
            }
        }

        function drawFinder(top, left) {
            for (let r = -1; r <= 7; r++) {
                for (let c = -1; c <= 7; c++) {
                    const rr = top + r;
                    const cc = left + c;
                    if (rr < 0 || rr >= size || cc < 0 || cc >= size) continue;
                    const inOuter = r >= 0 && r <= 6 && c >= 0 && c <= 6;
                    const border = r === 0 || r === 6 || c === 0 || c === 6;
                    const core = r >= 2 && r <= 4 && c >= 2 && c <= 4;
                    setFunc(rr, cc, inOuter && (border || core));
                }
            }
        }

        drawFinder(0, 0);
        drawFinder(0, size - 7);
        drawFinder(size - 7, 0);

        // Alignment patterns
        const pos = ALIGN_POS[ver];
        for (let i = 0; i < pos.length; i++) {
            for (let j = 0; j < pos.length; j++) {
                const ar = pos[i];
                const ac = pos[j];
                if ((ar < 9 && ac < 9) || (ar < 9 && ac > size - 10) || (ar > size - 10 && ac < 9)) {
                    continue;
                }
                for (let dr = -2; dr <= 2; dr++) {
                    for (let dc = -2; dc <= 2; dc++) {
                        setFunc(ar + dr, ac + dc, Math.max(Math.abs(dr), Math.abs(dc)) !== 1);
                    }
                }
            }
        }

        // Timing patterns
        for (let i = 8; i < size - 8; i++) {
            if (!isFunc[6][i]) setFunc(6, i, (i % 2) === 0);
            if (!isFunc[i][6]) setFunc(i, 6, (i % 2) === 0);
        }

        // Dark module
        setFunc(size - 8, 8, true);

        // Reserve format info cells
        for (let i = 0; i <= 8; i++) {
            if (i !== 6) {
                isFunc[8][i] = 1;
                isFunc[i][8] = 1;
            }
        }
        for (let i = 0; i < 8; i++) {
            isFunc[8][size - 1 - i] = 1;
            if (i < 7) isFunc[size - 1 - i][8] = 1;
        }

        // Version info (V7+)
        if (ver >= 7) {
            const vBits = versionInfoBits(ver);
            for (let i = 0; i < 18; i++) {
                const bit = ((vBits >>> i) & 1) === 1;
                const a = Math.floor(i / 3);
                const b = size - 11 + (i % 3);
                setFunc(b, a, bit);
                setFunc(a, b, bit);
            }
        }

        return { size, modules, isFunc };
    }

    function writeFormatBits(modules, size, mask) {
        const bits = formatInfoBits(mask);
        // Copy 1: around top-left
        const topLeftCoords = [
            [8, 0], [8, 1], [8, 2], [8, 3], [8, 4], [8, 5], [8, 7], [8, 8],
            [7, 8], [5, 8], [4, 8], [3, 8], [2, 8], [1, 8], [0, 8]
        ];
        for (let i = 0; i < 15; i++) {
            const bit = (bits >>> (14 - i)) & 1;
            modules[topLeftCoords[i][0]][topLeftCoords[i][1]] = bit;
        }
        // Copy 2: bottom-left (bits 14..8) and top-right (bits 7..0)
        for (let i = 0; i < 7; i++) {
            modules[size - 1 - i][8] = (bits >>> (14 - i)) & 1;
        }
        for (let i = 0; i < 8; i++) {
            modules[8][size - 8 + i] = (bits >>> (7 - i)) & 1;
        }
    }

    function placeDataBits(modules, isFunc, size, codewords) {
        let bitIdx = 0;
        const totalBits = codewords.length * 8;
        let up = true;

        for (let col = size - 1; col >= 1; col -= 2) {
            if (col === 6) col = 5;
            for (let step = 0; step < size; step++) {
                const row = up ? (size - 1 - step) : step;
                for (let dx = 0; dx < 2; dx++) {
                    const c = col - dx;
                    if (!isFunc[row][c]) {
                        let bit = 0;
                        if (bitIdx < totalBits) {
                            bit = (codewords[bitIdx >>> 3] >>> (7 - (bitIdx & 7))) & 1;
                        }
                        modules[row][c] = bit;
                        bitIdx++;
                    }
                }
            }
            up = !up;
        }
    }

    function scorePenalty(modules, size) {
        let penalty = 0;
        // Rule 1: 5+ consecutive same-color modules in row or col
        for (let r = 0; r < size; r++) {
            let run = 1;
            for (let c = 1; c < size; c++) {
                if (modules[r][c] === modules[r][c - 1]) {
                    run++;
                } else {
                    if (run >= 5) penalty += 3 + (run - 5);
                    run = 1;
                }
            }
            if (run >= 5) penalty += 3 + (run - 5);
        }
        for (let c = 0; c < size; c++) {
            let run = 1;
            for (let r = 1; r < size; r++) {
                if (modules[r][c] === modules[r - 1][c]) {
                    run++;
                } else {
                    if (run >= 5) penalty += 3 + (run - 5);
                    run = 1;
                }
            }
            if (run >= 5) penalty += 3 + (run - 5);
        }
        // Rule 2: 2x2 blocks of same color
        for (let r = 0; r < size - 1; r++) {
            for (let c = 0; c < size - 1; c++) {
                const v = modules[r][c];
                if (v === modules[r][c + 1] && v === modules[r + 1][c] && v === modules[r + 1][c + 1]) {
                    penalty += 3;
                }
            }
        }
        // Rule 4: balance of dark modules
        let dark = 0;
        for (let r = 0; r < size; r++) {
            for (let c = 0; c < size; c++) {
                if (modules[r][c]) dark++;
            }
        }
        const pct = (dark * 100) / (size * size);
        penalty += Math.floor(Math.abs(pct - 50) / 5) * 10;
        return penalty;
    }

    function encode(text) {
        const bytes = utf8Encode(String(text || ''));
        const ver = pickVersion(bytes.length);
        const codewords = buildCodewords(bytes, ver);
        const base = buildBaseMatrix(ver);
        placeDataBits(base.modules, base.isFunc, base.size, codewords);

        let bestMask = 0;
        let bestPenalty = Infinity;
        let bestModules = null;

        for (let mask = 0; mask < 8; mask++) {
            const copy = base.modules.map(row => new Uint8Array(row));
            for (let r = 0; r < base.size; r++) {
                for (let c = 0; c < base.size; c++) {
                    if (!base.isFunc[r][c] && maskCondition(mask, r, c)) {
                        copy[r][c] ^= 1;
                    }
                }
            }
            writeFormatBits(copy, base.size, mask);
            const p = scorePenalty(copy, base.size);
            if (p < bestPenalty) {
                bestPenalty = p;
                bestMask = mask;
                bestModules = copy;
            }
        }

        return { version: ver, size: base.size, mask: bestMask, modules: bestModules };
    }

    function drawToCanvas(canvas, text) {
        if (!canvas || !text) return false;
        const qr = encode(text);
        const quiet = 4;
        const total = qr.size + quiet * 2;
        const scale = Math.max(4, Math.floor(240 / total));
        const pxSize = total * scale;

        canvas.width = pxSize;
        canvas.height = pxSize;
        const ctx = canvas.getContext('2d');
        ctx.imageSmoothingEnabled = false;
        ctx.fillStyle = '#FFFFFF';
        ctx.fillRect(0, 0, pxSize, pxSize);
        ctx.fillStyle = '#000000';

        for (let r = 0; r < qr.size; r++) {
            for (let c = 0; c < qr.size; c++) {
                if (qr.modules[r][c]) {
                    ctx.fillRect((c + quiet) * scale, (r + quiet) * scale, scale, scale);
                }
            }
        }
        return true;
    }

    global.CipherQr = {
        encode: encode,
        drawToCanvas: drawToCanvas
    };
})(window);
