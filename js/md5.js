/**
 * MD5 消息摘要算法（RFC 1321）
 * 本项目依据公开规范独立实现，未复制任何第三方源码。
 * 输入：字符串（UTF-8）、字节数组（Array / Uint8Array）
 * 输出：32 位小写十六进制字符串
 */
(function (global) {
    'use strict';

    const SHIFTS = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
        5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
        4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
        6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21
    ];

    const TABLE = new Uint32Array(64);
    for (let i = 0; i < 64; i++) {
        TABLE[i] = Math.floor(Math.abs(Math.sin(i + 1)) * 0x100000000) >>> 0;
    }

    const HELPER = {
        rotl: function (x, n) {
            return ((x << n) | (x >>> (32 - n))) >>> 0;
        },
        toBytes: function (input) {
            if (input instanceof Uint8Array) return new Uint8Array(input);
            if (input instanceof ArrayBuffer) return new Uint8Array(input.slice(0));
            if (Array.isArray(input)) return Uint8Array.from(input, function (b) { return b & 0xff; });
            const text = input == null ? '' : String(input);
            return new TextEncoder().encode(text);
        },
        pad: function (bytes) {
            const len = bytes.length;
            const total = ((len + 8) >> 6) * 64 + 64;
            const out = new Uint8Array(total);
            out.set(bytes, 0);
            out[len] = 0x80;
            const view = new DataView(out.buffer);
            const bitLen = len * 8;
            view.setUint32(total - 8, bitLen >>> 0, true);
            view.setUint32(total - 4, Math.floor(bitLen / 0x100000000), true);
            return out;
        }
    };

    function digest(input) {
        const data = HELPER.pad(HELPER.toBytes(input));
        const view = new DataView(data.buffer);
        let a0 = 0x67452301;
        let b0 = 0xefcdab89;
        let c0 = 0x98badcfe;
        let d0 = 0x10325476;

        for (let block = 0; block < data.length; block += 64) {
            const words = new Uint32Array(16);
            for (let i = 0; i < 16; i++) {
                words[i] = view.getUint32(block + i * 4, true);
            }
            let a = a0, b = b0, c = c0, d = d0;
            for (let i = 0; i < 64; i++) {
                let f, g;
                if (i < 16) {
                    f = (b & c) | ((~b) & d);
                    g = i;
                } else if (i < 32) {
                    f = (d & b) | ((~d) & c);
                    g = (5 * i + 1) % 16;
                } else if (i < 48) {
                    f = b ^ c ^ d;
                    g = (3 * i + 5) % 16;
                } else {
                    f = c ^ (b | (~d));
                    g = (7 * i) % 16;
                }
                const sum = (a + (f >>> 0) + TABLE[i] + words[g]) >>> 0;
                a = d;
                d = c;
                c = b;
                b = (b + HELPER.rotl(sum, SHIFTS[i])) >>> 0;
            }
            a0 = (a0 + a) >>> 0;
            b0 = (b0 + b) >>> 0;
            c0 = (c0 + c) >>> 0;
            d0 = (d0 + d) >>> 0;
        }

        function littleEndianHex(word) {
            let s = '';
            for (let i = 0; i < 4; i++) {
                s += ('0' + ((word >>> (i * 8)) & 0xff).toString(16)).slice(-2);
            }
            return s;
        }
        return littleEndianHex(a0) + littleEndianHex(b0) + littleEndianHex(c0) + littleEndianHex(d0);
    }

    function md5(input) {
        return digest(input);
    }

    global.md5 = md5;
    if (typeof module !== 'undefined' && module.exports) {
        module.exports = md5;
    }
})(typeof window !== 'undefined' ? window : this);
