/**
 * SM3 杂凑算法（GB/T 32905-2016）
 * 本项目依据公开标准独立实现，未复制任何第三方源码。
 * 输入：字符串（UTF-8）、字节数组（Array / Uint8Array）
 * 输出：64 位小写十六进制字符串
 */
(function (global) {
    'use strict';

    const IV = [
        0x7380166f, 0x4914b2b9, 0x172442d7, 0xda8a0600,
        0xa96f30bc, 0x163138aa, 0xe38dee4d, 0xb0fb0e4e
    ];

    function rotl(x, n) {
        n &= 31;
        return ((x << n) | (x >>> (32 - n))) >>> 0;
    }

    function p0(x) {
        return (x ^ rotl(x, 9) ^ rotl(x, 17)) >>> 0;
    }

    function p1(x) {
        return (x ^ rotl(x, 15) ^ rotl(x, 23)) >>> 0;
    }

    function toBytes(input) {
        if (input instanceof Uint8Array) return new Uint8Array(input);
        if (input instanceof ArrayBuffer) return new Uint8Array(input.slice(0));
        if (Array.isArray(input)) return Uint8Array.from(input, function (b) { return b & 0xff; });
        var text = input == null ? '' : String(input);
        if (typeof TextEncoder !== 'undefined') {
            return new TextEncoder().encode(text);
        }
        var utf8 = unescape(encodeURIComponent(text));
        var out = new Uint8Array(utf8.length);
        for (var i = 0; i < utf8.length; i++) out[i] = utf8.charCodeAt(i);
        return out;
    }

    function compress(state, block, offset) {
        var w = new Uint32Array(68);
        var w1 = new Uint32Array(64);
        var i;
        for (i = 0; i < 16; i++) {
            var j = offset + i * 4;
            w[i] = ((block[j] << 24) | (block[j + 1] << 16) | (block[j + 2] << 8) | block[j + 3]) >>> 0;
        }
        for (i = 16; i < 68; i++) {
            var x = (w[i - 16] ^ w[i - 9] ^ rotl(w[i - 3], 15)) >>> 0;
            w[i] = (p1(x) ^ rotl(w[i - 13], 7) ^ w[i - 6]) >>> 0;
        }
        for (i = 0; i < 64; i++) {
            w1[i] = (w[i] ^ w[i + 4]) >>> 0;
        }

        var a = state[0], b = state[1], c = state[2], d = state[3];
        var e = state[4], f = state[5], g = state[6], h = state[7];

        for (var round = 0; round < 64; round++) {
            var t = round < 16 ? 0x79cc4519 : 0x7a879d8a;
            var a12 = rotl(a, 12);
            var ss1 = rotl((a12 + e + rotl(t, round)) >>> 0, 7);
            var ss2 = (ss1 ^ a12) >>> 0;
            var ff = round < 16
                ? (a ^ b ^ c)
                : ((a & b) | (a & c) | (b & c));
            var gg = round < 16
                ? (e ^ f ^ g)
                : ((e & f) | ((~e) & g));
            var tt1 = ((ff >>> 0) + d + ss2 + w1[round]) >>> 0;
            var tt2 = ((gg >>> 0) + h + ss1 + w[round]) >>> 0;

            d = c;
            c = rotl(b, 9);
            b = a;
            a = tt1;
            h = g;
            g = rotl(f, 19);
            f = e;
            e = p0(tt2);
        }

        state[0] = (state[0] ^ a) >>> 0;
        state[1] = (state[1] ^ b) >>> 0;
        state[2] = (state[2] ^ c) >>> 0;
        state[3] = (state[3] ^ d) >>> 0;
        state[4] = (state[4] ^ e) >>> 0;
        state[5] = (state[5] ^ f) >>> 0;
        state[6] = (state[6] ^ g) >>> 0;
        state[7] = (state[7] ^ h) >>> 0;
    }

    function pad(bytes) {
        var len = bytes.length;
        var total = ((len + 9 + 63) & ~63);
        var out = new Uint8Array(total);
        out.set(bytes, 0);
        out[len] = 0x80;
        var bitLenHigh = Math.floor(len / 0x20000000);
        var bitLenLow = (len << 3) >>> 0;
        var p = total - 8;
        out[p] = (bitLenHigh >>> 24) & 0xff;
        out[p + 1] = (bitLenHigh >>> 16) & 0xff;
        out[p + 2] = (bitLenHigh >>> 8) & 0xff;
        out[p + 3] = bitLenHigh & 0xff;
        out[p + 4] = (bitLenLow >>> 24) & 0xff;
        out[p + 5] = (bitLenLow >>> 16) & 0xff;
        out[p + 6] = (bitLenLow >>> 8) & 0xff;
        out[p + 7] = bitLenLow & 0xff;
        return out;
    }

    function digest(input) {
        var bytes = toBytes(input);
        var data = pad(bytes);
        var state = new Uint32Array(IV);
        for (var off = 0; off < data.length; off += 64) {
            compress(state, data, off);
        }
        var hex = '';
        for (var i = 0; i < 8; i++) {
            hex += ('00000000' + state[i].toString(16)).slice(-8);
        }
        return hex;
    }

    function sm3(input) {
        return digest(input);
    }

    global.sm3 = sm3;
})(typeof window !== 'undefined' ? window : this);
