/**
 * SM4 分组密码（GB/T 32907-2016）
 * 本项目依据公开标准独立实现，未复制任何第三方源码。
 * 支持 ECB / CBC 模式，默认 PKCS#7 填充，默认输出小写十六进制字符串。
 */
(function (global) {
    'use strict';

    const SBOX = new Uint8Array([
        0xd6, 0x90, 0xe9, 0xfe, 0xcc, 0xe1, 0x3d, 0xb7, 0x16, 0xb6, 0x14, 0xc2, 0x28, 0xfb, 0x2c, 0x05,
        0x2b, 0x67, 0x9a, 0x76, 0x2a, 0xbe, 0x04, 0xc3, 0xaa, 0x44, 0x13, 0x26, 0x49, 0x86, 0x06, 0x99,
        0x9c, 0x42, 0x50, 0xf4, 0x91, 0xef, 0x98, 0x7a, 0x33, 0x54, 0x0b, 0x43, 0xed, 0xcf, 0xac, 0x62,
        0xe4, 0xb3, 0x1c, 0xa9, 0xc9, 0x08, 0xe8, 0x95, 0x80, 0xdf, 0x94, 0xfa, 0x75, 0x8f, 0x3f, 0xa6,
        0x47, 0x07, 0xa7, 0xfc, 0xf3, 0x73, 0x17, 0xba, 0x83, 0x59, 0x3c, 0x19, 0xe6, 0x85, 0x4f, 0xa8,
        0x68, 0x6b, 0x81, 0xb2, 0x71, 0x64, 0xda, 0x8b, 0xf8, 0xeb, 0x0f, 0x4b, 0x70, 0x56, 0x9d, 0x35,
        0x1e, 0x24, 0x0e, 0x5e, 0x63, 0x58, 0xd1, 0xa2, 0x25, 0x22, 0x7c, 0x3b, 0x01, 0x21, 0x78, 0x87,
        0xd4, 0x00, 0x46, 0x57, 0x9f, 0xd3, 0x27, 0x52, 0x4c, 0x36, 0x02, 0xe7, 0xa0, 0xc4, 0xc8, 0x9e,
        0xea, 0xbf, 0x8a, 0xd2, 0x40, 0xc7, 0x38, 0xb5, 0xa3, 0xf7, 0xf2, 0xce, 0xf9, 0x61, 0x15, 0xa1,
        0xe0, 0xae, 0x5d, 0xa4, 0x9b, 0x34, 0x1a, 0x55, 0xad, 0x93, 0x32, 0x30, 0xf5, 0x8c, 0xb1, 0xe3,
        0x1d, 0xf6, 0xe2, 0x2e, 0x82, 0x66, 0xca, 0x60, 0xc0, 0x29, 0x23, 0xab, 0x0d, 0x53, 0x4e, 0x6f,
        0xd5, 0xdb, 0x37, 0x45, 0xde, 0xfd, 0x8e, 0x2f, 0x03, 0xff, 0x6a, 0x72, 0x6d, 0x6c, 0x5b, 0x51,
        0x8d, 0x1b, 0xaf, 0x92, 0xbb, 0xdd, 0xbc, 0x7f, 0x11, 0xd9, 0x5c, 0x41, 0x1f, 0x10, 0x5a, 0xd8,
        0x0a, 0xc1, 0x31, 0x88, 0xa5, 0xcd, 0x7b, 0xbd, 0x2d, 0x74, 0xd0, 0x12, 0xb8, 0xe5, 0xb4, 0xb0,
        0x89, 0x69, 0x97, 0x4a, 0x0c, 0x96, 0x77, 0x7e, 0x65, 0xb9, 0xf1, 0x09, 0xc5, 0x6e, 0xc6, 0x84,
        0x18, 0xf0, 0x7d, 0xec, 0x3a, 0xdc, 0x4d, 0x20, 0x79, 0xee, 0x5f, 0x3e, 0xd7, 0xcb, 0x39, 0x48
    ]);

    const FK = [0xa3b1bac6, 0x56aa3350, 0x677d9197, 0xb27022dc];
    const CK = [
        0x00070e15, 0x1c232a31, 0x383f464d, 0x545b6269,
        0x70777e85, 0x8c939aa1, 0xa8afb6bd, 0xc4cbd2d9,
        0xe0e7eef5, 0xfc030a11, 0x181f262d, 0x343b4249,
        0x50575e65, 0x6c737a81, 0x888f969d, 0xa4abb2b9,
        0xc0c7ced5, 0xdce3eaf1, 0xf8ff060d, 0x141b2229,
        0x30373e45, 0x4c535a61, 0x686f767d, 0x848b9299,
        0xa0a7aeb5, 0xbcc3cad1, 0xd8dfe6ed, 0xf4fb0209,
        0x10171e25, 0x2c333a41, 0x484f565d, 0x646b7279
    ];

    function rotl(x, n) {
        n &= 31;
        return ((x << n) | (x >>> (32 - n))) >>> 0;
    }

    function tau(a) {
        return (
            (SBOX[(a >>> 24) & 0xff] << 24) |
            (SBOX[(a >>> 16) & 0xff] << 16) |
            (SBOX[(a >>> 8) & 0xff] << 8) |
            SBOX[a & 0xff]
        ) >>> 0;
    }

    function lTransform(b) {
        return (b ^ rotl(b, 2) ^ rotl(b, 10) ^ rotl(b, 18) ^ rotl(b, 24)) >>> 0;
    }

    function lPrimeTransform(b) {
        return (b ^ rotl(b, 13) ^ rotl(b, 23)) >>> 0;
    }

    function expandKey(keyBytes) {
        var mk = new Uint32Array(4);
        for (var i = 0; i < 4; i++) {
            mk[i] = ((keyBytes[i * 4] << 24) | (keyBytes[i * 4 + 1] << 16) |
                (keyBytes[i * 4 + 2] << 8) | keyBytes[i * 4 + 3]) >>> 0;
        }
        var k = new Uint32Array(36);
        var rk = new Uint32Array(32);
        for (i = 0; i < 4; i++) k[i] = (mk[i] ^ FK[i]) >>> 0;
        for (i = 0; i < 32; i++) {
            k[i + 4] = (k[i] ^ lPrimeTransform(tau((k[i + 1] ^ k[i + 2] ^ k[i + 3] ^ CK[i]) >>> 0))) >>> 0;
            rk[i] = k[i + 4];
        }
        return rk;
    }

    function cryptBlock(inputWords, rk) {
        var x = new Uint32Array(36);
        for (var i = 0; i < 4; i++) x[i] = inputWords[i] >>> 0;
        for (i = 0; i < 32; i++) {
            var t = (x[i + 1] ^ x[i + 2] ^ x[i + 3] ^ rk[i]) >>> 0;
            x[i + 4] = (x[i] ^ lTransform(tau(t))) >>> 0;
        }
        return [x[35], x[34], x[33], x[32]];
    }

    function toBytes(input) {
        if (input instanceof Uint8Array) return new Uint8Array(input);
        if (ArrayBuffer.isView(input)) return new Uint8Array(input.buffer.slice(input.byteOffset, input.byteOffset + input.byteLength));
        if (input instanceof ArrayBuffer) return new Uint8Array(input.slice(0));
        if (Array.isArray(input)) return Uint8Array.from(input, function (b) { return b & 0xff; });
        var text = input == null ? '' : String(input);
        if (typeof TextEncoder !== 'undefined') {
            return new TextEncoder().encode(text);
        }
        var utf8 = unescape(encodeURIComponent(text));
        var out = new Uint8Array(utf8.length);
        for (var j = 0; j < utf8.length; j++) out[j] = utf8.charCodeAt(j);
        return out;
    }

    function hexToBytes(hex, expectedLen, label) {
        var h = String(hex == null ? '' : hex).trim().replace(/[\s:]/g, '').toLowerCase();
        if (h.indexOf('0x') === 0) h = h.slice(2);
        if (!/^[0-9a-f]*$/.test(h) || h.length % 2 !== 0) {
            throw new Error(label + ' 必须是十六进制字符串');
        }
        if (expectedLen && h.length !== expectedLen) {
            throw new Error(label + ' 长度应为 ' + expectedLen + ' 位十六进制');
        }
        var out = new Uint8Array(h.length / 2);
        for (var i = 0; i < out.length; i++) {
            out[i] = parseInt(h.substr(i * 2, 2), 16);
        }
        return out;
    }

    function bytesToHex(bytes) {
        var s = '';
        for (var i = 0; i < bytes.length; i++) {
            s += ('0' + bytes[i].toString(16)).slice(-2);
        }
        return s;
    }

    function bytesToWords(bytes) {
        var words = new Uint32Array(4);
        for (var i = 0; i < 4; i++) {
            words[i] = ((bytes[i * 4] << 24) | (bytes[i * 4 + 1] << 16) |
                (bytes[i * 4 + 2] << 8) | bytes[i * 4 + 3]) >>> 0;
        }
        return words;
    }

    function wordsToBytes(words) {
        var out = new Uint8Array(16);
        for (var i = 0; i < 4; i++) {
            out[i * 4] = (words[i] >>> 24) & 0xff;
            out[i * 4 + 1] = (words[i] >>> 16) & 0xff;
            out[i * 4 + 2] = (words[i] >>> 8) & 0xff;
            out[i * 4 + 3] = words[i] & 0xff;
        }
        return out;
    }

    function xorBlock(a, b) {
        var out = new Uint8Array(16);
        for (var i = 0; i < 16; i++) out[i] = a[i] ^ b[i];
        return out;
    }

    function normalizeMode(options) {
        var opts = options || {};
        var mode = String(opts.mode == null ? 'ecb' : opts.mode).toLowerCase();
        if (mode !== 'ecb' && mode !== 'cbc') {
            throw new Error('SM4 仅支持 ecb / cbc 模式，收到: ' + mode);
        }
        var iv = null;
        if (mode === 'cbc') {
            iv = hexToBytes(opts.iv, 32, 'IV');
        }
        return {
            mode: mode,
            iv: iv,
            padding: String(opts.padding == null ? 'pkcs#7' : opts.padding).toLowerCase(),
            output: String(opts.output == null ? 'string' : opts.output).toLowerCase()
        };
    }

    function pkcs7Pad(data) {
        var padLen = 16 - (data.length % 16);
        var out = new Uint8Array(data.length + padLen);
        out.set(data, 0);
        out.fill(padLen, data.length);
        return out;
    }

    function pkcs7Unpad(data) {
        if (data.length === 0 || data.length % 16 !== 0) {
            throw new Error('SM4 解密失败：密文长度不是 16 字节的整数倍');
        }
        var padLen = data[data.length - 1];
        if (padLen < 1 || padLen > 16) {
            throw new Error('SM4 解密失败：PKCS#7 填充无效（密钥、IV 或模式可能不匹配）');
        }
        for (var i = data.length - padLen; i < data.length; i++) {
            if (data[i] !== padLen) {
                throw new Error('SM4 解密失败：PKCS#7 填充无效（密钥、IV 或模式可能不匹配）');
            }
        }
        return data.slice(0, data.length - padLen);
    }

    function utf8Decode(bytes) {
        if (typeof TextDecoder !== 'undefined') {
            return new TextDecoder('utf-8').decode(bytes);
        }
        return decodeURIComponent(escape(String.fromCharCode.apply(null, bytes)));
    }

    function processBlocks(blocks, rk, mode, iv, decrypt) {
        var blockCount = blocks.length / 16;
        var out = new Uint8Array(blocks.length);
        var chain = iv ? new Uint8Array(iv) : null;
        for (var b = 0; b < blockCount; b++) {
            var start = b * 16;
            var block = blocks.subarray(start, start + 16);
            var input = block;
            if (mode === 'cbc' && decrypt) {
                var prevCipher = b === 0 ? iv : blocks.subarray(start - 16, start);
                var decWords = cryptBlock(bytesToWords(block), rk);
                var decBytes = wordsToBytes(decWords);
                out.set(xorBlock(decBytes, prevCipher), start);
            } else if (mode === 'cbc') {
                out.set(wordsToBytes(cryptBlock(bytesToWords(xorBlock(block, chain)), rk)), start);
                chain = out.subarray(start, start + 16);
            } else {
                out.set(wordsToBytes(cryptBlock(bytesToWords(input), rk)), start);
            }
        }
        return out;
    }

    function encrypt(plaintext, key, options) {
        var cfg = normalizeMode(options);
        var keyBytes = hexToBytes(key, 32, 'SM4 密钥');
        var data = toBytes(plaintext);
        var padded = cfg.padding === 'none' ? data : pkcs7Pad(data);
        if (padded.length === 0 || padded.length % 16 !== 0) {
            throw new Error('SM4 加密失败：数据长度必须是 16 字节的整数倍（或启用填充）');
        }
        var rk = expandKey(keyBytes);
        var result = processBlocks(padded, rk, cfg.mode, cfg.iv, false);
        return cfg.output === 'array' ? Array.from(result) : bytesToHex(result);
    }

    function decrypt(ciphertext, key, options) {
        var cfg = normalizeMode(options);
        var keyBytes = hexToBytes(key, 32, 'SM4 密钥');
        var cipherBytes;
        if (typeof ciphertext === 'string') {
            cipherBytes = hexToBytes(ciphertext, null, 'SM4 密文');
        } else {
            cipherBytes = toBytes(ciphertext);
        }
        if (cipherBytes.length === 0 || cipherBytes.length % 16 !== 0) {
            throw new Error('SM4 解密失败：密文长度必须是 16 字节的整数倍');
        }
        var rk = expandKey(keyBytes).slice().reverse();
        var result = processBlocks(cipherBytes, rk, cfg.mode, cfg.iv, true);
        if (cfg.padding !== 'none') result = pkcs7Unpad(result);
        return cfg.output === 'array' ? Array.from(result) : utf8Decode(result);
    }

    global.sm4 = {
        encrypt: encrypt,
        decrypt: decrypt
    };
})(typeof window !== 'undefined' ? window : this);
