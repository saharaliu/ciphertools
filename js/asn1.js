/**
 * ASN.1 DER / PEM / 摘要基础库（证书工具自研底层）
 * 依据 ITU-T X.690（DER 编码规则）、RFC 5280、FIPS 180-4 等公开规范独立实现，
 * 未复制任何第三方源码。挂载到全局 PKI.asn1 / PKI.util / PKI.digest。
 */
(function (global) {
    'use strict';
    const PKI = global.PKI = global.PKI || {};

    const CLASS = { UNIVERSAL: 0, APPLICATION: 1, CONTEXT: 2, PRIVATE: 3 };
    const TAG = {
        BOOLEAN: 1, INTEGER: 2, BITSTRING: 3, OCTETSTRING: 4, NULL: 5, OID: 6,
        UTF8STRING: 12, SEQUENCE: 16, SET: 17, PRINTABLESTRING: 19, T61STRING: 20,
        IA5STRING: 22, UTCTIME: 23, GENERALIZEDTIME: 24, VISIBLESTRING: 26,
        UNIVERSALSTRING: 28, BMPSTRING: 30
    };

    // ---------- 字节与编码工具 ----------

    function utf8ToBytes(text) {
        return new TextEncoder().encode(text == null ? '' : String(text));
    }

    function bytesToUtf8(bytes) {
        return new TextDecoder('utf-8').decode(bytes);
    }

    function bytesToHex(bytes, upper) {
        let s = '';
        for (let i = 0; i < bytes.length; i++) {
            s += ('0' + bytes[i].toString(16)).slice(-2);
        }
        return upper ? s.toUpperCase() : s;
    }

    function hexToBytes(hex) {
        let h = String(hex == null ? '' : hex).trim().replace(/[\s:]/g, '');
        if (/^0x/i.test(h)) h = h.slice(2);
        if (!/^[0-9a-fA-F]*$/.test(h)) throw new Error('非法十六进制字符串');
        if (h.length % 2 === 1) h = '0' + h;
        const out = new Uint8Array(h.length / 2);
        for (let i = 0; i < out.length; i++) out[i] = parseInt(h.substr(i * 2, 2), 16);
        return out;
    }

    function concatBytes(parts) {
        let total = 0;
        for (let i = 0; i < parts.length; i++) total += parts[i].length;
        const out = new Uint8Array(total);
        let off = 0;
        for (let i = 0; i < parts.length; i++) {
            out.set(parts[i], off);
            off += parts[i].length;
        }
        return out;
    }

    function bytesToBase64(bytes) {
        let bin = '';
        const chunk = 0x8000;
        for (let i = 0; i < bytes.length; i += chunk) {
            bin += String.fromCharCode.apply(null, bytes.subarray(i, Math.min(i + chunk, bytes.length)));
        }
        return btoa(bin);
    }

    function base64ToBytes(text) {
        const s = String(text == null ? '' : text).replace(/\s+/g, '');
        if (!/^[A-Za-z0-9+/]*={0,2}$/.test(s)) throw new Error('非法 Base64 字符串');
        let bin;
        try {
            bin = atob(s);
        } catch (e) {
            throw new Error('Base64 解码失败');
        }
        const out = new Uint8Array(bin.length);
        for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
        return out;
    }

    function randomBytes(n) {
        if (!global.crypto || typeof global.crypto.getRandomValues !== 'function') {
            throw new Error('当前环境缺少安全随机数源 crypto.getRandomValues');
        }
        const out = new Uint8Array(n);
        for (let off = 0; off < n; off += 65536) {
            global.crypto.getRandomValues(out.subarray(off, Math.min(off + 65536, n)));
        }
        return out;
    }

    function pemDecode(text) {
        const out = [];
        const re = /-----BEGIN ([^-]+)-----([\s\S]*?)-----END \1-----/g;
        let m;
        while ((m = re.exec(String(text == null ? '' : text)))) {
            const type = m[1].trim().replace(/-----\s*$/, '');
            const lines = m[2].replace(/\r/g, '').split('\n');
            const headers = {};
            let i = 0;
            while (i < lines.length) {
                const line = lines[i];
                if (/^[A-Za-z0-9-]+\s*:\s*.+$/.test(line)) {
                    const idx = line.indexOf(':');
                    headers[line.slice(0, idx).trim()] = line.slice(idx + 1).trim();
                    i++;
                } else if (line.trim() === '') {
                    i++;
                    if (Object.keys(headers).length) break;
                } else {
                    break;
                }
            }
            const body = lines.slice(i).join('').replace(/\s+/g, '');
            out.push({ type: type, headers: headers, body: base64ToBytes(body) });
        }
        return out;
    }

    function pemEncode(type, der, headers) {
        const lines = ['-----BEGIN ' + type + '-----'];
        if (headers) {
            Object.keys(headers).forEach(function (k) {
                lines.push(k + ': ' + headers[k]);
            });
            lines.push('');
        }
        const b64 = bytesToBase64(der);
        for (let i = 0; i < b64.length; i += 64) {
            lines.push(b64.slice(i, i + 64));
        }
        lines.push('-----END ' + type + '-----');
        return lines.join('\n') + '\n';
    }

    // ---------- ASN.1 DER ----------

    function create(cls, tag, constructed, value) {
        return {
            cls: cls,
            tag: tag,
            constructed: !!constructed,
            value: value,
            raw: null
        };
    }

    function parseDer(input) {
        let bytes;
        if (input instanceof Uint8Array) bytes = input;
        else if (typeof input === 'string') bytes = hexToBytes(input);
        else throw new Error('ASN.1 输入必须是字节数组或十六进制字符串');
        let pos = 0;

        function parseNode() {
            const start = pos;
            if (pos >= bytes.length) throw new Error('ASN.1 数据越界');
            const first = bytes[pos++];
            const cls = (first >> 6) & 0x03;
            const constructed = (first & 0x20) !== 0;
            let tag = first & 0x1f;
            if (tag === 0x1f) {
                tag = 0;
                let more = true;
                let guard = 0;
                while (more) {
                    if (pos >= bytes.length) throw new Error('ASN.1 标签越界');
                    const b = bytes[pos++];
                    tag = (tag << 7) | (b & 0x7f);
                    more = (b & 0x80) !== 0;
                    if (++guard > 6) throw new Error('ASN.1 标签过长');
                }
            }
            if (pos >= bytes.length) throw new Error('ASN.1 缺少长度字段');
            let lenByte = bytes[pos++];
            let len;
            if (lenByte === 0x80) {
                throw new Error('ASN.1 不支持不定长编码');
            } else if (lenByte & 0x80) {
                const n = lenByte & 0x7f;
                if (n === 0 || n > 6) throw new Error('ASN.1 长度字段非法');
                len = 0;
                for (let i = 0; i < n; i++) {
                    if (pos >= bytes.length) throw new Error('ASN.1 长度越界');
                    len = len * 256 + bytes[pos++];
                }
            } else {
                len = lenByte;
            }
            if (pos + len > bytes.length) throw new Error('ASN.1 内容越界');
            let value;
            if (constructed) {
                const end = pos + len;
                const children = [];
                while (pos < end) {
                    children.push(parseNode());
                    if (pos > end) throw new Error('ASN.1 子节点越界');
                }
                if (pos !== end) throw new Error('ASN.1 子节点未对齐');
                value = children;
            } else {
                value = bytes.slice(pos, pos + len);
                pos += len;
            }
            return {
                cls: cls,
                tag: tag,
                constructed: constructed,
                value: value,
                raw: bytes.slice(start, pos)
            };
        }

        const node = parseNode();
        if (pos !== bytes.length) throw new Error('ASN.1 末尾存在多余数据');
        return node;
    }

    function encodeLength(len) {
        if (len < 0x80) return [len];
        const arr = [];
        let n = len;
        while (n > 0) {
            arr.unshift(n & 0xff);
            n = Math.floor(n / 256);
        }
        return [0x80 | arr.length].concat(arr);
    }

    function toDer(node) {
        const out = [];
        const first = (node.cls << 6) | (node.constructed ? 0x20 : 0) | (node.tag < 31 ? node.tag : 0x1f);
        out.push(first);
        if (node.tag >= 31) {
            const tagBytes = [];
            let t = node.tag;
            tagBytes.unshift(t & 0x7f);
            t >>= 7;
            while (t > 0) {
                tagBytes.unshift((t & 0x7f) | 0x80);
                t >>= 7;
            }
            for (let i = 0; i < tagBytes.length; i++) out.push(tagBytes[i]);
        }
        let content;
        if (node.constructed) {
            content = [];
            for (let i = 0; i < node.value.length; i++) {
                const child = toDer(node.value[i]);
                for (let j = 0; j < child.length; j++) content.push(child[j]);
            }
        } else {
            const v = node.value instanceof Uint8Array ? node.value : hexToBytes(node.value || '');
            content = Array.from(v);
        }
        const lenBytes = encodeLength(content.length);
        for (let i = 0; i < lenBytes.length; i++) out.push(lenBytes[i]);
        for (let i = 0; i < content.length; i++) out.push(content[i]);
        return Uint8Array.from(out);
    }

    function nodeBytes(node) {
        return node && node.raw ? node.raw : null;
    }

    function subIdBytes(v) {
        const arr = [v & 0x7f];
        let n = Math.floor(v / 128);
        while (n > 0) {
            arr.unshift((n & 0x7f) | 0x80);
            n = Math.floor(n / 128);
        }
        return arr;
    }

    function oidToBytes(oid) {
        const parts = String(oid == null ? '' : oid).trim().split('.').map(function (x) { return parseInt(x, 10); });
        if (parts.length < 2 || parts.some(function (x) { return isNaN(x) || x < 0; })) {
            throw new Error('非法 OID: ' + oid);
        }
        let out = subIdBytes(parts[0] * 40 + parts[1]);
        for (let i = 2; i < parts.length; i++) {
            out = out.concat(subIdBytes(parts[i]));
        }
        return Uint8Array.from(out);
    }

    function bytesToOid(bytes) {
        if (!bytes || !bytes.length) throw new Error('OID 内容为空');
        const first = bytes[0];
        let a = first < 40 ? 0 : first < 80 ? 1 : 2;
        let b = first - a * 40;
        const parts = [a, b];
        let value = 0;
        for (let i = 1; i < bytes.length; i++) {
            value = value * 128 + (bytes[i] & 0x7f);
            if ((bytes[i] & 0x80) === 0) {
                parts.push(value);
                value = 0;
            }
        }
        return parts.join('.');
    }

    // ---------- ASN.1 节点构造 ----------

    function seq(children) {
        return create(CLASS.UNIVERSAL, TAG.SEQUENCE, true, children || []);
    }

    function setOf(children) {
        return create(CLASS.UNIVERSAL, TAG.SET, true, children || []);
    }

    function integer(value) {
        let v = typeof value === 'bigint' ? value : BigInt(value);
        if (v < 0n) throw new Error('ASN.1 INTEGER 不能为负');
        let hex = v.toString(16);
        if (hex.length % 2 === 1) hex = '0' + hex;
        let bytes = hexToBytes(hex);
        if (bytes[0] & 0x80) {
            const tmp = new Uint8Array(bytes.length + 1);
            tmp[0] = 0;
            tmp.set(bytes, 1);
            bytes = tmp;
        }
        return create(CLASS.UNIVERSAL, TAG.INTEGER, false, bytes);
    }

    function integerFromBytes(bytes) {
        let b = bytes instanceof Uint8Array ? bytes : hexToBytes(bytes);
        if (b.length > 1 && b[0] === 0 && !(b[1] & 0x80)) b = b.slice(1);
        return create(CLASS.UNIVERSAL, TAG.INTEGER, false, b);
    }

    function boolNode(value) {
        return create(CLASS.UNIVERSAL, TAG.BOOLEAN, false, new Uint8Array([value ? 0xff : 0x00]));
    }

    function nullNode() {
        return create(CLASS.UNIVERSAL, TAG.NULL, false, new Uint8Array(0));
    }

    function octetString(bytes) {
        return create(CLASS.UNIVERSAL, TAG.OCTETSTRING, false, bytes instanceof Uint8Array ? bytes : hexToBytes(bytes));
    }

    function bitString(contentBytes, unusedBits) {
        const out = new Uint8Array(1 + contentBytes.length);
        out[0] = unusedBits || 0;
        out.set(contentBytes, 1);
        return create(CLASS.UNIVERSAL, TAG.BITSTRING, false, out);
    }

    function oidNode(oid) {
        return create(CLASS.UNIVERSAL, TAG.OID, false, oidToBytes(oid));
    }

    function stringNode(tag, text) {
        const s = String(text == null ? '' : text);
        let bytes;
        if (tag === TAG.BMPSTRING) {
            bytes = new Uint8Array(s.length * 2);
            for (let i = 0; i < s.length; i++) {
                const c = s.charCodeAt(i);
                bytes[i * 2] = (c >>> 8) & 0xff;
                bytes[i * 2 + 1] = c & 0xff;
            }
        } else if (tag === TAG.UNIVERSALSTRING) {
            bytes = new Uint8Array(s.length * 4);
            for (let i = 0; i < s.length; i++) {
                const c = s.charCodeAt(i);
                bytes[i * 4] = 0; bytes[i * 4 + 1] = 0;
                bytes[i * 4 + 2] = (c >>> 8) & 0xff; bytes[i * 4 + 3] = c & 0xff;
            }
        } else if (tag === TAG.T61STRING) {
            bytes = new Uint8Array(s.length);
            for (let i = 0; i < s.length; i++) bytes[i] = s.charCodeAt(i) & 0xff;
        } else {
            bytes = utf8ToBytes(s);
        }
        return create(CLASS.UNIVERSAL, tag, false, bytes);
    }

    function decodeString(node) {
        if (!node) return '';
        const bytes = node.value instanceof Uint8Array ? node.value : new Uint8Array(0);
        if (node.tag === TAG.BMPSTRING) {
            let s = '';
            for (let i = 0; i + 1 < bytes.length; i += 2) s += String.fromCharCode((bytes[i] << 8) | bytes[i + 1]);
            return s;
        }
        if (node.tag === TAG.UNIVERSALSTRING) {
            let s = '';
            for (let i = 0; i + 3 < bytes.length; i += 4) {
                s += String.fromCharCode(((bytes[i + 2] << 8) | bytes[i + 3]));
            }
            return s;
        }
        if (node.tag === TAG.T61STRING) {
            let s = '';
            for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
            return s;
        }
        return bytesToUtf8(bytes);
    }

    function toBigInt(bytes) {
        if (!bytes || bytes.length === 0) return 0n;
        return BigInt('0x' + bytesToHex(bytes));
    }

    function intValue(node) {
        if (!node || node.tag !== TAG.INTEGER) throw new Error('ASN.1 节点不是 INTEGER');
        const b = node.value;
        return b.length ? BigInt('0x' + bytesToHex(b)) : 0n;
    }

    function bitStringValue(node) {
        if (!node || node.tag !== TAG.BITSTRING) throw new Error('ASN.1 节点不是 BIT STRING');
        return node.value.length ? node.value.slice(1) : new Uint8Array(0);
    }

    function padNum(n, width) {
        return String(n).padStart(width, '0');
    }

    function timeNode(date) {
        const d = date instanceof Date ? date : new Date(date);
        const y = d.getUTCFullYear();
        const mm = padNum(d.getUTCMonth() + 1, 2);
        const dd = padNum(d.getUTCDate(), 2);
        const hh = padNum(d.getUTCHours(), 2);
        const mi = padNum(d.getUTCMinutes(), 2);
        const ss = padNum(d.getUTCSeconds(), 2);
        if (y >= 1950 && y <= 2049) {
            return create(CLASS.UNIVERSAL, TAG.UTCTIME, false, utf8ToBytes(padNum(y % 100, 2) + mm + dd + hh + mi + ss + 'Z'));
        }
        return create(CLASS.UNIVERSAL, TAG.GENERALIZEDTIME, false, utf8ToBytes(y + mm + dd + hh + mi + ss + 'Z'));
    }

    function parseTimeNode(node) {
        if (!node || (node.tag !== TAG.UTCTIME && node.tag !== TAG.GENERALIZEDTIME)) {
            throw new Error('ASN.1 节点不是时间类型');
        }
        const s = bytesToUtf8(node.value).trim();
        let y, rest;
        let m;
        if (node.tag === TAG.UTCTIME) {
            m = s.match(/^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})?(Z|[+-]\d{4})?$/);
            if (!m) throw new Error('UTCTime 格式非法: ' + s);
            const yy = parseInt(m[1], 10);
            y = yy >= 50 ? 1900 + yy : 2000 + yy;
            rest = m.slice(2);
        } else {
            m = s.match(/^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})?(?:[.,]\d+)?(Z|[+-]\d{4})?$/);
            if (!m) throw new Error('GeneralizedTime 格式非法: ' + s);
            y = parseInt(m[1], 10);
            rest = m.slice(2);
        }
        const mo = parseInt(rest[0], 10);
        const dd = parseInt(rest[1], 10);
        const hh = parseInt(rest[2], 10);
        const mi = parseInt(rest[3], 10);
        const ss = rest[4] ? parseInt(rest[4], 10) : 0;
        const tz = rest[5] || 'Z';
        const d = new Date(0);
        d.setUTCFullYear(y, mo - 1, dd);
        d.setUTCHours(hh, mi, ss, 0);
        if (tz !== 'Z') {
            const sign = tz[0] === '+' ? 1 : -1;
            const oh = parseInt(tz.slice(1, 3), 10);
            const om = parseInt(tz.slice(3, 5), 10);
            d.setTime(d.getTime() - sign * (oh * 60 + om) * 60000);
        }
        return d;
    }

    // ---------- 摘要算法（同步自研实现） ----------

    function padMessage(bytes, blockSize, lengthBytes) {
        const len = bytes.length;
        const total = Math.ceil((len + 1 + lengthBytes) / blockSize) * blockSize;
        const out = new Uint8Array(total);
        out.set(bytes, 0);
        out[len] = 0x80;
        const view = new DataView(out.buffer);
        const bitLen = len * 8;
        if (lengthBytes === 8) {
            view.setUint32(total - 8, Math.floor(bitLen / 0x100000000), false);
            view.setUint32(total - 4, bitLen >>> 0, false);
        } else {
            view.setUint32(total - 4, bitLen >>> 0, false);
        }
        return out;
    }

    function rotr32(x, n) {
        return ((x >>> n) | (x << (32 - n))) >>> 0;
    }

    function sha1(input) {
        const bytes = input instanceof Uint8Array ? input : utf8ToBytes(input);
        const data = padMessage(bytes, 64, 8);
        const view = new DataView(data.buffer);
        let h0 = 0x67452301, h1 = 0xEFCDAB89, h2 = 0x98BADCFE, h3 = 0x10325476, h4 = 0xC3D2E1F0;
        const w = new Uint32Array(80);
        for (let off = 0; off < data.length; off += 64) {
            for (let i = 0; i < 16; i++) w[i] = view.getUint32(off + i * 4, false);
            for (let i = 16; i < 80; i++) {
                w[i] = (((w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]) << 1) |
                    ((w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]) >>> 31)) >>> 0;
            }
            let a = h0, b = h1, c = h2, d = h3, e = h4;
            for (let i = 0; i < 80; i++) {
                let f, k;
                if (i < 20) { f = (b & c) | ((~b) & d); k = 0x5A827999; }
                else if (i < 40) { f = b ^ c ^ d; k = 0x6ED9EBA1; }
                else if (i < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8F1BBCDC; }
                else { f = b ^ c ^ d; k = 0xCA62C1D6; }
                const temp = ((((a << 5) | (a >>> 27)) >>> 0) + (f >>> 0) + e + k + w[i]) >>> 0;
                e = d; d = c; c = ((b << 30) | (b >>> 2)) >>> 0; b = a; a = temp;
            }
            h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0;
            h3 = (h3 + d) >>> 0; h4 = (h4 + e) >>> 0;
        }
        const out = new Uint8Array(20);
        const ov = new DataView(out.buffer);
        ov.setUint32(0, h0, false); ov.setUint32(4, h1, false);
        ov.setUint32(8, h2, false); ov.setUint32(12, h3, false); ov.setUint32(16, h4, false);
        return out;
    }

    const K256 = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
    ];

    function sha256(input) {
        const bytes = input instanceof Uint8Array ? input : utf8ToBytes(input);
        const data = padMessage(bytes, 64, 8);
        const view = new DataView(data.buffer);
        const h = new Uint32Array([
            0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
            0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
        ]);
        const w = new Uint32Array(64);
        for (let off = 0; off < data.length; off += 64) {
            for (let i = 0; i < 16; i++) w[i] = view.getUint32(off + i * 4, false);
            for (let i = 16; i < 64; i++) {
                const s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >>> 3);
                const s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >>> 10);
                w[i] = (w[i - 16] + (s0 >>> 0) + w[i - 7] + (s1 >>> 0)) >>> 0;
            }
            let a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
            for (let i = 0; i < 64; i++) {
                const S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
                const ch = (e & f) ^ ((~e) & g);
                const t1 = (hh + (S1 >>> 0) + (ch >>> 0) + K256[i] + w[i]) >>> 0;
                const S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
                const maj = (a & b) ^ (a & c) ^ (b & c);
                const t2 = ((S0 >>> 0) + (maj >>> 0)) >>> 0;
                hh = g; g = f; f = e; e = (d + t1) >>> 0;
                d = c; c = b; b = a; a = (t1 + t2) >>> 0;
            }
            h[0] = (h[0] + a) >>> 0; h[1] = (h[1] + b) >>> 0;
            h[2] = (h[2] + c) >>> 0; h[3] = (h[3] + d) >>> 0;
            h[4] = (h[4] + e) >>> 0; h[5] = (h[5] + f) >>> 0;
            h[6] = (h[6] + g) >>> 0; h[7] = (h[7] + hh) >>> 0;
        }
        const out = new Uint8Array(32);
        const ov = new DataView(out.buffer);
        for (let i = 0; i < 8; i++) ov.setUint32(i * 4, h[i], false);
        return out;
    }

    // SHA-512 / SHA-384：以 BigInt 实现 64 位运算；常量由前 80 个素数的立方根/平方根按标准定义计算
    const MASK64 = (1n << 64n) - 1n;
    const SHA64 = (function () {
        function firstPrimes(count) {
            const out = [];
            let n = 2;
            while (out.length < count) {
                let prime = true;
                for (let i = 2; i * i <= n; i++) {
                    if (n % i === 0) { prime = false; break; }
                }
                if (prime) out.push(n);
                n++;
            }
            return out;
        }
        function isqrtBig(n) {
            if (n < 2n) return n;
            let x = 1n << BigInt(Math.ceil(n.toString(2).length / 2) + 1);
            for (;;) {
                const y = (x + n / x) >> 1n;
                if (y >= x) break;
                x = y;
            }
            return x;
        }
        function icbrtBig(n) {
            if (n < 2n) return n;
            let x = 1n << BigInt(Math.ceil(n.toString(2).length / 3) + 1);
            for (;;) {
                const y = (2n * x + n / (x * x)) / 3n;
                if (y >= x) break;
                x = y;
            }
            return x;
        }
        const primes = firstPrimes(80);
        const K = primes.map(function (p) {
            return icbrtBig(BigInt(p) << 192n) & MASK64;
        });
        const IV512 = primes.slice(0, 8).map(function (p) {
            return isqrtBig(BigInt(p) << 128n) & MASK64;
        });
        const IV384 = primes.slice(8, 16).map(function (p) {
            return isqrtBig(BigInt(p) << 128n) & MASK64;
        });
        return { K: K, IV512: IV512, IV384: IV384 };
    })();

    function rotr64(x, n) {
        const k = BigInt(n);
        return ((x >> k) | ((x << (64n - k)) & MASK64)) & MASK64;
    }

    function sha512Core(input, iv, outLen) {
        const bytes = input instanceof Uint8Array ? input : utf8ToBytes(input);
        const data = padMessage(bytes, 128, 16);
        const view = new DataView(data.buffer);
        const h = iv.slice();
        const w = new Array(80);
        const len = bytes.length;
        for (let block = 0; block < data.length; block += 128) {
            for (let i = 0; i < 16; i++) {
                const hi = BigInt(view.getUint32(block + i * 8, false));
                const lo = BigInt(view.getUint32(block + i * 8 + 4, false));
                w[i] = (hi << 32n) | lo;
            }
            for (let i = 16; i < 80; i++) {
                const s0 = rotr64(w[i - 15], 1) ^ rotr64(w[i - 15], 8) ^ (w[i - 15] >> 7n);
                const s1 = rotr64(w[i - 2], 19) ^ rotr64(w[i - 2], 61) ^ (w[i - 2] >> 6n);
                w[i] = (w[i - 16] + s0 + w[i - 7] + s1) & MASK64;
            }
            let a = h[0], b = h[1], c = h[2], d = h[3], e = h[4], f = h[5], g = h[6], hh = h[7];
            for (let i = 0; i < 80; i++) {
                const S1 = rotr64(e, 14) ^ rotr64(e, 18) ^ rotr64(e, 41);
                const ch = (e & f) ^ ((~e & MASK64) & g);
                const t1 = (hh + S1 + ch + SHA64.K[i] + w[i]) & MASK64;
                const S0 = rotr64(a, 28) ^ rotr64(a, 34) ^ rotr64(a, 39);
                const maj = (a & b) ^ (a & c) ^ (b & c);
                const t2 = (S0 + maj) & MASK64;
                hh = g; g = f; f = e; e = (d + t1) & MASK64;
                d = c; c = b; b = a; a = (t1 + t2) & MASK64;
            }
            h[0] = (h[0] + a) & MASK64; h[1] = (h[1] + b) & MASK64;
            h[2] = (h[2] + c) & MASK64; h[3] = (h[3] + d) & MASK64;
            h[4] = (h[4] + e) & MASK64; h[5] = (h[5] + f) & MASK64;
            h[6] = (h[6] + g) & MASK64; h[7] = (h[7] + hh) & MASK64;
        }
        const out = new Uint8Array(outLen);
        for (let i = 0; i < outLen; i++) {
            const word = h[Math.floor(i / 8)];
            out[i] = Number((word >> BigInt(56 - (i % 8) * 8)) & 0xffn);
        }
        return out;
    }

    function sha512(input) {
        return sha512Core(input, SHA64.IV512, 64);
    }

    function sha384(input) {
        return sha512Core(input, SHA64.IV384, 48);
    }

    function md5Bytes(input) {
        const fn = global.md5;
        if (typeof fn !== 'function') throw new Error('MD5 函数未加载');
        return hexToBytes(fn(input instanceof Uint8Array ? input : utf8ToBytes(input)));
    }

    function digest(alg, input) {
        const name = String(alg || 'sha256').toLowerCase().replace(/-/g, '');
        if (name === 'sha1') return sha1(input);
        if (name === 'sha256') return sha256(input);
        if (name === 'sha384') return sha384(input);
        if (name === 'sha512') return sha512(input);
        if (name === 'sm3') {
            const fn = global.sm3;
            if (typeof fn !== 'function') throw new Error('SM3 函数未加载');
            return hexToBytes(fn(input instanceof Uint8Array ? input : utf8ToBytes(input)));
        }
        if (name === 'md5') return md5Bytes(input);
        throw new Error('不支持的摘要算法: ' + alg);
    }

    function hmac(alg, keyBytes, dataBytes) {
        const name = String(alg).toLowerCase();
        const blockSize = name === 'sha384' || name === 'sha512' ? 128 : 64;
        let key = keyBytes.slice();
        if (key.length > blockSize) key = digest(name, key);
        const ipad = new Uint8Array(blockSize + dataBytes.length);
        const opad = new Uint8Array(blockSize);
        for (let i = 0; i < blockSize; i++) {
            const k = i < key.length ? key[i] : 0;
            ipad[i] = k ^ 0x36;
            opad[i] = k ^ 0x5c;
        }
        ipad.set(dataBytes, blockSize);
        const inner = digest(name, ipad);
        const outer = new Uint8Array(blockSize + inner.length);
        outer.set(opad, 0);
        outer.set(inner, blockSize);
        return digest(name, outer);
    }

    function pbkdf2(alg, passwordBytes, saltBytes, iterations, dkLen) {
        const name = String(alg || 'sha1').toLowerCase();
        const hLen = digest(name, new Uint8Array(0)).length;
        const blocks = Math.ceil(dkLen / hLen);
        const out = new Uint8Array(blocks * hLen);
        for (let b = 1; b <= blocks; b++) {
            const input = new Uint8Array(saltBytes.length + 4);
            input.set(saltBytes, 0);
            input[saltBytes.length] = (b >>> 24) & 0xff;
            input[saltBytes.length + 1] = (b >>> 16) & 0xff;
            input[saltBytes.length + 2] = (b >>> 8) & 0xff;
            input[saltBytes.length + 3] = b & 0xff;
            let u = hmac(name, passwordBytes, input);
            const t = u.slice();
            for (let i = 1; i < iterations; i++) {
                u = hmac(name, passwordBytes, u);
                for (let j = 0; j < hLen; j++) t[j] ^= u[j];
            }
            out.set(t, (b - 1) * hLen);
        }
        return out.slice(0, dkLen);
    }

    PKI.util = {
        utf8ToBytes: utf8ToBytes,
        bytesToUtf8: bytesToUtf8,
        bytesToHex: bytesToHex,
        hexToBytes: hexToBytes,
        concatBytes: concatBytes,
        bytesToBase64: bytesToBase64,
        base64ToBytes: base64ToBytes,
        randomBytes: randomBytes,
        pemDecode: pemDecode,
        pemEncode: pemEncode
    };

    PKI.asn1 = {
        Class: CLASS,
        Type: TAG,
        create: create,
        parse: parseDer,
        fromDer: parseDer,
        toDer: toDer,
        toBigInt: toBigInt,
        seq: seq,
        setOf: setOf,
        integer: integer,
        integerFromBytes: integerFromBytes,
        boolNode: boolNode,
        nullNode: nullNode,
        octetString: octetString,
        bitString: bitString,
        oidNode: oidNode,
        oidToBytes: oidToBytes,
        bytesToOid: bytesToOid,
        stringNode: stringNode,
        decodeString: decodeString,
        intValue: intValue,
        bitStringValue: bitStringValue,
        timeNode: timeNode,
        parseTimeNode: parseTimeNode
    };

    PKI.digest = {
        sha1: sha1,
        sha256: sha256,
        sha384: sha384,
        sha512: sha512,
        digest: digest,
        hmac: hmac,
        pbkdf2: pbkdf2
    };
})(typeof window !== 'undefined' ? window : this);
