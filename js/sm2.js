/**
 * SM2 椭圆曲线公钥密码算法（GB/T 32918 系列）
 * 本项目依据公开标准独立实现，未复制任何第三方源码。
 * 支持：密钥对生成、加解密（C1C3C2 / C1C2C3）、签名验签（DER / 裸 R||S）
 * 依赖：全局 sm3 函数（js/sm3.js）
 */
(function (global) {
    'use strict';

    const P = 0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFFn;
    const A = 0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFF00000000FFFFFFFFFFFFFFFCn;
    const B = 0x28E9FA9E9D9F5E344D5A9E4BCF6509A7F39789F515AB8F92DDBCBD414D940E93n;
    const N = 0xFFFFFFFEFFFFFFFFFFFFFFFFFFFFFFFF7203DF6B21C6052B53BBF40939D54123n;
    const GX = 0x32C4AE2C1F1981195F9904466A39C9948FE30BBFF2660BE1715A4589334C74C7n;
    const GY = 0xBC3736A2F4F6779C59BDCEE36B692153D0A9877CC62A474002DF32E52139F0A0n;
    const DEFAULT_USER_ID = '1234567812345678';
    const INFINITY = [0n, 1n, 0n];

    // ---------- 基础工具 ----------

    function mod(x, m) {
        const r = x % m;
        return r >= 0n ? r : r + m;
    }

    function invMod(a, m) {
        let oldR = mod(a, m);
        let r = m;
        let oldS = 1n;
        let s = 0n;
        while (r !== 0n) {
            const q = oldR / r;
            const nr = oldR - q * r;
            oldR = r;
            r = nr;
            const ns = oldS - q * s;
            oldS = s;
            s = ns;
        }
        if (oldR !== 1n) throw new Error('SM2 模逆不存在');
        return mod(oldS, m);
    }

    function utf8Bytes(text) {
        if (typeof TextEncoder !== 'undefined') return new TextEncoder().encode(text);
        const s = unescape(encodeURIComponent(text));
        const out = new Uint8Array(s.length);
        for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
        return out;
    }

    function utf8Decode(bytes) {
        if (typeof TextDecoder !== 'undefined') return new TextDecoder('utf-8').decode(bytes);
        let s = '';
        for (let i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
        return decodeURIComponent(escape(s));
    }

    function toBytes(input) {
        if (input instanceof Uint8Array) return new Uint8Array(input);
        if (input instanceof ArrayBuffer) return new Uint8Array(input.slice(0));
        if (Array.isArray(input)) return Uint8Array.from(input, function (b) { return b & 0xff; });
        return utf8Bytes(input == null ? '' : String(input));
    }

    function bytesToHex(bytes) {
        let s = '';
        for (let i = 0; i < bytes.length; i++) s += ('0' + bytes[i].toString(16)).slice(-2);
        return s;
    }

    function hexToBytes(hex, label) {
        let h = String(hex == null ? '' : hex).trim().replace(/[\s:]/g, '');
        if (h.toLowerCase().indexOf('0x') === 0) h = h.slice(2);
        if (!/^[0-9a-fA-F]*$/.test(h) || h.length % 2 !== 0) {
            throw new Error((label || '输入') + ' 不是合法的十六进制串');
        }
        const out = new Uint8Array(h.length / 2);
        for (let i = 0; i < out.length; i++) out[i] = parseInt(h.substr(i * 2, 2), 16);
        return out;
    }

    function bytesToBigInt(bytes) {
        return bytes.length === 0 ? 0n : BigInt('0x' + bytesToHex(bytes));
    }

    function bigIntToHex32(v) {
        const hex = v.toString(16);
        if (hex.length > 64) throw new Error('SM2 坐标超出 32 字节');
        return '0'.repeat(64 - hex.length) + hex;
    }

    function bigIntToBytes32(v) {
        return hexToBytes(bigIntToHex32(v), '坐标');
    }

    function sm3Digest(bytes) {
        const fn = global.sm3;
        if (typeof fn !== 'function') throw new Error('SM3 未加载，无法执行 SM2 运算');
        return hexToBytes(fn(bytes), 'SM3 摘要');
    }

    function randomScalar() {
        if (!global.crypto || typeof global.crypto.getRandomValues !== 'function') {
            throw new Error('当前环境缺少安全随机数源 crypto.getRandomValues');
        }
        const buf = new Uint8Array(32);
        for (let i = 0; i < 64; i++) {
            global.crypto.getRandomValues(buf);
            const k = bytesToBigInt(buf);
            if (k >= 1n && k < N) return k;
        }
        throw new Error('SM2 随机数生成失败');
    }

    // ---------- 椭圆曲线点运算（雅可比坐标） ----------

    function jDouble(p) {
        const X = p[0], Y = p[1], Z = p[2];
        if (Z === 0n || Y === 0n) return INFINITY;
        const Y2 = mod(Y * Y, P);
        const Z2 = mod(Z * Z, P);
        const Z4 = mod(Z2 * Z2, P);
        const S = mod(4n * X * Y2, P);
        const M = mod(3n * X * X + A * Z4, P);
        const X3 = mod(M * M - 2n * S, P);
        const Y4 = mod(Y2 * Y2, P);
        const Y3 = mod(M * (S - X3) - 8n * Y4, P);
        const Z3 = mod(2n * Y * Z, P);
        return [X3, Y3, Z3];
    }

    function jAdd(p, q) {
        if (p[2] === 0n) return q;
        if (q[2] === 0n) return p;
        const X1 = p[0], Y1 = p[1], Z1 = p[2];
        const X2 = q[0], Y2 = q[1], Z2 = q[2];
        const Z1Z1 = mod(Z1 * Z1, P);
        const Z2Z2 = mod(Z2 * Z2, P);
        const U1 = mod(X1 * Z2Z2, P);
        const U2 = mod(X2 * Z1Z1, P);
        const S1 = mod(Y1 * Z2 * Z2Z2, P);
        const S2 = mod(Y2 * Z1 * Z1Z1, P);
        if (U1 === U2) {
            if (S1 === S2) return jDouble(p);
            return INFINITY;
        }
        const H = mod(U2 - U1, P);
        const R = mod(S2 - S1, P);
        const H2 = mod(H * H, P);
        const H3 = mod(H2 * H, P);
        const U1H2 = mod(U1 * H2, P);
        const X3 = mod(R * R - H3 - 2n * U1H2, P);
        const Y3 = mod(R * (U1H2 - X3) - S1 * H3, P);
        const Z3 = mod(H * Z1 * Z2, P);
        return [X3, Y3, Z3];
    }

    function jToAffine(p) {
        if (p[2] === 0n) throw new Error('SM2 点运算结果为无穷远点');
        const zInv = invMod(p[2], P);
        const zInv2 = mod(zInv * zInv, P);
        const zInv3 = mod(zInv2 * zInv, P);
        return [mod(p[0] * zInv2, P), mod(p[1] * zInv3, P)];
    }

    function mulPoint(k, aff) {
        let result = INFINITY;
        let addend = [aff[0], aff[1], 1n];
        let e = k;
        while (e > 0n) {
            if (e & 1n) result = jAdd(result, addend);
            addend = jDouble(addend);
            e >>= 1n;
        }
        return jToAffine(result);
    }

    function isOnCurve(x, y) {
        if (x < 0n || x >= P || y < 0n || y >= P) return false;
        return mod(y * y - (x * x * x + A * x + B), P) === 0n;
    }

    function parsePublicKey(pub) {
        let h = String(pub == null ? '' : pub).trim().replace(/[\s:]/g, '');
        if (h.toLowerCase().indexOf('0x') === 0) h = h.slice(2);
        if (h.length === 130 && h.slice(0, 2) === '04') h = h.slice(2);
        if (!/^[0-9a-fA-F]{128}$/.test(h)) {
            throw new Error('SM2 公钥应为 130 位（04 开头）或 128 位十六进制');
        }
        const x = BigInt('0x' + h.slice(0, 64));
        const y = BigInt('0x' + h.slice(64, 128));
        if (!isOnCurve(x, y)) throw new Error('SM2 公钥点不在曲线上');
        return [x, y];
    }

    function parsePrivateKey(priv) {
        let h = String(priv == null ? '' : priv).trim().replace(/[\s:]/g, '');
        if (h.toLowerCase().indexOf('0x') === 0) h = h.slice(2);
        if (!/^[0-9a-fA-F]{64}$/.test(h)) throw new Error('SM2 私钥应为 64 位十六进制');
        const d = BigInt('0x' + h);
        if (d < 1n || d >= N) throw new Error('SM2 私钥超出有效范围');
        return d;
    }

    // ---------- KDF 与摘要 ----------

    function kdf(z, klen) {
        const out = new Uint8Array(klen);
        let counter = 1;
        for (let offset = 0; offset < klen; offset += 32) {
            const input = new Uint8Array(z.length + 4);
            input.set(z, 0);
            input[z.length] = (counter >>> 24) & 0xff;
            input[z.length + 1] = (counter >>> 16) & 0xff;
            input[z.length + 2] = (counter >>> 8) & 0xff;
            input[z.length + 3] = counter & 0xff;
            const block = sm3Digest(input);
            const take = Math.min(32, klen - offset);
            out.set(block.subarray(0, take), offset);
            counter++;
        }
        return out;
    }

    function allZero(bytes) {
        for (let i = 0; i < bytes.length; i++) {
            if (bytes[i] !== 0) return false;
        }
        return true;
    }

    function computeZa(userId, pub) {
        const id = typeof userId === 'string' ? utf8Bytes(userId) : toBytes(userId);
        const entl = id.length * 8;
        const buf = new Uint8Array(2 + id.length + 32 * 6);
        buf[0] = (entl >>> 8) & 0xff;
        buf[1] = entl & 0xff;
        buf.set(id, 2);
        const parts = [A, B, GX, GY, pub[0], pub[1]];
        let off = 2 + id.length;
        for (let i = 0; i < parts.length; i++) {
            buf.set(bigIntToBytes32(parts[i]), off);
            off += 32;
        }
        return sm3Digest(buf);
    }

    function computeE(userId, pub, msgBytes, hash) {
        if (hash === false) return bytesToBigInt(msgBytes) % N;
        const za = computeZa(userId, pub);
        const input = new Uint8Array(za.length + msgBytes.length);
        input.set(za, 0);
        input.set(msgBytes, za.length);
        return bytesToBigInt(sm3Digest(input)) % N;
    }

    // ---------- DER 签名编解码 ----------

    function derEncodeInteger(v) {
        let hex = v.toString(16);
        if (hex.length % 2 === 1) hex = '0' + hex;
        let bytes = hexToBytes(hex, '签名整数');
        if (bytes.length === 0) bytes = new Uint8Array([0]);
        if (bytes[0] & 0x80) {
            const tmp = new Uint8Array(bytes.length + 1);
            tmp[0] = 0;
            tmp.set(bytes, 1);
            bytes = tmp;
        }
        return [0x02, bytes.length].concat(Array.from(bytes));
    }

    function derEncodeSignature(r, s) {
        const body = derEncodeInteger(r).concat(derEncodeInteger(s));
        return Uint8Array.from([0x30, body.length].concat(body));
    }

    function derDecodeSignature(bytes) {
        let pos = 0;
        function readLength() {
            if (pos >= bytes.length) throw new Error('签名 DER 长度越界');
            const b = bytes[pos++];
            if (b & 0x80) {
                const n = b & 0x7f;
                if (n === 0 || n > 4) throw new Error('签名 DER 长度字段非法');
                let len = 0;
                for (let i = 0; i < n; i++) len = (len << 8) | bytes[pos++];
                return len;
            }
            return b;
        }
        if (bytes.length < 8 || bytes[pos++] !== 0x30) throw new Error('签名 DER 缺少 SEQUENCE');
        const seqLen = readLength();
        if (pos + seqLen !== bytes.length) throw new Error('签名 DER 长度不一致');
        function readInteger() {
            if (pos >= bytes.length || bytes[pos++] !== 0x02) throw new Error('签名 DER 缺少 INTEGER');
            const len = readLength();
            if (len === 0 || pos + len > bytes.length) throw new Error('签名 DER 整数长度非法');
            const val = bytes.slice(pos, pos + len);
            pos += len;
            if (val[0] & 0x80) throw new Error('签名 DER 整数不能为负');
            return bytesToBigInt(val);
        }
        const r = readInteger();
        const s = readInteger();
        if (pos !== bytes.length) throw new Error('签名 DER 末尾存在冗余数据');
        return { r: r, s: s };
    }

    // ---------- 对外 API ----------

    function generateKeyPairHex() {
        const d = randomScalar();
        const pub = mulPoint(d, [GX, GY]);
        return {
            publicKey: '04' + bigIntToHex32(pub[0]) + bigIntToHex32(pub[1]),
            privateKey: bigIntToHex32(d)
        };
    }

    function getPublicKeyFromPrivateKey(privHex) {
        const d = parsePrivateKey(privHex);
        const pub = mulPoint(d, [GX, GY]);
        return '04' + bigIntToHex32(pub[0]) + bigIntToHex32(pub[1]);
    }

    function doEncrypt(msg, pubHex, cipherMode) {
        const pub = parsePublicKey(pubHex);
        const mode = Number(cipherMode) === 0 ? 0 : 1;
        const msgBytes = toBytes(msg);
        for (let attempt = 0; attempt < 100; attempt++) {
            const k = randomScalar();
            const c1 = mulPoint(k, [GX, GY]);
            const shared = mulPoint(k, pub);
            const x2Bytes = bigIntToBytes32(shared[0]);
            const y2Bytes = bigIntToBytes32(shared[1]);
            const z = new Uint8Array(64);
            z.set(x2Bytes, 0);
            z.set(y2Bytes, 32);
            const t = kdf(z, msgBytes.length);
            if (msgBytes.length > 0 && allZero(t)) continue;

            const c2 = new Uint8Array(msgBytes.length);
            for (let i = 0; i < msgBytes.length; i++) c2[i] = msgBytes[i] ^ t[i];

            const c3Input = new Uint8Array(32 + msgBytes.length + 32);
            c3Input.set(x2Bytes, 0);
            c3Input.set(msgBytes, 32);
            c3Input.set(y2Bytes, 32 + msgBytes.length);
            const c3 = sm3Digest(c3Input);

            const c1Hex = bigIntToHex32(c1[0]) + bigIntToHex32(c1[1]);
            const c2Hex = bytesToHex(c2);
            const c3Hex = bytesToHex(c3);
            return mode === 0 ? (c1Hex + c2Hex + c3Hex) : (c1Hex + c3Hex + c2Hex);
        }
        throw new Error('SM2 加密失败：KDF 输出全零');
    }

    function doDecrypt(cipherText, privHex, cipherMode, options) {
        const opts = options || {};
        const outputArray = opts.output === 'array';
        const mode = Number(cipherMode) === 0 ? 0 : 1;
        const d = parsePrivateKey(privHex);
        const raw = String(cipherText == null ? '' : cipherText).trim().replace(/\s+/g, '');
        if (!/^[0-9a-fA-F]+$/.test(raw) || raw.length % 2 !== 0) {
            throw new Error('SM2 密文必须是合法的十六进制字符串');
        }
        const lower = raw.toLowerCase();
        const candidates = [];
        if (lower.slice(0, 2) === '04') candidates.push(lower.slice(2));
        candidates.push(lower);
        if (lower.slice(0, 2) !== '04') candidates.push('04' + lower);

        let lastError = null;
        const seen = {};
        for (let ci = 0; ci < candidates.length; ci++) {
            const h = candidates[ci];
            if (seen[h]) continue;
            seen[h] = true;
            if (h.length < 128 + 64) continue;
            const c1Hex = h.slice(0, 128);
            let c2Hex, c3Hex;
            if (mode === 1) {
                c3Hex = h.slice(128, 192);
                c2Hex = h.slice(192);
            } else {
                c3Hex = h.slice(h.length - 64);
                c2Hex = h.slice(128, h.length - 64);
            }
            try {
                const c1x = BigInt('0x' + c1Hex.slice(0, 64));
                const c1y = BigInt('0x' + c1Hex.slice(64, 128));
                if (!isOnCurve(c1x, c1y)) throw new Error('C1 不在曲线上');
                const shared = mulPoint(d, [c1x, c1y]);
                const x2Bytes = bigIntToBytes32(shared[0]);
                const y2Bytes = bigIntToBytes32(shared[1]);
                const z = new Uint8Array(64);
                z.set(x2Bytes, 0);
                z.set(y2Bytes, 32);
                const c2 = hexToBytes(c2Hex, '密文 C2');
                const c3 = hexToBytes(c3Hex, '密文 C3');
                const t = kdf(z, c2.length);
                if (c2.length > 0 && allZero(t)) throw new Error('KDF 输出全零');
                const m = new Uint8Array(c2.length);
                for (let i = 0; i < c2.length; i++) m[i] = c2[i] ^ t[i];

                const check = new Uint8Array(32 + m.length + 32);
                check.set(x2Bytes, 0);
                check.set(m, 32);
                check.set(y2Bytes, 32 + m.length);
                const expectC3 = sm3Digest(check);
                if (bytesToHex(expectC3) !== bytesToHex(c3)) {
                    throw new Error('C3 校验失败（密钥、模式或密文不匹配）');
                }
                return outputArray ? Array.from(m) : utf8Decode(m);
            } catch (e) {
                lastError = e;
            }
        }
        throw new Error('SM2 解密失败：' + (lastError ? lastError.message : '密文长度不足'));
    }

    function doSignature(msg, privHex, options) {
        const opts = options || {};
        const hash = opts.hash !== false;
        const der = opts.der === true;
        const userId = opts.userId == null ? DEFAULT_USER_ID : opts.userId;
        const d = parsePrivateKey(privHex);
        const pub = opts.publicKey ? parsePublicKey(opts.publicKey) : mulPoint(d, [GX, GY]);
        const e = computeE(userId, pub, toBytes(msg), hash);
        const dInv = invMod(mod(1n + d, N), N);
        for (let attempt = 0; attempt < 100; attempt++) {
            const k = randomScalar();
            const p1 = mulPoint(k, [GX, GY]);
            const r = mod(e + p1[0], N);
            if (r === 0n || r + k === N) continue;
            const s = mod(dInv * (k - r * d), N);
            if (s === 0n) continue;
            if (der) return bytesToHex(derEncodeSignature(r, s));
            return bigIntToHex32(r) + bigIntToHex32(s);
        }
        throw new Error('SM2 签名失败：无法生成有效随机数 k');
    }

    function doVerifySignature(msg, sigHex, pubHex, options) {
        const opts = options || {};
        const hash = opts.hash !== false;
        const der = opts.der === true;
        const userId = opts.userId == null ? DEFAULT_USER_ID : opts.userId;
        const pub = parsePublicKey(pubHex);
        const sigBytes = hexToBytes(sigHex, '签名');
        let r, s;
        if (der) {
            const decoded = derDecodeSignature(sigBytes);
            r = decoded.r;
            s = decoded.s;
        } else {
            if (sigBytes.length !== 64) throw new Error('裸签名应为 64 字节（r||s）');
            r = bytesToBigInt(sigBytes.slice(0, 32));
            s = bytesToBigInt(sigBytes.slice(32, 64));
        }
        if (r < 1n || r >= N || s < 1n || s >= N) return false;
        const e = computeE(userId, pub, toBytes(msg), hash);
        const t = mod(r + s, N);
        if (t === 0n) return false;
        const p1 = mulPoint(s, [GX, GY]);
        const p2 = mulPoint(t, pub);
        const sum = jAdd([p1[0], p1[1], 1n], [p2[0], p2[1], 1n]);
        if (sum[2] === 0n) return false;
        const pt = jToAffine(sum);
        return mod(e + pt[0], N) === r;
    }

    global.sm2 = {
        generateKeyPairHex: generateKeyPairHex,
        getPublicKeyFromPrivateKey: getPublicKeyFromPrivateKey,
        doEncrypt: doEncrypt,
        doDecrypt: doDecrypt,
        doSignature: doSignature,
        doVerifySignature: doVerifySignature
    };
})(typeof window !== 'undefined' ? window : this);
