/**
 * 自研 PKI 库（RSA 密钥、X.509 证书、PKCS#10 CSR、证书链校验）
 * 依据 RFC 5280 / RFC 8017 / PKCS#8 / PKCS#10 / PKCS#12 等公开规范独立实现，
 * 未复制任何第三方源码。依赖 js/asn1.js（PKI.asn1 / PKI.util / PKI.digest）。
 */
(function (global) {
    'use strict';
    const PKI = global.PKI;
    if (!PKI) throw new Error('PKI 基础库未加载（js/asn1.js）');
    const U = PKI.util;
    const A = PKI.asn1;
    const D = PKI.digest;

    const OID = {
        rsaEncryption: '1.2.840.113549.1.1.1',
        md5WithRSA: '1.2.840.113549.1.1.4',
        sha1WithRSA: '1.2.840.113549.1.1.5',
        sha256WithRSA: '1.2.840.113549.1.1.11',
        sha384WithRSA: '1.2.840.113549.1.1.12',
        sha512WithRSA: '1.2.840.113549.1.1.13',
        ecPublicKey: '1.2.840.10045.2.1',
        sm2Curve: '1.2.156.10197.1.301',
        sm3WithSM2: '1.2.156.10197.1.501',
        extensionRequest: '1.2.840.113549.1.9.14',
        pbes2: '1.2.840.113549.1.5.13',
        pbkdf2: '1.2.840.113549.1.5.12',
        hmacWithSHA1: '1.2.840.113549.2.7',
        hmacWithSHA256: '1.2.840.113549.2.9',
        hmacWithSHA384: '1.2.840.113549.2.10',
        hmacWithSHA512: '1.2.840.113549.2.11',
        aes128Cbc: '2.16.840.1.101.3.4.1.2',
        aes192Cbc: '2.16.840.1.101.3.4.1.22',
        aes256Cbc: '2.16.840.1.101.3.4.1.42'
    };

    const SIG_ALG = {
        '1.2.840.113549.1.1.4': { algo: 'rsa', hash: 'md5' },
        '1.2.840.113549.1.1.5': { algo: 'rsa', hash: 'sha1' },
        '1.2.840.113549.1.1.11': { algo: 'rsa', hash: 'sha256' },
        '1.2.840.113549.1.1.12': { algo: 'rsa', hash: 'sha384' },
        '1.2.840.113549.1.1.13': { algo: 'rsa', hash: 'sha512' },
        '1.2.156.10197.1.501': { algo: 'sm2', hash: 'sm3' }
    };

    const HASH_OID = {
        md5: '1.2.840.113549.2.5',
        sha1: '1.3.14.3.2.26',
        sha256: '2.16.840.1.101.3.4.2.1',
        sha384: '2.16.840.1.101.3.4.2.2',
        sha512: '2.16.840.1.101.3.4.2.3'
    };

    const SIG_OID_BY_HASH = {
        md5: OID.md5WithRSA,
        sha1: OID.sha1WithRSA,
        sha256: OID.sha256WithRSA,
        sha384: OID.sha384WithRSA,
        sha512: OID.sha512WithRSA
    };

    const EKU_OIDS = {
        serverAuth: '1.3.6.1.5.5.7.3.1',
        clientAuth: '1.3.6.1.5.5.7.3.2',
        codeSigning: '1.3.6.1.5.5.7.3.3',
        emailProtection: '1.3.6.1.5.5.7.3.4',
        timeStamping: '1.3.6.1.5.5.7.3.8',
        OCSPSigning: '1.3.6.1.5.5.7.3.9'
    };

    const EKU_NAMES = {
        '1.3.6.1.5.5.7.3.1': 'serverAuth',
        '1.3.6.1.5.5.7.3.2': 'clientAuth',
        '1.3.6.1.5.5.7.3.3': 'codeSigning',
        '1.3.6.1.5.5.7.3.4': 'emailProtection',
        '1.3.6.1.5.5.7.3.8': 'timeStamping',
        '1.3.6.1.5.5.7.3.9': 'OCSPSigning'
    };

    const KU_NAMES = [
        'digitalSignature', 'nonRepudiation', 'keyEncipherment', 'dataEncipherment',
        'keyAgreement', 'keyCertSign', 'cRLSign', 'encipherOnly', 'decipherOnly'
    ];

    const ATTR_OIDS = {
        '2.5.4.3': ['CN', 'commonName'],
        '2.5.4.6': ['C', 'countryName'],
        '2.5.4.7': ['L', 'localityName'],
        '2.5.4.8': ['ST', 'stateOrProvinceName'],
        '2.5.4.10': ['O', 'organizationName'],
        '2.5.4.11': ['OU', 'organizationalUnitName'],
        '2.5.4.5': ['serialNumber', 'serialNumber'],
        '2.5.4.4': ['SN', 'surname'],
        '2.5.4.42': ['GN', 'givenName'],
        '2.5.4.12': ['title', 'title'],
        '2.5.4.9': ['street', 'streetAddress'],
        '2.5.4.15': ['businessCategory', 'businessCategory'],
        '2.5.4.17': ['postalCode', 'postalCode'],
        '2.5.4.13': ['description', 'description'],
        '1.2.840.113549.1.9.1': ['emailAddress', 'emailAddress'],
        '0.9.2342.19200300.100.1.25': ['DC', 'domainComponent']
    };

    const ATTR_BY_KEY = {};
    Object.keys(ATTR_OIDS).forEach(function (oid) {
        const pair = ATTR_OIDS[oid];
        ATTR_BY_KEY[pair[0]] = oid;
        ATTR_BY_KEY[pair[1]] = oid;
    });

    function bitLength(n) {
        return n === 0n ? 0 : n.toString(2).length;
    }

    function mod(a, m) {
        const r = a % m;
        return r >= 0n ? r : r + m;
    }

    function modPow(base, exp, m) {
        let result = 1n;
        let b = mod(base, m);
        let e = exp;
        while (e > 0n) {
            if (e & 1n) result = (result * b) % m;
            e >>= 1n;
            if (e > 0n) b = (b * b) % m;
        }
        return result;
    }

    function bigIntToBytes(n, length) {
        let hex = n.toString(16);
        if (hex.length % 2) hex = '0' + hex;
        const bytes = U.hexToBytes(hex);
        if (length === undefined) return bytes;
        if (bytes.length > length) throw new Error('整数超出目标长度');
        const out = new Uint8Array(length);
        out.set(bytes, length - bytes.length);
        return out;
    }

    // ========================================================================
    // AES-CBC 解密（用于读取加密私钥）
    // ========================================================================

    const AES_TABLES = (function () {
        const sbox = new Uint8Array(256);
        const inv = new Uint8Array(256);
        function gmul(a, b) {
            let p = 0;
            for (let i = 0; i < 8; i++) {
                if (b & 1) p ^= a;
                const hi = a & 0x80;
                a = (a << 1) & 0xff;
                if (hi) a ^= 0x1b;
                b >>= 1;
            }
            return p;
        }
        function ginv(a) {
            if (a === 0) return 0;
            let r = 1, base = a, e = 254;
            while (e > 0) {
                if (e & 1) r = gmul(r, base);
                base = gmul(base, base);
                e >>= 1;
            }
            return r;
        }
        function rot8(x, n) {
            return ((x << n) | (x >> (8 - n))) & 0xff;
        }
        for (let i = 0; i < 256; i++) {
            const invv = ginv(i);
            const s = (invv ^ rot8(invv, 1) ^ rot8(invv, 2) ^ rot8(invv, 3) ^ rot8(invv, 4) ^ 0x63) & 0xff;
            sbox[i] = s;
            inv[s] = i;
        }
        return { sbox: sbox, inv: inv };
    })();

    function xtime(a) {
        return (((a << 1) ^ ((a & 0x80) ? 0x1b : 0))) & 0xff;
    }

    function mul2(a) { return xtime(a); }
    function mul4(a) { return xtime(xtime(a)); }
    function mul8(a) { return xtime(mul4(a)); }
    function mul9(a) { return mul8(a) ^ a; }
    function mul11(a) { return mul8(a) ^ mul2(a) ^ a; }
    function mul13(a) { return mul8(a) ^ mul4(a) ^ a; }
    function mul14(a) { return mul8(a) ^ mul4(a) ^ mul2(a); }

    function aesExpandKey(keyBytes) {
        const Nk = keyBytes.length / 4;
        if (Nk !== 4 && Nk !== 6 && Nk !== 8) throw new Error('AES 密钥长度非法');
        const Nr = Nk + 6;
        const words = new Uint32Array(4 * (Nr + 1));
        const sb = AES_TABLES.sbox;
        function subWord(w) {
            return ((sb[(w >>> 24) & 0xff] << 24) | (sb[(w >>> 16) & 0xff] << 16) |
                (sb[(w >>> 8) & 0xff] << 8) | sb[w & 0xff]) >>> 0;
        }
        function rotWord(w) {
            return ((w << 8) | (w >>> 24)) >>> 0;
        }
        for (let i = 0; i < Nk; i++) {
            words[i] = ((keyBytes[i * 4] << 24) | (keyBytes[i * 4 + 1] << 16) |
                (keyBytes[i * 4 + 2] << 8) | keyBytes[i * 4 + 3]) >>> 0;
        }
        let rcon = 1;
        for (let i = Nk; i < 4 * (Nr + 1); i++) {
            let temp = words[i - 1];
            if (i % Nk === 0) {
                temp = (subWord(rotWord(temp)) ^ (rcon << 24)) >>> 0;
                rcon = xtime(rcon);
            } else if (Nk > 6 && i % Nk === 4) {
                temp = subWord(temp);
            }
            words[i] = (words[i - Nk] ^ temp) >>> 0;
        }
        return { words: words, Nr: Nr };
    }

    function addRoundKey(state, rk, round) {
        for (let c = 0; c < 4; c++) {
            const w = rk[round * 4 + c];
            state[4 * c] ^= (w >>> 24) & 0xff;
            state[4 * c + 1] ^= (w >>> 16) & 0xff;
            state[4 * c + 2] ^= (w >>> 8) & 0xff;
            state[4 * c + 3] ^= w & 0xff;
        }
    }

    function invShiftRows(s) {
        for (let r = 1; r < 4; r++) {
            const tmp = [s[r], s[r + 4], s[r + 8], s[r + 12]];
            for (let c = 0; c < 4; c++) s[r + 4 * c] = tmp[(c - r + 4) % 4];
        }
    }

    function invSubBytes(s) {
        const inv = AES_TABLES.inv;
        for (let i = 0; i < 16; i++) s[i] = inv[s[i]];
    }

    function invMixColumns(s) {
        for (let c = 0; c < 4; c++) {
            const a0 = s[4 * c], a1 = s[4 * c + 1], a2 = s[4 * c + 2], a3 = s[4 * c + 3];
            s[4 * c] = mul14(a0) ^ mul11(a1) ^ mul13(a2) ^ mul9(a3);
            s[4 * c + 1] = mul9(a0) ^ mul14(a1) ^ mul11(a2) ^ mul13(a3);
            s[4 * c + 2] = mul13(a0) ^ mul9(a1) ^ mul14(a2) ^ mul11(a3);
            s[4 * c + 3] = mul11(a0) ^ mul13(a1) ^ mul9(a2) ^ mul14(a3);
        }
    }

    function aesDecryptBlock(block, key) {
        const s = new Uint8Array(block);
        addRoundKey(s, key.words, key.Nr);
        for (let round = key.Nr - 1; round >= 1; round--) {
            invShiftRows(s);
            invSubBytes(s);
            addRoundKey(s, key.words, round);
            invMixColumns(s);
        }
        invShiftRows(s);
        invSubBytes(s);
        addRoundKey(s, key.words, 0);
        return s;
    }

    function aesCbcDecrypt(cipherBytes, keyBytes, ivBytes) {
        if (cipherBytes.length % 16 !== 0 || cipherBytes.length === 0) throw new Error('AES 密文长度非法');
        if (!ivBytes || ivBytes.length !== 16) throw new Error('AES IV 长度非法');
        const key = aesExpandKey(keyBytes);
        const out = new Uint8Array(cipherBytes.length);
        let prev = ivBytes;
        for (let off = 0; off < cipherBytes.length; off += 16) {
            const block = cipherBytes.subarray(off, off + 16);
            const dec = aesDecryptBlock(block, key);
            for (let i = 0; i < 16; i++) out[off + i] = dec[i] ^ prev[i];
            prev = block;
        }
        return out;
    }

    function pkcs7Unpad(bytes) {
        if (!bytes.length) throw new Error('解密结果为空');
        const pad = bytes[bytes.length - 1];
        if (pad < 1 || pad > 16 || pad > bytes.length) throw new Error('PKCS#7 填充非法');
        for (let i = bytes.length - pad; i < bytes.length; i++) {
            if (bytes[i] !== pad) throw new Error('PKCS#7 填充非法');
        }
        return bytes.slice(0, bytes.length - pad);
    }

    // ========================================================================
    // RSA 密钥
    // ========================================================================

    function stripLeadingZeros(bytes) {
        let i = 0;
        while (i < bytes.length - 1 && bytes[i] === 0) i++;
        return bytes.subarray(i);
    }

    function normalizeInputDer(input, pemTypes) {
        if (input instanceof Uint8Array) return { der: input, pemType: null };
        const raw = String(input == null ? '' : input).trim();
        if (!raw) throw new Error('内容为空');
        if (raw.indexOf('-----BEGIN ') >= 0) {
            const blocks = U.pemDecode(raw);
            if (!blocks.length) throw new Error('未找到有效 PEM 数据');
            let block = null;
            if (pemTypes) {
                for (let i = 0; i < pemTypes.length && !block; i++) {
                    block = blocks.find(function (b) { return b.type === pemTypes[i]; }) || null;
                }
            }
            block = block || blocks[0];
            return { der: block.body, pemType: block.type, block: block };
        }
        const compact = raw.replace(/[\s:]/g, '');
        if (/^[0-9a-fA-F]+$/.test(compact) && compact.length % 2 === 0) {
            return { der: U.hexToBytes(compact), pemType: null };
        }
        return { der: U.base64ToBytes(raw.replace(/\s+/g, '')), pemType: null };
    }

    function parseSpkiNode(node) {
        if (node.value.length < 2) throw new Error('SubjectPublicKeyInfo 结构非法');
        const algNode = node.value[0];
        if (algNode.tag !== A.Type.SEQUENCE || !algNode.value.length) throw new Error('公钥算法标识非法');
        const algOid = A.bytesToOid(algNode.value[0].value);
        const keyBits = A.bitStringValue(node.value[1]);
        if (algOid === OID.rsaEncryption) {
            const rs = A.parse(keyBits);
            return {
                type: 'rsa',
                n: A.intValue(rs.value[0]),
                e: A.intValue(rs.value[1])
            };
        }
        if (algOid === OID.ecPublicKey) {
            const curveOid = algNode.value[1] ? A.bytesToOid(algNode.value[1].value) : '';
            return {
                type: 'ec',
                curveOid: curveOid,
                point: keyBits,
                spkiDer: A.toDer(node)
            };
        }
        return { type: 'unknown', algorithmOid: algOid, raw: keyBits };
    }

    function parsePublicKey(input) {
        if (input && input.type === 'rsa' && typeof input.n === 'bigint') return input;
        if (input && input.type === 'ec' && input.point) return input;
        const info = normalizeInputDer(input, ['PUBLIC KEY', 'RSA PUBLIC KEY']);
        const root = A.parse(info.der);
        if (root.tag !== A.Type.SEQUENCE) throw new Error('公钥 DER 结构非法');
        if (root.value.length >= 2 && root.value[0].tag === A.Type.SEQUENCE && root.value[1].tag === A.Type.BITSTRING) {
            return parseSpkiNode(root);
        }
        if (root.value.length >= 2 && root.value[0].tag === A.Type.INTEGER && root.value[1].tag === A.Type.INTEGER) {
            return { type: 'rsa', n: A.intValue(root.value[0]), e: A.intValue(root.value[1]) };
        }
        if (root.value.length >= 2 && root.value[0].tag === A.Type.INTEGER && root.value[1].tag === A.Type.SEQUENCE) {
            return parseSpkiNode(root);
        }
        throw new Error('无法识别的公钥格式');
    }

    function spkiNodeFromPublicKey(pub) {
        if (pub.type === 'rsa') {
            const rsaPub = A.seq([A.integer(pub.n), A.integer(pub.e)]);
            return A.seq([
                A.seq([A.oidNode(OID.rsaEncryption), A.nullNode()]),
                A.bitString(A.toDer(rsaPub))
            ]);
        }
        if (pub.type === 'ec') {
            const curveOid = pub.curveOid || OID.sm2Curve;
            const point = normalizeEcPointBytes(pub.point || pub);
            return A.seq([
                A.seq([A.oidNode(OID.ecPublicKey), A.oidNode(curveOid)]),
                A.bitString(point)
            ]);
        }
        return A.parse(pub.spkiDer);
    }

    function publicKeyToSpkiDer(pub) {
        return A.toDer(spkiNodeFromPublicKey(pub));
    }

    function publicKeyToPem(pub) {
        return U.pemEncode('PUBLIC KEY', publicKeyToSpkiDer(pub));
    }

    function publicKeyFromPrivate(priv) {
        if (priv.type === 'ec') {
            if (priv.point) return { type: 'ec', curveOid: priv.curveOid || OID.sm2Curve, point: normalizeEcPointBytes(priv.point) };
            if (PKI.sm2 && typeof PKI.sm2.publicKeyFromPrivate === 'function') {
                return PKI.sm2.publicKeyFromPrivate(priv);
            }
            throw new Error('EC 私钥缺少公钥点');
        }
        return { type: 'rsa', n: priv.n, e: priv.e };
    }

    function parsePrivateKeyDer(der, pemType) {
        const root = A.parse(der);
        if (root.tag !== A.Type.SEQUENCE) throw new Error('私钥 DER 结构非法');
        // PKCS#1 RSAPrivateKey：9 个 INTEGER
        if (root.value.length >= 9 && root.value[0].tag === A.Type.INTEGER &&
            root.value[1].tag === A.Type.INTEGER && root.value[2].tag === A.Type.INTEGER) {
            return {
                type: 'rsa',
                n: A.intValue(root.value[1]),
                e: A.intValue(root.value[2]),
                d: A.intValue(root.value[3]),
                p: A.intValue(root.value[4]),
                q: A.intValue(root.value[5]),
                dp: A.intValue(root.value[6]),
                dq: A.intValue(root.value[7]),
                qinv: A.intValue(root.value[8])
            };
        }
        // PKCS#8 PrivateKeyInfo
        if (root.value.length >= 3 && root.value[0].tag === A.Type.INTEGER &&
            root.value[1].tag === A.Type.SEQUENCE && root.value[2].tag === A.Type.OCTETSTRING) {
            const algOid = A.bytesToOid(root.value[1].value[0].value);
            if (algOid === OID.rsaEncryption) {
                return parsePrivateKeyDer(root.value[2].value, pemType);
            }
            if (algOid === OID.ecPublicKey) {
                return parseEcPrivateKeyDer(root.value[1], root.value[2].value);
            }
            throw new Error('暂不支持的私钥算法: ' + algOid);
        }
        // SEC1 ECPrivateKey（如 OpenSSL "EC PRIVATE KEY"）：INTEGER 1 + OCTET STRING d
        // 可选 [0] 曲线参数 OID、[1] 公钥 BIT STRING
        if (root.value.length >= 2 && root.value[0].tag === A.Type.INTEGER &&
            root.value[1].tag === A.Type.OCTETSTRING && root.value[1].value.length <= 32) {
            let curveOid = OID.sm2Curve;
            let pubPoint = null;
            for (let i = 2; i < root.value.length; i++) {
                const c = root.value[i];
                if (c.cls !== A.Class.CONTEXT) continue;
                if (c.tag === 0 && c.value[0]) {
                    const p0 = c.value[0];
                    if (p0.tag === A.Type.OID) curveOid = A.bytesToOid(p0.value);
                    else if (p0.tag === A.Type.SEQUENCE && p0.value[0] && p0.value[0].tag === A.Type.OID) {
                        curveOid = A.bytesToOid(p0.value[0].value);
                    }
                } else if (c.tag === 1 && c.value[0] && c.value[0].tag === A.Type.BITSTRING) {
                    pubPoint = A.bitStringValue(c.value[0]);
                }
            }
            return {
                type: 'ec',
                curveOid: curveOid,
                d: U.bytesToHex(root.value[1].value, true).padStart(64, '0'),
                point: pubPoint,
                innerDer: der
            };
        }
        throw new Error('无法识别的私钥格式');
    }

    // 解析 EC 私钥结构（PKCS#8 内层的 ECPrivateKey；SM2 曲线对应 SEC1 结构）
    function parseEcPrivateKeyDer(algNode, innerDer) {
        const curveOid = (algNode && algNode.value && algNode.value[1]) ? A.bytesToOid(algNode.value[1].value) : OID.sm2Curve;
        let d = null, pubPoint = null;
        try {
            const sec = A.parse(innerDer);
            if (sec.tag === A.Type.SEQUENCE) {
                for (let i = 0; i < sec.value.length; i++) {
                    const c = sec.value[i];
                    if (c.tag === A.Type.OCTETSTRING && c.value.length <= 32 && d === null) {
                        d = U.bytesToHex(c.value, true).padStart(64, '0');
                    } else if (c.cls === A.Class.CONTEXT && c.tag === 1 && c.value[0] && c.value[0].tag === A.Type.BITSTRING) {
                        pubPoint = A.bitStringValue(c.value[0]);
                    }
                }
            }
        } catch (e) {
            // 忽略：返回基础信息
        }
        return { type: 'ec', curveOid: curveOid, d: d, point: pubPoint, innerDer: innerDer };
    }

    function decryptTraditionalPem(block, pass) {
        const dek = block.headers['DEK-Info'];
        if (!dek) throw new Error('加密私钥缺少 DEK-Info 头');
        const comma = dek.indexOf(',');
        const cipherName = (comma >= 0 ? dek.slice(0, comma) : dek).trim().toUpperCase();
        const iv = U.hexToBytes(comma >= 0 ? dek.slice(comma + 1).trim() : '');
        let keyLen;
        if (cipherName === 'AES-128-CBC') keyLen = 16;
        else if (cipherName === 'AES-192-CBC') keyLen = 24;
        else if (cipherName === 'AES-256-CBC') keyLen = 32;
        else throw new Error('暂不支持的私钥加密算法: ' + cipherName);
        // OpenSSL EVP_BytesToKey（MD5，count=1）
        const passBytes = U.utf8ToBytes(pass);
        const salt = iv.subarray(0, 8);
        let derived = new Uint8Array(0);
        let prev = new Uint8Array(0);
        while (derived.length < keyLen) {
            const input = U.concatBytes([prev, passBytes, salt]);
            prev = D.digest('md5', input);
            derived = U.concatBytes([derived, prev]);
        }
        const key = derived.slice(0, keyLen);
        return pkcs7Unpad(aesCbcDecrypt(block.body, key, iv));
    }

    function decryptPkcs8(encryptedDer, pass) {
        const root = A.parse(encryptedDer);
        if (root.tag !== A.Type.SEQUENCE || root.value.length < 2) throw new Error('加密私钥结构非法');
        const algNode = root.value[0];
        const encData = root.value[1].value;
        const algOid = A.bytesToOid(algNode.value[0].value);
        if (algOid !== OID.pbes2) throw new Error('暂不支持的 PKCS#8 加密算法: ' + algOid);
        if (!algNode.value[1] || algNode.value[1].tag !== A.Type.SEQUENCE) throw new Error('PBES2 参数缺失');
        const params = algNode.value[1].value;
        const kdfNode = params[0], encNode = params[1];
        if (!kdfNode || !encNode) throw new Error('PBES2 参数不完整');
        const kdfOid = A.bytesToOid(kdfNode.value[0].value);
        if (kdfOid !== OID.pbkdf2) throw new Error('暂不支持的 KDF 算法: ' + kdfOid);
        const kdfParams = kdfNode.value[1];
        const salt = kdfParams.value[0].value;
        const iterations = Number(A.intValue(kdfParams.value[1]));
        let keyLenOpt = null;
        let prfOid = OID.hmacWithSHA1;
        for (let i = 2; i < kdfParams.value.length; i++) {
            const n = kdfParams.value[i];
            if (n.tag === A.Type.INTEGER) keyLenOpt = Number(A.intValue(n));
            else if (n.tag === A.Type.SEQUENCE) prfOid = A.bytesToOid(n.value[0].value);
        }
        const prfAlg = prfOid === OID.hmacWithSHA256 ? 'sha256'
            : prfOid === OID.hmacWithSHA384 ? 'sha384'
                : prfOid === OID.hmacWithSHA512 ? 'sha512' : 'sha1';
        const encOid = A.bytesToOid(encNode.value[0].value);
        let cipherKeyLen;
        if (encOid === OID.aes128Cbc) cipherKeyLen = 16;
        else if (encOid === OID.aes192Cbc) cipherKeyLen = 24;
        else if (encOid === OID.aes256Cbc) cipherKeyLen = 32;
        else throw new Error('暂不支持的私钥加密算法: ' + encOid);
        const iv = encNode.value[1] ? encNode.value[1].value : null;
        const key = D.pbkdf2(prfAlg, U.utf8ToBytes(pass), salt, iterations, keyLenOpt || cipherKeyLen);
        const plain = pkcs7Unpad(aesCbcDecrypt(encData, key, iv));
        return plain;
    }

    function readPrivateKeyPem(pemText, passphrase) {
        const raw = String(pemText == null ? '' : pemText).trim();
        if (!raw) throw new Error('私钥内容为空');
        if (raw.indexOf('-----BEGIN ') < 0) {
            return parsePrivateKeyDer(normalizeInputDer(raw, null).der);
        }
        const blocks = U.pemDecode(raw);
        if (!blocks.length) throw new Error('未找到有效私钥 PEM 数据');
        const block = blocks.find(function (b) { return /PRIVATE KEY$/.test(b.type); }) || blocks[0];
        const pass = passphrase || '';
        let der;
        if (block.type === 'ENCRYPTED PRIVATE KEY') {
            if (!pass) throw new Error('该私钥已加密，请填写私钥口令');
            try {
                der = decryptPkcs8(block.body, pass);
            } catch (e) {
                if (/暂不支持/.test(e.message)) throw e;
                throw new Error('私钥口令错误或加密格式不受支持');
            }
        } else if (block.headers['Proc-Type'] && /encrypted/i.test(block.headers['Proc-Type'])) {
            if (!pass) throw new Error('该私钥已加密，请填写私钥口令');
            try {
                der = decryptTraditionalPem(block, pass);
            } catch (e) {
                if (/暂不支持/.test(e.message)) throw e;
                throw new Error('私钥口令错误或加密格式不受支持');
            }
        } else {
            der = block.body;
        }
        try {
            return parsePrivateKeyDer(der, block.type);
        } catch (e) {
            if (pass && (block.type === 'ENCRYPTED PRIVATE KEY' || (block.headers['Proc-Type'] && /encrypted/i.test(block.headers['Proc-Type'])))) {
                throw new Error('私钥口令错误或加密格式不受支持');
            }
            throw e;
        }
    }

    function privateKeyToPkcs1Der(priv) {
        if (!priv.p || !priv.q) throw new Error('私钥缺少 CRT 参数（p/q）');
        return A.toDer(A.seq([
            A.integer(0),
            A.integer(priv.n),
            A.integer(priv.e),
            A.integer(priv.d),
            A.integer(priv.p),
            A.integer(priv.q),
            A.integer(priv.dp),
            A.integer(priv.dq),
            A.integer(priv.qinv)
        ]));
    }

    function privateKeyToPkcs8Der(priv) {
        if (priv && priv.type === 'ec') {
            if (!priv.d) throw new Error('EC / SM2 私钥缺少私钥标量');
            const curveOid = priv.curveOid || OID.sm2Curve;
            const pub = publicKeyFromPrivate(priv);
            const point = normalizeEcPointBytes(pub.point);
            const dHex = String(priv.d).replace(/[\s:]/g, '').replace(/^0x/i, '');
            const dBytes = bigIntToBytes(BigInt('0x' + dHex), 32);
            const ecPrivateKey = A.seq([
                A.integer(1),
                A.octetString(dBytes),
                A.create(A.Class.CONTEXT, 0, true, [A.oidNode(curveOid)]),
                A.create(A.Class.CONTEXT, 1, true, [A.bitString(point)])
            ]);
            return A.toDer(A.seq([
                A.integer(0),
                A.seq([A.oidNode(OID.ecPublicKey), A.oidNode(curveOid)]),
                A.octetString(A.toDer(ecPrivateKey))
            ]));
        }
        return A.toDer(A.seq([
            A.integer(0),
            A.seq([A.oidNode(OID.rsaEncryption), A.nullNode()]),
            A.octetString(privateKeyToPkcs1Der(priv))
        ]));
    }

    function privateKeyToPem(priv) {
        return U.pemEncode('PRIVATE KEY', privateKeyToPkcs8Der(priv));
    }

    function rsaRawSign(priv, m) {
        const n = priv.n;
        if (priv.p && priv.q && priv.dp && priv.dq && priv.qinv) {
            const m1 = modPow(m % priv.p, priv.dp, priv.p);
            const m2 = modPow(m % priv.q, priv.dq, priv.q);
            const h = (priv.qinv * mod(m1 - m2, priv.p)) % priv.p;
            return m2 + h * priv.q;
        }
        return modPow(m, priv.d, n);
    }

    function digestInfoDer(hashName, hashBytes) {
        return A.toDer(A.seq([
            A.seq([A.oidNode(HASH_OID[hashName]), A.nullNode()]),
            A.octetString(hashBytes)
        ]));
    }

    function pkcs1v15Sign(priv, hashName, dataBytes) {
        if (!priv || priv.type !== 'rsa') throw new Error('签名需要 RSA 私钥');
        const k = Math.ceil(bitLength(priv.n) / 8);
        const T = digestInfoDer(hashName, D.digest(hashName, dataBytes));
        if (k < T.length + 11) throw new Error('RSA 密钥长度不足');
        const em = new Uint8Array(k);
        em[0] = 0x00;
        em[1] = 0x01;
        const psLen = k - T.length - 3;
        for (let i = 0; i < psLen; i++) em[2 + i] = 0xff;
        em[2 + psLen] = 0x00;
        em.set(T, 3 + psLen);
        const m = A.toBigInt(em);
        const s = rsaRawSign(priv, m);
        return bigIntToBytes(s, k);
    }

    function pkcs1v15Verify(pub, hashName, dataBytes, sigBytes) {
        if (!pub || pub.type !== 'rsa') throw new Error('验签需要 RSA 公钥');
        const k = Math.ceil(bitLength(pub.n) / 8);
        if (!sigBytes || sigBytes.length !== k) return false;
        const s = A.toBigInt(sigBytes);
        if (s >= pub.n) return false;
        const m = modPow(s, pub.e, pub.n);
        let hex = m.toString(16);
        if (hex.length % 2) hex = '0' + hex;
        const raw = U.hexToBytes(hex);
        if (raw.length > k) return false;
        const em = new Uint8Array(k);
        em.set(raw, k - raw.length);
        const T = digestInfoDer(hashName, D.digest(hashName, dataBytes));
        if (em[0] !== 0x00 || em[1] !== 0x01) return false;
        const psLen = k - T.length - 3;
        if (psLen < 8) return false;
        for (let i = 2; i < 2 + psLen; i++) {
            if (em[i] !== 0xff) return false;
        }
        if (em[2 + psLen] !== 0x00) return false;
        for (let i = 0; i < T.length; i++) {
            if (em[3 + psLen + i] !== T[i]) return false;
        }
        return true;
    }

    function base64UrlToBytes(text) {
        let s = String(text).replace(/-/g, '+').replace(/_/g, '/');
        while (s.length % 4) s += '=';
        return U.base64ToBytes(s);
    }

    async function generateKeyPair(bits) {
        const subtle = global.crypto && global.crypto.subtle;
        if (!subtle) throw new Error('当前环境不支持 Web Crypto，无法生成 RSA 密钥');
        const pair = await subtle.generateKey({
            name: 'RSASSA-PKCS1-v1_5',
            modulusLength: bits,
            publicExponent: new Uint8Array([1, 0, 1]),
            hash: 'SHA-256'
        }, true, ['sign', 'verify']);
        const jwk = await subtle.exportKey('jwk', pair.privateKey);
        const toBig = function (s) { return BigInt('0x' + U.bytesToHex(base64UrlToBytes(s))); };
        const priv = {
            type: 'rsa',
            n: toBig(jwk.n),
            e: toBig(jwk.e),
            d: toBig(jwk.d),
            p: toBig(jwk.p),
            q: toBig(jwk.q),
            dp: toBig(jwk.dp),
            dq: toBig(jwk.dq),
            qinv: toBig(jwk.qi)
        };
        return { privateKey: priv, publicKey: { type: 'rsa', n: priv.n, e: priv.e } };
    }

    // ========================================================================
    // X.509 名称与通用名
    // ========================================================================

    function parseName(node) {
        if (!node || node.tag !== A.Type.SEQUENCE) throw new Error('Name 结构非法');
        const attributes = [];
        for (let i = 0; i < node.value.length; i++) {
            const rdn = node.value[i];
            if (rdn.tag !== A.Type.SET) continue;
            for (let j = 0; j < rdn.value.length; j++) {
                const at = rdn.value[j];
                if (at.tag !== A.Type.SEQUENCE || at.value.length < 2) continue;
                const oid = A.bytesToOid(at.value[0].value);
                const info = ATTR_OIDS[oid] || [oid, oid];
                attributes.push({
                    shortName: info[0],
                    name: info[1],
                    value: A.decodeString(at.value[1]),
                    oid: oid
                });
            }
        }
        return { attributes: attributes };
    }

    function attrOidOf(attr) {
        if (attr.oid) return attr.oid;
        const key = attr.shortName || attr.name;
        if (key && ATTR_BY_KEY[key]) return ATTR_BY_KEY[key];
        if (attr.name && ATTR_BY_KEY[attr.name]) return ATTR_BY_KEY[attr.name];
        throw new Error('未知的证书主题属性: ' + key);
    }

    function encodeName(attrs) {
        const list = (attrs && attrs.attributes) ? attrs.attributes : attrs;
        if (!Array.isArray(list) || !list.length) throw new Error('Name 属性列表为空');
        const rdns = list.map(function (attr) {
            const oid = attrOidOf(attr);
            const value = String(attr.value == null ? '' : attr.value);
            let tag = A.Type.UTF8STRING;
            if (oid === '1.2.840.113549.1.9.1' || oid === '0.9.2342.19200300.100.1.25') {
                tag = A.Type.IA5STRING;
            } else if (oid === '2.5.4.6') {
                tag = A.Type.PRINTABLESTRING;
            } else if (/^[A-Za-z0-9 '()+,\-.\/:=?]*$/.test(value)) {
                tag = A.Type.PRINTABLESTRING;
            }
            return A.setOf([A.seq([A.oidNode(oid), A.stringNode(tag, value)])]);
        });
        return A.seq(rdns);
    }

    function attrsOf(obj) {
        if (!obj) return [];
        return (obj.attributes ? obj.attributes : obj) || [];
    }

    function attrsToString(attrs) {
        return attrsOf(attrs).map(function (a) {
            return (a.shortName || a.name) + '=' + a.value;
        }).join(', ');
    }

    function nameEquals(a, b) {
        return attrsToString(a) === attrsToString(b);
    }

    function ipToBytes(ip) {
        const s = String(ip || '').trim();
        const v4 = s.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
        if (v4) {
            return Uint8Array.from([1, 2, 3, 4].map(function (i) {
                const n = Number(v4[i]);
                if (n > 255) throw new Error('IPv4 地址非法: ' + s);
                return n;
            }));
        }
        const parts = s.split('::');
        if (s.indexOf(':') >= 0 && parts.length <= 2) {
            const left = parts[0] ? parts[0].split(':') : [];
            const right = parts.length > 1 && parts[1] ? parts[1].split(':') : [];
            if (left.length + right.length <= 8) {
                const groups = left.concat(new Array(8 - left.length - right.length).fill('0'), right);
                const out = new Uint8Array(16);
                for (let i = 0; i < 8; i++) {
                    const g = parseInt(groups[i], 16);
                    if (isNaN(g) || g < 0 || g > 0xffff) throw new Error('IPv6 地址非法: ' + s);
                    out[i * 2] = (g >>> 8) & 0xff;
                    out[i * 2 + 1] = g & 0xff;
                }
                return out;
            }
        }
        throw new Error('IP 地址格式非法: ' + s);
    }

    function bytesToIp(bytes) {
        if (bytes.length === 4) return Array.from(bytes).join('.');
        if (bytes.length === 16) {
            const groups = [];
            for (let i = 0; i < 16; i += 2) {
                groups.push(((bytes[i] << 8) | bytes[i + 1]).toString(16));
            }
            return groups.join(':');
        }
        return U.bytesToHex(bytes);
    }

    // ========================================================================
    // 扩展解析与构造
    // ========================================================================

    function parseGeneralNames(seqNode) {
        const altNames = [];
        if (!seqNode || seqNode.tag !== A.Type.SEQUENCE) return altNames;
        for (let i = 0; i < seqNode.value.length; i++) {
            const gn = seqNode.value[i];
            if (gn.cls !== A.Class.CONTEXT) continue;
            if (gn.tag === 1) altNames.push({ type: 1, value: A.decodeString(A.create(A.Class.UNIVERSAL, A.Type.IA5STRING, false, gn.value)) });
            else if (gn.tag === 2) altNames.push({ type: 2, value: A.decodeString(A.create(A.Class.UNIVERSAL, A.Type.IA5STRING, false, gn.value)) });
            else if (gn.tag === 6) altNames.push({ type: 6, value: A.decodeString(A.create(A.Class.UNIVERSAL, A.Type.IA5STRING, false, gn.value)) });
            else if (gn.tag === 7) altNames.push({ type: 7, ip: bytesToIp(gn.value) });
            else if (gn.tag === 0) altNames.push({ type: 0, value: U.bytesToHex(gn.value) });
            else if (gn.tag === 4) altNames.push({ type: 4, value: describeRawName(gn.value[0]) });
            else altNames.push({ type: gn.tag, value: U.bytesToHex(gn.value) });
        }
        return altNames;
    }

    function describeRawName(node) {
        try {
            return attrsToString(parseName(node));
        } catch (e) {
            return node ? U.bytesToHex(node.raw || new Uint8Array(0)) : '';
        }
    }

    function parseKeyUsageBits(content) {
        // content[0] 为未使用比特数
        const out = {};
        for (let i = 0; i < 9; i++) {
            const byteIndex = 1 + Math.floor(i / 8);
            if (byteIndex >= content.length) break;
            const mask = 0x80 >> (i % 8);
            if (content[byteIndex] & mask) out[KU_NAMES[i]] = true;
        }
        return out;
    }

    function parseExtensionValue(oid, valueBytes) {
        const ext = { name: oid };
        try {
            if (oid === '2.5.29.19') {
                ext.name = 'basicConstraints';
                const seq = A.parse(valueBytes);
                ext.cA = false;
                for (let i = 0; i < seq.value.length; i++) {
                    const c = seq.value[i];
                    if (c.tag === A.Type.BOOLEAN) ext.cA = c.value.length > 0 && c.value[0] !== 0;
                    else if (c.tag === A.Type.INTEGER) ext.pathLenConstraint = Number(A.intValue(c));
                }
            } else if (oid === '2.5.29.14') {
                ext.name = 'subjectKeyIdentifier';
                const oct = A.parse(valueBytes);
                ext.subjectKeyIdentifier = U.bytesToHex(oct.value, true);
            } else if (oid === '2.5.29.15') {
                ext.name = 'keyUsage';
                const bits = A.parse(valueBytes);
                Object.assign(ext, parseKeyUsageBits(bits.value));
            } else if (oid === '2.5.29.17') {
                ext.name = 'subjectAltName';
                const seq = A.parse(valueBytes);
                ext.altNames = parseGeneralNames(seq);
            } else if (oid === '2.5.29.37') {
                ext.name = 'extKeyUsage';
                const seq = A.parse(valueBytes);
                ext.oids = [];
                for (let i = 0; i < seq.value.length; i++) {
                    const o = A.bytesToOid(seq.value[i].value);
                    ext.oids.push(o);
                    if (EKU_NAMES[o]) ext[EKU_NAMES[o]] = true;
                }
            } else if (oid === '2.5.29.35') {
                ext.name = 'authorityKeyIdentifier';
                const seq = A.parse(valueBytes);
                for (let i = 0; i < seq.value.length; i++) {
                    const c = seq.value[i];
                    if (c.cls === A.Class.CONTEXT && c.tag === 0) {
                        ext.authorityKeyIdentifier = U.bytesToHex(c.value, true);
                    }
                }
            } else if (oid === '2.5.29.32') {
                ext.name = 'certificatePolicies';
            } else if (oid === '2.5.29.31') {
                ext.name = 'cRLDistributionPoints';
            } else if (oid === '1.3.6.1.5.5.7.1.1') {
                ext.name = 'authorityInfoAccess';
            } else if (oid === '2.5.29.18') {
                ext.name = 'issuerAltName';
                ext.altNames = parseGeneralNames(A.parse(valueBytes));
            } else if (oid === '2.5.29.9') {
                ext.name = 'subjectDirectoryAttributes';
            }
        } catch (e) {
            // 解析失败时保留原始值
        }
        return ext;
    }

    function parseExtensions(seqNode) {
        const list = [];
        if (!seqNode || seqNode.tag !== A.Type.SEQUENCE) return list;
        for (let i = 0; i < seqNode.value.length; i++) {
            const extNode = seqNode.value[i];
            if (extNode.tag !== A.Type.SEQUENCE || !extNode.value.length) continue;
            const parts = extNode.value;
            if (parts[0].tag !== A.Type.OID) continue;
            const oid = A.bytesToOid(parts[0].value);
            let critical = false;
            let valueBytes = new Uint8Array(0);
            for (let j = 1; j < parts.length; j++) {
                if (parts[j].tag === A.Type.BOOLEAN) critical = parts[j].value.length > 0 && parts[j].value[0] !== 0;
                else if (parts[j].tag === A.Type.OCTETSTRING) valueBytes = parts[j].value;
            }
            const ext = parseExtensionValue(oid, valueBytes);
            ext.id = oid;
            ext.critical = critical;
            ext.value = valueBytes;
            list.push(ext);
        }
        return list;
    }

    function parseSpkiNodeForExt() {
        return null;
    }

    function encodeExtensionNodes(descs, publicKey) {
        const nodes = [];
        for (let di = 0; di < (descs || []).length; di++) {
            const d = descs[di];
            let oid, critical = false, valueDer;
            if (d.name === 'basicConstraints') {
                oid = '2.5.29.19';
                critical = d.critical !== false;
                const children = [];
                if (d.cA) children.push(A.boolNode(true));
                if (d.pathLenConstraint !== undefined && d.pathLenConstraint !== null) {
                    children.push(A.integer(d.pathLenConstraint));
                }
                valueDer = A.toDer(A.seq(children));
            } else if (d.name === 'keyUsage') {
                oid = '2.5.29.15';
                critical = d.critical !== false;
                let highest = -1;
                for (let i = 0; i < KU_NAMES.length; i++) {
                    if (d[KU_NAMES[i]]) highest = i;
                }
                if (highest < 0) continue;
                const bytes = new Uint8Array(Math.floor(highest / 8) + 1);
                for (let i = 0; i <= highest; i++) {
                    if (d[KU_NAMES[i]]) bytes[Math.floor(i / 8)] |= 0x80 >> (i % 8);
                }
                const unused = bytes.length * 8 - (highest + 1);
                valueDer = A.toDer(A.bitString(bytes, unused));
            } else if (d.name === 'extKeyUsage') {
                oid = '2.5.29.37';
                critical = !!d.critical;
                const oids = [];
                (d.oids || []).forEach(function (o) { oids.push(o); });
                (d.eku || []).forEach(function (n) {
                    const o = EKU_OIDS[n] || n;
                    if (o) oids.push(o);
                });
                if (!oids.length) continue;
                valueDer = A.toDer(A.seq(oids.map(function (o) { return A.oidNode(o); })));
            } else if (d.name === 'subjectAltName') {
                oid = '2.5.29.17';
                critical = !!d.critical;
                const altNames = d.altNames || [];
                if (!altNames.length) continue;
                const gnNodes = altNames.map(function (a) {
                    if (a.type === 2) return A.create(A.Class.CONTEXT, 2, false, U.utf8ToBytes(a.value));
                    if (a.type === 1) return A.create(A.Class.CONTEXT, 1, false, U.utf8ToBytes(a.value));
                    if (a.type === 6) return A.create(A.Class.CONTEXT, 6, false, U.utf8ToBytes(a.value));
                    if (a.type === 7) return A.create(A.Class.CONTEXT, 7, false, ipToBytes(a.ip));
                    throw new Error('不支持的 SAN 类型: ' + a.type);
                });
                valueDer = A.toDer(A.seq(gnNodes));
            } else if (d.name === 'subjectKeyIdentifier') {
                oid = '2.5.29.14';
                critical = false;
                if (!publicKey) throw new Error('生成 subjectKeyIdentifier 需要公钥');
                const spkiNode = spkiNodeFromPublicKey(publicKey);
                const pubBits = A.bitStringValue(spkiNode.value[1]);
                valueDer = A.toDer(A.octetString(D.sha1(pubBits)));
            } else if (d.name === 'authorityKeyIdentifier') {
                oid = '2.5.29.35';
                critical = false;
                const kids = [];
                if (d.keyIdentifier) {
                    kids.push(A.create(A.Class.CONTEXT, 0, false, U.hexToBytes(d.keyIdentifier)));
                }
                valueDer = A.toDer(A.seq(kids));
            } else {
                continue;
            }
            const extChildren = [A.oidNode(oid)];
            if (critical) extChildren.push(A.boolNode(true));
            extChildren.push(A.octetString(valueDer));
            nodes.push(A.seq(extChildren));
        }
        return nodes;
    }

    // ========================================================================
    // 签名 / 验签
    // ========================================================================

    function signatureAlgNode(sigOid) {
        if (sigOid === OID.sm3WithSM2) {
            return A.seq([A.oidNode(sigOid)]);
        }
        return A.seq([A.oidNode(sigOid), A.nullNode()]);
    }

    function signData(privKey, sigOid, dataBytes) {
        const info = SIG_ALG[sigOid];
        if (!info) throw new Error('不支持的签名算法: ' + sigOid);
        if (info.algo === 'rsa') return pkcs1v15Sign(privKey, info.hash, dataBytes);
        if (info.algo === 'sm2' && PKI.sm2 && typeof PKI.sm2.signWithSm2 === 'function') {
            return PKI.sm2.signWithSm2(privKey, dataBytes);
        }
        throw new Error('暂不支持的签名算法实现: ' + sigOid);
    }

    function verifyData(pubKey, sigOid, dataBytes, sigBytes) {
        const info = SIG_ALG[sigOid];
        if (!info) throw new Error('不支持的签名算法: ' + sigOid);
        if (info.algo === 'rsa') return pkcs1v15Verify(pubKey, info.hash, dataBytes, sigBytes);
        if (info.algo === 'sm2' && PKI.sm2 && typeof PKI.sm2.verifyWithSm2 === 'function') {
            return PKI.sm2.verifyWithSm2(pubKey, dataBytes, sigBytes);
        }
        throw new Error('暂不支持的签名算法实现: ' + sigOid);
    }

    function normalizeSerialBig(value) {
        if (typeof value === 'bigint') return value >= 0n ? value : (() => { throw new Error('序列号不能为负'); })();
        let s = String(value == null ? '' : value).trim().replace(/[\s:]/g, '');
        if (/^0x/i.test(s)) s = s.slice(2);
        if (!s) throw new Error('序列号为空');
        if (!/^[0-9a-fA-F]+$/.test(s)) throw new Error('序列号必须为十六进制数字');
        return BigInt('0x' + s);
    }

    // ========================================================================
    // 证书与 CSR
    // ========================================================================

    function parseCertificate(input) {
        const der = normalizeInputDer(input, ['CERTIFICATE']).der;
        const root = A.parse(der);
        if (root.tag !== A.Type.SEQUENCE || root.value.length !== 3) throw new Error('证书 DER 结构非法');
        const tbs = root.value[0];
        const sigAlg = root.value[1];
        const sigBits = root.value[2];
        if (tbs.tag !== A.Type.SEQUENCE || sigAlg.tag !== A.Type.SEQUENCE || sigBits.tag !== A.Type.BITSTRING) {
            throw new Error('证书 DER 结构非法');
        }
        const children = tbs.value;
        let idx = 0;
        let version = 1;
        if (children[idx] && children[idx].cls === A.Class.CONTEXT && children[idx].tag === 0) {
            version = Number(A.intValue(children[idx].value[0])) + 1;
            idx++;
        }
        const serialNode = children[idx++];
        idx++; // signature AlgorithmIdentifier (inner)
        const issuerNode = children[idx++];
        const validityNode = children[idx++];
        const subjectNode = children[idx++];
        const spkiNode = children[idx++];
        let extensions = [];
        for (; idx < children.length; idx++) {
            const c = children[idx];
            if (c.cls === A.Class.CONTEXT && c.tag === 3 && c.value[0]) {
                extensions = parseExtensions(c.value[0]);
            }
        }
        if (!serialNode || serialNode.tag !== A.Type.INTEGER) throw new Error('证书序列号缺失');
        if (!validityNode || validityNode.tag !== A.Type.SEQUENCE || validityNode.value.length < 2) {
            throw new Error('证书有效期缺失');
        }
        const sigOid = A.bytesToOid(sigAlg.value[0].value);
        const sigInfo = SIG_ALG[sigOid] || { algo: 'unknown', hash: null };
        return {
            type: 'certificate',
            version: version,
            serialNumber: A.intValue(serialNode).toString(16).toUpperCase(),
            signatureAlgorithm: { oid: sigOid, algo: sigInfo.algo, hash: sigInfo.hash },
            siginfo: { algorithmOid: sigOid },
            issuer: parseName(issuerNode),
            subject: parseName(subjectNode),
            validity: {
                notBefore: A.parseTimeNode(validityNode.value[0]),
                notAfter: A.parseTimeNode(validityNode.value[1])
            },
            publicKey: parseSpkiNode(spkiNode),
            extensions: extensions,
            signature: A.bitStringValue(sigBits),
            tbsDer: tbs.raw,
            der: der
        };
    }

    function certificateToDer(cert) {
        return cert.der;
    }

    function certificateToPem(cert) {
        return U.pemEncode('CERTIFICATE', cert.der);
    }

    function parseCsr(input) {
        const der = normalizeInputDer(input, ['CERTIFICATE REQUEST', 'NEW CERTIFICATE REQUEST']).der;
        const root = A.parse(der);
        if (root.tag !== A.Type.SEQUENCE || root.value.length !== 3) throw new Error('CSR DER 结构非法');
        const cri = root.value[0];
        const sigAlg = root.value[1];
        const sigBits = root.value[2];
        if (cri.tag !== A.Type.SEQUENCE || cri.value.length < 3) throw new Error('CSR 结构非法');
        const version = Number(A.intValue(cri.value[0]));
        const subject = parseName(cri.value[1]);
        const publicKey = parseSpkiNode(cri.value[2]);
        const attributes = [];
        let extensions = [];
        for (let i = 3; i < cri.value.length; i++) {
            const c = cri.value[i];
            if (c.cls === A.Class.CONTEXT && c.tag === 0) {
                for (let j = 0; j < c.value.length; j++) {
                    const attrNode = c.value[j];
                    if (attrNode.tag !== A.Type.SEQUENCE || attrNode.value.length < 2) continue;
                    const oid = A.bytesToOid(attrNode.value[0].value);
                    const attr = { oid: oid, extensions: [] };
                    if (oid === OID.extensionRequest) {
                        const valuesSet = attrNode.value[1];
                        for (let k = 0; k < valuesSet.value.length; k++) {
                            if (valuesSet.value[k].tag === A.Type.SEQUENCE) {
                                attr.extensions = parseExtensions(valuesSet.value[k]);
                                extensions = extensions.concat(attr.extensions);
                            }
                        }
                    }
                    attributes.push(attr);
                }
            }
        }
        const sigOid = A.bytesToOid(sigAlg.value[0].value);
        const sigInfo = SIG_ALG[sigOid] || { algo: 'unknown', hash: null };
        const csr = {
            type: 'csr',
            version: version,
            subject: subject,
            publicKey: publicKey,
            attributes: attributes,
            extensions: extensions,
            signatureAlgorithm: { oid: sigOid, algo: sigInfo.algo, hash: sigInfo.hash },
            siginfo: { algorithmOid: sigOid },
            signature: A.bitStringValue(sigBits),
            criDer: cri.raw,
            der: der,
            verify: function () {
                try {
                    return verifyData(this.publicKey, sigOid, this.criDer, this.signature);
                } catch (e) {
                    return false;
                }
            }
        };
        return csr;
    }

    function resolveSigOid(opts, key) {
        if (opts.sigOid) return opts.sigOid;
        const isEc = key && key.type === 'ec';
        const digest = opts.digest || (isEc ? 'sm3' : 'sha256');
        if (isEc) {
            if (digest !== 'sm3') throw new Error('EC / SM2 密钥仅支持 SM3 签名（sm3WithSM2）');
            return OID.sm3WithSM2;
        }
        const oid = SIG_OID_BY_HASH[digest];
        if (!oid) throw new Error('不支持的摘要算法: ' + digest);
        return oid;
    }

    function createCertificate(opts) {
        const sigOid = resolveSigOid(opts, opts.signerKey);
        const serialBig = normalizeSerialBig(opts.serialNumber);
        const sigAlg = signatureAlgNode(sigOid);
        const tbsChildren = [
            A.create(A.Class.CONTEXT, 0, true, [A.integer(2)]),
            A.integer(serialBig),
            sigAlg,
            encodeName(opts.issuer),
            A.seq([A.timeNode(opts.notBefore), A.timeNode(opts.notAfter)]),
            encodeName(opts.subject),
            spkiNodeFromPublicKey(opts.publicKey)
        ];
        const extNodes = encodeExtensionNodes(opts.extensions || [], opts.publicKey);
        if (extNodes.length) {
            tbsChildren.push(A.create(A.Class.CONTEXT, 3, true, [A.seq(extNodes)]));
        }
        const tbs = A.seq(tbsChildren);
        const tbsDer = A.toDer(tbs);
        const sig = signData(opts.signerKey, sigOid, tbsDer);
        const certDer = A.toDer(A.seq([tbs, sigAlg, A.bitString(sig)]));
        const cert = parseCertificate(certDer);
        cert.pem = U.pemEncode('CERTIFICATE', certDer);
        return cert;
    }

    function createCsr(opts) {
        const sigOid = resolveSigOid(opts, opts.privateKey);
        const sigAlg = signatureAlgNode(sigOid);
        const extNodes = encodeExtensionNodes(opts.extensions || [], opts.publicKey);
        const attrNodes = [];
        if (extNodes.length) {
            attrNodes.push(A.seq([
                A.oidNode(OID.extensionRequest),
                A.setOf([A.seq(extNodes)])
            ]));
        }
        const criChildren = [
            A.integer(0),
            encodeName(opts.subject),
            spkiNodeFromPublicKey(opts.publicKey),
            A.create(A.Class.CONTEXT, 0, true, attrNodes)
        ];
        const cri = A.seq(criChildren);
        const criDer = A.toDer(cri);
        const sig = signData(opts.privateKey, sigOid, criDer);
        const csrDer = A.toDer(A.seq([cri, sigAlg, A.bitString(sig)]));
        return { pem: U.pemEncode('CERTIFICATE REQUEST', csrDer), der: csrDer };
    }

    function verifyCertificateSignature(cert, issuerCert) {
        const sigOid = cert.signatureAlgorithm.oid || cert.siginfo.algorithmOid;
        const pub = issuerCert.publicKey;
        return verifyData(pub, sigOid, cert.tbsDer, cert.signature);
    }

    function isCaCert(cert) {
        const bc = (cert.extensions || []).find(function (e) { return e.name === 'basicConstraints'; });
        if (!bc) return cert.version === 1;
        return !!bc.cA;
    }

    function verifyChain(leaf, chainCerts) {
        const pool = (chainCerts || []).slice();
        const now = new Date();
        function checkValidity(c, label) {
            if (now < c.validity.notBefore || now > c.validity.notAfter) {
                throw new Error(label + '不在有效期内');
            }
        }
        let current = leaf;
        const seen = new Set();
        for (let depth = 0; depth < 20; depth++) {
            const selfSigned = nameEquals(current.subject, current.issuer);
            if (selfSigned) {
                if (current === leaf) {
                    throw new Error('证书链不完整：叶子证书为自签，缺少上级 CA 证书');
                }
                if (!verifyCertificateSignature(current, current)) {
                    throw new Error('根证书自签名验证失败');
                }
                return true;
            }
            const key = attrsToString(current.issuer);
            if (seen.has(key)) throw new Error('证书链存在循环');
            seen.add(key);
            const issuer = pool.find(function (c) { return nameEquals(c.subject, current.issuer); });
            if (!issuer) throw new Error('证书链不完整：找不到签发者 ' + attrsToString(current.issuer));
            checkValidity(issuer, '中间/根证书');
            if (!isCaCert(issuer)) throw new Error('签发者证书未设置 CA:TRUE 基本约束');
            const ku = (issuer.extensions || []).find(function (e) { return e.name === 'keyUsage'; });
            if (ku && !ku.keyCertSign) throw new Error('签发者证书 KeyUsage 未包含 keyCertSign');
            if (!verifyCertificateSignature(current, issuer)) {
                throw new Error('证书链签名验证失败（' + attrsToString(current.subject) + '）');
            }
            current = issuer;
        }
        throw new Error('证书链过长');
    }

    // ========================================================================
    // SM2（GB/T 32918）密钥与 SM3withSM2 签名（复用 js/sm2.js / js/sm3.js）
    // ========================================================================

    const SM2_DEFAULT_USER_ID = '1234567812345678';

    function sm2Core() {
        if (!global.sm2 || typeof global.sm2.generateKeyPairHex !== 'function') {
            throw new Error('SM2 算法库未加载（js/sm2.js）');
        }
        if (typeof global.sm3 !== 'function') throw new Error('SM3 算法库未加载（js/sm3.js）');
        return global.sm2;
    }

    function normalizeEcPointBytes(point) {
        let bytes;
        if (point instanceof Uint8Array) bytes = point;
        else if (typeof point === 'string') bytes = U.hexToBytes(point);
        else if (point && point.point) bytes = normalizeEcPointBytes(point.point);
        else throw new Error('缺少 EC 公钥点数据');
        if (bytes.length === 64) {
            const out = new Uint8Array(65);
            out[0] = 0x04;
            out.set(bytes, 1);
            return out;
        }
        if (bytes.length === 65 && bytes[0] === 0x04) return new Uint8Array(bytes);
        throw new Error('非法的 EC 公钥点编码（仅支持未压缩格式）');
    }

    function normalizeSm2PrivateKey(privKey) {
        let d = null;
        if (privKey && typeof privKey === 'object') {
            if (privKey.curveOid && privKey.curveOid !== OID.sm2Curve) {
                throw new Error('非 SM2 曲线的 EC 私钥暂不支持 SM2 签名');
            }
            d = privKey.d;
        } else {
            d = privKey;
        }
        if (typeof d !== 'string' || !d) throw new Error('缺少 SM2 私钥标量');
        const h = d.trim().replace(/[\s:]/g, '').replace(/^0x/i, '');
        if (!/^[0-9a-fA-F]{1,64}$/.test(h)) throw new Error('SM2 私钥格式非法');
        return h.padStart(64, '0').toLowerCase();
    }

    function normalizeSm2PublicKey(pubKey) {
        if (typeof pubKey === 'string') {
            const point = normalizeEcPointBytes(pubKey);
            return { curveOid: OID.sm2Curve, point: point, hex: U.bytesToHex(point).toLowerCase() };
        }
        if (pubKey && pubKey.type === 'rsa') throw new Error('该公钥为 RSA 类型，无法执行 SM2 运算');
        if (pubKey && pubKey.type === 'ec') {
            if (pubKey.curveOid && pubKey.curveOid !== OID.sm2Curve) {
                throw new Error('非 SM2 曲线的 EC 公钥暂不支持 SM2 运算');
            }
            const point = normalizeEcPointBytes(pubKey.point || pubKey);
            return { curveOid: pubKey.curveOid || OID.sm2Curve, point: point, hex: U.bytesToHex(point).toLowerCase() };
        }
        throw new Error('缺少 SM2 公钥点数据');
    }

    function sm2GenerateKeyPair() {
        const core = sm2Core();
        const pair = core.generateKeyPairHex();
        const point = normalizeEcPointBytes(String(pair.publicKey).toLowerCase());
        return {
            privateKey: { type: 'ec', curveOid: OID.sm2Curve, d: normalizeSm2PrivateKey(pair.privateKey).toUpperCase(), point: point },
            publicKey: { type: 'ec', curveOid: OID.sm2Curve, point: point }
        };
    }

    function sm2PublicKeyFromPrivate(privKey) {
        const core = sm2Core();
        const d = normalizeSm2PrivateKey(privKey);
        const pubHex = String(core.getPublicKeyFromPrivateKey(d)).toLowerCase();
        return { type: 'ec', curveOid: OID.sm2Curve, point: normalizeEcPointBytes(pubHex) };
    }

    function sm2SignWithSm2(privKey, dataBytes) {
        const core = sm2Core();
        const d = normalizeSm2PrivateKey(privKey);
        const pub = sm2PublicKeyFromPrivate(privKey);
        const sigHex = core.doSignature(dataBytes, d, {
            der: true,
            hash: true,
            userId: SM2_DEFAULT_USER_ID,
            publicKey: U.bytesToHex(pub.point).toLowerCase()
        });
        return U.hexToBytes(sigHex);
    }

    function sm2VerifyWithSm2(pubKey, dataBytes, sigBytes) {
        try {
            const core = sm2Core();
            const pub = normalizeSm2PublicKey(pubKey);
            const sig = sigBytes instanceof Uint8Array ? sigBytes : U.hexToBytes(sigBytes || '');
            if (!sig || !sig.length) return false;
            return core.doVerifySignature(dataBytes, U.bytesToHex(sig).toLowerCase(), pub.hex, {
                der: sig.length !== 64,
                hash: true,
                userId: SM2_DEFAULT_USER_ID
            });
        } catch (e) {
            return false;
        }
    }

    PKI.sm2 = {
        defaultUserId: SM2_DEFAULT_USER_ID,
        generateKeyPair: sm2GenerateKeyPair,
        publicKeyFromPrivate: sm2PublicKeyFromPrivate,
        normalizePublicKey: normalizeSm2PublicKey,
        signWithSm2: sm2SignWithSm2,
        verifyWithSm2: sm2VerifyWithSm2
    };

    PKI.rsa = {
        bitLength: bitLength,
        modPow: modPow,
        parsePublicKey: parsePublicKey,
        publicKeyToSpkiDer: publicKeyToSpkiDer,
        publicKeyToPem: publicKeyToPem,
        publicKeyFromPrivate: publicKeyFromPrivate,
        readPrivateKeyPem: readPrivateKeyPem,
        parsePrivateKeyDer: parsePrivateKeyDer,
        privateKeyToPkcs1Der: privateKeyToPkcs1Der,
        privateKeyToPkcs8Der: privateKeyToPkcs8Der,
        privateKeyToPem: privateKeyToPem,
        sign: pkcs1v15Sign,
        verify: pkcs1v15Verify,
        generateKeyPair: generateKeyPair,
        aesCbcDecrypt: aesCbcDecrypt
    };

    PKI.x509 = {
        parseCertificate: parseCertificate,
        certificateToDer: certificateToDer,
        certificateToPem: certificateToPem,
        parseCsr: parseCsr,
        createCertificate: createCertificate,
        createCsr: createCsr,
        verifyCertificateSignature: verifyCertificateSignature,
        verifyChain: verifyChain,
        attrsToString: attrsToString,
        nameEquals: nameEquals,
        parseName: parseName,
        encodeName: encodeName,
        sigOidForHash: function (hash) { return SIG_OID_BY_HASH[hash]; },
        OID: OID,
        EKU_OIDS: EKU_OIDS
    };
})(typeof window !== 'undefined' ? window : this);
