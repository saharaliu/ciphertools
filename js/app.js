/* 国际、国密加密算法工具集合 - 页面逻辑 */

        let lastFileDataUrl = '';

        // 演示用默认密钥对（仅用于本地测试，请勿用于生产环境）
        const DEFAULT_RSA_PUBLIC_KEY = `-----BEGIN PUBLIC KEY-----
MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA5vAtwmbDgxBGJlMOIqyJ
1EeVmqwW5YuWiMVBGMIyPPwbDbLlCucCU3ZwkFaO0G97oxXkaRfYrfiv8TPi8T4c
HpgxC+oNSbRkw1FhGqd+M7vpy7brApapKmq354/1+bC2c6DvuEizZMkDP4CtfgT/
LD3VPJ+NTHEsbCbBbJcbAuXsphXBAzU69AcGjHUAQEeNezQ7mT0szbLu/edFh4ts
+0JWTLKvrdwEvcIiisldEwPhNKSbf1p3QhnV7sHsbosO7ew+19Abb0xHX/WDsa/o
7hBPE+AFwVzZ20iW8NpBvCZVdZgJeGKvYIbQaDXLxs0fXqFd3QqIB+2noPoBWAgg
ZQIDAQAB
-----END PUBLIC KEY-----`;

        const DEFAULT_RSA_PRIVATE_KEY = `-----BEGIN PRIVATE KEY-----
MIIEvwIBADANBgkqhkiG9w0BAQEFAASCBKkwggSlAgEAAoIBAQDm8C3CZsODEEYm
Uw4irInUR5WarBbli5aIxUEYwjI8/BsNsuUK5wJTdnCQVo7Qb3ujFeRpF9it+K/x
M+LxPhwemDEL6g1JtGTDUWEap34zu+nLtusClqkqarfnj/X5sLZzoO+4SLNkyQM/
gK1+BP8sPdU8n41McSxsJsFslxsC5eymFcEDNTr0BwaMdQBAR417NDuZPSzNsu79
50WHi2z7QlZMsq+t3AS9wiKKyV0TA+E0pJt/WndCGdXuwexuiw7t7D7X0BtvTEdf
9YOxr+juEE8T4AXBXNnbSJbw2kG8JlV1mAl4Yq9ghtBoNcvGzR9eoV3dCogH7aeg
+gFYCCBlAgMBAAECggEAQshh8z3UfCpQnvSVueE7Wm/5C2mIlYjwV0zzrj06Wfht
umBpa+Wx/oDZvGPLmOskTd0e2GVU+7pW5uGiVzEm4JISXOeqQA4ytWjrM9IL5NoK
miajf3QiJ2oFFKnE8BfyKy33JMuhVRvsHIkRose/IwQejhF1ww1XU09B0C1CWmum
YMeYGDwzrkzzMvwP8/A3DEwGfreO+Kt7IyB9BplawWEzzKUoSzqVXfoiE9zmma4+
4KaIJ+NMLvw7Okws3aMMOozUo9wMegH+LlaQZ/kvU3kQlw0nvPY7OFyimcQZ5PXJ
w3NW30Qlf13W7B0Iy7zy7bzwHsHi/rqDw3hTrJfDAQKBgQD/McMPNjPb4GGgQX68
2FKQGQUEJa0sOGgCayzqEXAq9FNv2QjZasG7tKG8hHyMEIsBmDe6X8/0e5X/XvZO
GiYscDdLKYwarAWWOmswsYmDFWQpgG5N205w1BKu8WVpMGbUdZE/SZoqilR30hWI
mhB0Fk+jRN0qaVMuQFQZGgHQXQKBgQDnqtBcAGKTIQmNoOGxFuhqCI8jbD2U8yp0
NdpzI607ZfmHRyD2kU0RDT1bySaHcDK7v8v2piPnkSBkCQyu8mHxHKcF024I5MvS
iJHMKIs6xkvqkoCKDTPMI/UHW4sOq70kzltfDsGJ3kGbIGR91509q70QWJv/fSM/
YA1xTp6vqQKBgQDPBuC2w4M4uoSYzOlzbI82ZYXDQomFmVEPvUDXt0PnJQVXdJwQ
PeJjU/vuAxFDU9xhc8qqATakoWojnTd2TxJu9K525ILL1IhHwqbY/v6PAFicrptN
wD+XmwR5Nk7OEj0p2SL3U8+k+UnjVuSvSEVW2A7NZn2B/aZEnF1da9LS5QKBgQCh
hFoYirwvUA1VDSHNUedgZe9GByU4QAENXK6dL/aLPyGly1WUEuHkTZLF94xBSVxV
wfb2VAccX/ZxSE3re1oFvLBGQ46n7LyeYFEmQe4wYCh1twafOW0vmrIvGwfshpgs
nSLfN26ALNEY0pC9nCIo6R+70cuRaTG18cXthZ7lYQKBgQCfyF91w1xMk3MKxMZH
wTAhUDz7+UzkahSJUi2QQCTwHMCLOGFZkJDheCRxRTxSUBChgLpDgHTcTmK1c7cj
SzN8o3GiAgBROG64dOZKxZ9LfSMXkPy2X4Q221LxeSq0s9NIolpkWdPIjAl8YvsF
aFf7oLVW+EyehZ5axynvBdwImA==
-----END PRIVATE KEY-----`;

        const DEFAULT_SM2_PUBLIC_KEY = `-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoEcz1UBgi0DQgAE9OvPhgBe9znEGbbFXpYKJsjSwSPA
cf4NjN681OMIBEuBSzQx5NhwMF/ucHtaki9hk/Bv5V1so7PsRYCZWgEqgw==
-----END PUBLIC KEY-----`;

        const DEFAULT_SM2_PRIVATE_KEY = `-----BEGIN PRIVATE KEY-----
MIGTAgEAMBMGByqGSM49AgEGCCqBHM9VAYItBHkwdwIBAQQgzcIy+dVe20Sv1pDF
6RidcOwc2aZ/TclbWpIuBLV/s/GgCgYIKoEcz1UBgi2hRANCAAT068+GAF73OcQZ
tsVelgomyNLBI8Bx/g2M3rzU4wgES4FLNDHk2HAwX+5we1qSL2GT8G/lXWyjs+xF
gJlaASqD
-----END PRIVATE KEY-----`;

        const DEFAULT_KEY_MAP = {
            'rsa-public-key': DEFAULT_RSA_PUBLIC_KEY,
            'rsa-private-key': DEFAULT_RSA_PRIVATE_KEY,
            'rsa-sign-public-key': DEFAULT_RSA_PUBLIC_KEY,
            'rsa-sign-private-key': DEFAULT_RSA_PRIVATE_KEY,
            'sm2-public-key': DEFAULT_SM2_PUBLIC_KEY,
            'sm2-private-key': DEFAULT_SM2_PRIVATE_KEY,
            'sm2-sign-public-key': DEFAULT_SM2_PUBLIC_KEY,
            'sm2-sign-private-key': DEFAULT_SM2_PRIVATE_KEY
        };

        function applyDefaultKeys() {
            Object.entries(DEFAULT_KEY_MAP).forEach(([id, value]) => {
                const el = document.getElementById(id);
                if (el && !el.value.trim()) el.value = value;
            });
        }

        function restoreDefaultKeys(scope) {
            const groups = {
                rsa: ['rsa-public-key', 'rsa-private-key', 'rsa-sign-public-key', 'rsa-sign-private-key'],
                sm2: ['sm2-public-key', 'sm2-private-key', 'sm2-sign-public-key', 'sm2-sign-private-key']
            };
            const ids = groups[scope] || [];
            ids.forEach(id => {
                const el = document.getElementById(id);
                if (el) el.value = DEFAULT_KEY_MAP[id];
            });
            syncKeySourceOnClear(ids.join(','));
            rsaUpdateCryptLimit();
        }

        // 「密钥对生成」页产出的密钥历史；仅记录用户实际点击生成的密钥对，不自动填充业务页
        const generatedKeyStore = { RSA: [], SM2: [] };
        const generatedKeySeq = { RSA: 0, SM2: 0 };

        const KEY_SOURCE_GROUPS = {
            'rsa-crypt': {algo: 'RSA', pub: 'rsa-public-key', priv: 'rsa-private-key', status: 'rsa-result', select: 'rsa-crypt-key-source'},
            'sm2-crypt': {algo: 'SM2', pub: 'sm2-public-key', priv: 'sm2-private-key', status: 'sm2-result', select: 'sm2-crypt-key-source'},
            'rsa-sign':  {algo: 'RSA', pub: 'rsa-sign-public-key', priv: 'rsa-sign-private-key', status: 'rsa-sign-result', select: 'rsa-sign-key-source'},
            'sm2-sign':  {algo: 'SM2', pub: 'sm2-sign-public-key', priv: 'sm2-sign-private-key', status: 'sm2-sign-result', select: 'sm2-sign-key-source'}
        };

        function recordGeneratedKeys(algo, pub, priv) {
            const list = generatedKeyStore[algo];
            if (!list || !pub || !priv) return;
            generatedKeySeq[algo] += 1;
            const time = new Date().toTimeString().slice(0, 8);
            const seq = generatedKeySeq[algo];
            list.unshift({id: 'k' + algo + seq, pub, priv, label: `#${seq} (${time})`});
            if (list.length > 10) list.length = 10;
            refreshKeySourceSelects();
        }

        function refreshKeySourceSelects() {
            Object.values(KEY_SOURCE_GROUPS).forEach(g => {
                const sel = document.getElementById(g.select);
                if (!sel) return;
                const prev = sel.value;
                const list = generatedKeyStore[g.algo];
                sel.innerHTML = '';
                const manual = document.createElement('option');
                manual.value = 'manual';
                manual.textContent = t('手动输入 / 默认演示密钥');
                sel.appendChild(manual);
                if (!list.length) {
                    const empty = document.createElement('option');
                    empty.value = 'generated';
                    empty.textContent = t(`复用「密钥对生成」${g.algo} 密钥（尚未生成）`);
                    sel.appendChild(empty);
                } else {
                    list.forEach(item => {
                        const opt = document.createElement('option');
                        opt.value = 'key:' + item.id;
                        opt.textContent = t(`复用「密钥对生成」${g.algo} 密钥 ${item.label}`);
                        sel.appendChild(opt);
                    });
                }
                sel.value = Array.from(sel.options).some(o => o.value === prev) ? prev : 'manual';
            });
        }

        function onKeySourceChange(scope) {
            const g = KEY_SOURCE_GROUPS[scope];
            if (!g) return;
            const sel = document.getElementById(g.select);
            if (!sel) return;
            const val = sel.value;
            if (val === 'manual') return;
            const item = val === 'generated' ? null : generatedKeyStore[g.algo].find(k => 'key:' + k.id === val);
            if (!item) {
                setStatus(g.status, `错误：尚未在「密钥对生成」页生成 ${g.algo} 密钥对，请先前往该页申请`, 'error');
                sel.value = 'manual';
                return;
            }
            const pubEl = document.getElementById(g.pub);
            const privEl = document.getElementById(g.priv);
            if (pubEl) pubEl.value = item.pub;
            if (privEl) privEl.value = item.priv;
            rsaUpdateCryptLimit();
            setStatus(g.status, `已复用「密钥对生成」的 ${g.algo} 密钥 ${item.label}`, 'success');
        }

        function syncKeySourceOnClear(ids) {
            const cleared = new Set(ids.split(',').map(s => s.trim()));
            Object.values(KEY_SOURCE_GROUPS).forEach(g => {
                if (cleared.has(g.pub) || cleared.has(g.priv)) {
                    const sel = document.getElementById(g.select);
                    if (sel) sel.value = 'manual';
                }
            });
        }

        function clearFileField(inputId, infoId, btnId, resultId) {
            const input = document.getElementById(inputId);
            if (input) input.value = '';
            const info = document.getElementById(infoId);
            if (info) info.textContent = t('未选择文件');
            const btn = document.getElementById(btnId);
            if (btn) btn.disabled = true;
            if (inputId === 'hash-file') hashSelectedFile = null;
            if (resultId) clearFields(resultId + (resultId === 'hash-file-result' ? ',hash-error' : ''));
        }

        function clearFileToBase64() {
            const input = document.getElementById('fileInput');
            if (input) input.value = '';
            const label = document.getElementById('fileNameLabel');
            if (label) label.textContent = t('文件名: 未选择文件');
            const meta = document.getElementById('fileMetaLabel');
            if (meta) meta.textContent = '';
            const out = document.getElementById('base64Output');
            if (out) out.textContent = t('文件 Base64 编码');
            lastFileDataUrl = '';
        }

        function updateFileBase64Output() {
            const modeEl = document.getElementById('fileB64Mode');
            const out = document.getElementById('base64Output');
            if (!out || !lastFileDataUrl) return;
            const mode = modeEl ? modeEl.value : 'raw';
            const comma = lastFileDataUrl.indexOf(',');
            const dataPart = comma > -1 ? lastFileDataUrl.slice(comma + 1) : lastFileDataUrl;
            if (mode === 'hex' || mode === 'hex-upper') {
                const hex = bytesToHex(b64ToBytes(dataPart));
                out.textContent = mode === 'hex-upper' ? hex.toUpperCase() : hex;
            } else {
                out.textContent = mode !== 'full' && comma > -1 ? dataPart : lastFileDataUrl;
            }
        }


        // 标签切换功能
        document.querySelectorAll('.tab').forEach(tab => {
            tab.addEventListener('click', function () {
                document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
                document.querySelectorAll('.tab-content').forEach(c => c.classList.remove('active'));
                this.classList.add('active');
                document.getElementById(this.dataset.tab).classList.add('active');
            });
        });

        // 统一的输出、提示与复制工具
        function setStatus(id, message, type) {
            const el = document.getElementById(id);
            if (!el) return;
            el.textContent = t(message);
            el.classList.remove('is-error', 'is-success');
            if (type === 'error') el.classList.add('is-error');
            else if (type === 'success') el.classList.add('is-success');
        }

        function showInlineError(id, message) {
            const el = document.getElementById(id);
            if (!el) return;
            el.textContent = t(message || '');
            el.hidden = !message;
        }

        function copyField(id, btn) {
            const el = document.getElementById(id);
            if (!el) return;
            const text = el.value !== undefined ? el.value : el.textContent;
            if (!text || !text.trim()) {
                if (btn) flashBtn(btn, '内容为空');
                return;
            }
            if (btn) copyText(text, btn);
            else copyText(text);
        }

        function clearFields(ids) {
            ids.split(',').map(s => s.trim()).forEach(id => {
                const el = document.getElementById(id);
                if (!el) return;
                if (el.tagName === 'INPUT' || el.tagName === 'TEXTAREA') el.value = '';
                else el.textContent = '';
                el.classList.remove('is-error', 'is-success');
                if (el.classList.contains('error-text')) el.hidden = true;
            });
            Object.keys(CONVERT_STATUS_IDS).forEach(id => {
                if (ids.split(',').map(s => s.trim()).includes(id)) syncConvertBtn(id);
            });
            syncKeySourceOnClear(ids);
        }

        function clearOutput(panelId) {
            const panel = document.getElementById(panelId);
            if (!panel) return;
            panel.querySelectorAll('textarea').forEach(t => { t.value = ''; });
            panel.hidden = true;
        }

        // RSA密钥对生成
        function modPow(b, e, m) {
            let r = 1n; b %= m;
            while (e > 0n) {if (e & 1n) r = r * b % m; b = b * b % m; e >>= 1n;}
            return r;
        }
        function gcd(a, b) {while (b) {[a, b] = [b, a % b];} return a;}
        function modInv(a, m) {
            let [or, r] = [a % m, m], [os, s] = [1n, 0n];
            while (r) {const q = or / r;[or, r] = [r, or - q * r];[os, s] = [s, os - q * s];}
            return ((os % m) + m) % m;
        }
        function isPrime(n, rounds = 20) {
            if (n < 2n) return false;
            const small = [2n, 3n, 5n, 7n, 11n, 13n, 17n, 19n, 23n, 29n, 31n, 37n];
            for (const p of small) {if (n === p) return true; if (n % p === 0n) return false;}
            let d = n - 1n, r = 0n;
            while (d % 2n === 0n) {d /= 2n; r++;}
            const rand = (max) => {
                const b = new Uint8Array(32); crypto.getRandomValues(b);
                let x = 0n; for (const v of b) x = (x << 8n) | BigInt(v);
                return x % max;
            };
            for (let i = 0; i < rounds; i++) {
                let a = 2n + rand(n - 3n), x = modPow(a, d, n);
                if (x === 1n || x === n - 1n) continue;
                let ok = false;
                for (let j = 1n; j < r; j++) {x = x * x % n; if (x === n - 1n) {ok = true; break;} }
                if (!ok) return false;
            }
            return true;
        }
        function genPrime(bits) {
            while (true) {
                const b = new Uint8Array(bits / 8);
                crypto.getRandomValues(b);
                b[0] |= 0xC0;
                b[b.length - 1] |= 0x01;
                let n = 0n; for (const v of b) n = (n << 8n) | BigInt(v);
                if (isPrime(n)) return n;
            }
        }
        function bigIntToBytes(n) {
            if (n === 0n) return new Uint8Array([0]);
            let h = n.toString(16);
            if (h.length % 2) h = '0' + h;
            const b = new Uint8Array(h.length / 2);
            for (let i = 0; i < b.length; i++) b[i] = parseInt(h.substr(i * 2, 2), 16);
            return b;
        }
        function derLen(len) {
            if (len < 0x80) return new Uint8Array([len]);
            const a = [];
            while (len > 0) {a.unshift(len & 0xff); len = Math.floor(len / 256);}
            return new Uint8Array([0x80 | a.length, ...a]);
        }
        function der(tag, c) {
            const L = derLen(c.length);
            const o = new Uint8Array(1 + L.length + c.length);
            o[0] = tag; o.set(L, 1); o.set(c, 1 + L.length);
            return o;
        }
        function derInt(n) {
            let b = bigIntToBytes(n);
            if (b[0] & 0x80) {const t = new Uint8Array(b.length + 1); t.set(b, 1); b = t;}
            return der(0x02, b);
        }
        function derSeq(...it) {
            const t = it.reduce((s, x) => s + x.length, 0);
            const c = new Uint8Array(t);
            let o = 0; for (const x of it) {c.set(x, o); o += x.length;}
            return der(0x30, c);
        }

        const OID_RSA = new Uint8Array([0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01]);
        const DER_NULL = new Uint8Array([0x05, 0x00]);
        function pubSPKI(n, e) {
            const alg = derSeq(OID_RSA, DER_NULL);
            const pk = derSeq(derInt(n), derInt(e));
            const bits = new Uint8Array(1 + pk.length);
            bits[0] = 0x00; bits.set(pk, 1);
            return derSeq(alg, der(0x03, bits));
        }
        function privPKCS1(n, e, d, p, q, dp, dq, qinv) {
            return derSeq(derInt(0n), derInt(n), derInt(e), derInt(d),
                derInt(p), derInt(q), derInt(dp), derInt(dq), derInt(qinv));
        }
        function privPKCS8(pk) {
            return derSeq(derInt(0n), derSeq(OID_RSA, DER_NULL), der(0x04, pk));
        }
        function toPem(derB, label) {
            let s = ''; for (const b of derB) s += String.fromCharCode(b);
            return `-----BEGIN ${label}-----\n${btoa(s).match(/.{1,64}/g).join('\n')}\n-----END ${label}-----`;
        }
        function rsaCopy(id, btn) {
            const el = document.getElementById(id);
            if (!el || !el.value) return;

            const done = () => {
                const old = btn.textContent;
                btn.textContent = t('已复制!');
                setTimeout(() => {btn.textContent = old;}, 1200);
            };

            if (navigator.clipboard && window.isSecureContext) {
                navigator.clipboard.writeText(el.value).then(done).catch(fallback);
            } else {
                fallback();
            }

            function fallback() {
                el.select();
                document.execCommand('copy');
                done();
            }
        }


        const OID_EC = new Uint8Array([0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01]);        // 1.2.840.10045.2.1 ecPublicKey
        const OID_SM2CURVE = new Uint8Array([0x06, 0x08, 0x2A, 0x81, 0x1C, 0xCF, 0x55, 0x01, 0x82, 0x2D]); // 1.2.156.10197.1.301 sm2p256v1

        function hexToBytes(hex) {
            hex = String(hex).replace(/[\s:]/g, '');
            if (hex.length % 2) hex = '0' + hex;
            const out = new Uint8Array(hex.length / 2);
            for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.substr(i * 2, 2), 16);
            return out;
        }
        function pemToB64(pem) {
            return String(pem).replace(/-----[^-]+-----/g, '').replace(/\s+/g, '');
        }
        function pemToDer(pem) {
            return b64ToBytes(pemToB64(pem));
        }
        function bytesToBigInt(bytes) {
            let h = '';
            for (let i = 0; i < bytes.length; i++) h += bytes[i].toString(16).padStart(2, '0');
            return BigInt('0x' + (h || '0'));
        }
        function bitString(hex) {                    // BIT STRING，首位 0 表示位数是 8 的倍数
            const raw = hexToBytes(hex);
            const b = new Uint8Array(1 + raw.length);
            b[0] = 0x00; b.set(raw, 1);
            return der(0x03, b);
        }
        function sm2PubPem(pubHex) {                 // SubjectPublicKeyInfo
            const alg = derSeq(OID_EC, OID_SM2CURVE);
            return toPem(derSeq(alg, bitString(pubHex)), 'PUBLIC KEY');
        }
        function sm2PrivPem(privHex, pubHex) {       // PKCS#8 包裹 ECPrivateKey
            const ecPriv = derSeq(
                derInt(1n),
                der(0x04, hexToBytes(privHex)),
                der(0xA0, OID_SM2CURVE),
                der(0xA1, bitString(pubHex))
            );
            return toPem(derSeq(derInt(0n), derSeq(OID_EC, OID_SM2CURVE), der(0x04, ecPriv)), 'PRIVATE KEY');
        }

        function generateRSAKeys(btn) {
            const bits = parseInt(document.getElementById('rsa-key-length').value);
            //const btn = event.target;
            btn.disabled = true;
            const oldText = btn.textContent;
            btn.textContent = t('生成中...');

            setTimeout(() => {
                try {
                    const e = 65537n;
                    const half = Math.floor(bits / 2);
                    let p, q, n, phi;
                    do {
                        p = genPrime(half);
                        q = genPrime(half);
                        n = p * q;
                        phi = (p - 1n) * (q - 1n);
                    } while (gcd(e, phi) !== 1n);

                    const d = modInv(e, phi);
                    let [P, Q] = p > q ? [p, q] : [q, p];
                    const dp = d % (P - 1n), dq = d % (Q - 1n), qinv = modInv(Q, P);

                    document.getElementById('rsa-pub-n').value = n.toString();
                    document.getElementById('rsa-pub-e').value = e.toString();
                    document.getElementById('rsa-priv-n').value = n.toString();
                    document.getElementById('rsa-priv-d').value = d.toString();
                    document.getElementById('rsa-priv-p').value = P.toString();
                    document.getElementById('rsa-priv-q').value = Q.toString();
                    document.getElementById('rsa-priv-dp').value = dp.toString();
                    document.getElementById('rsa-priv-dq').value = dq.toString();
                    document.getElementById('rsa-priv-qinv').value = qinv.toString();

                    const pubDer = pubSPKI(n, e);
                    const privDer = privPKCS8(privPKCS1(n, e, d, P, Q, dp, dq, qinv));
                    const pubPem = toPem(pubDer, 'PUBLIC KEY');
                    const privPem = toPem(privDer, 'PRIVATE KEY');
                    document.getElementById('rsa-pub-pem').value = pubPem;
                    document.getElementById('rsa-priv-pem').value = privPem;
                    recordGeneratedKeys('RSA', pubPem, privPem);

                    showInlineError('rsa-error', '');
                    document.getElementById('rsa-key-result').hidden = false;
                } catch (err) {
                    showInlineError('rsa-error', '生成失败: ' + err.message);
                } finally {
                    btn.disabled = false;
                    btn.textContent = oldText;
                }
            }, 50);
        }

        // 十进制合并复制：从 DOM 直接读，不改 generateRSAKeys
        const RSA_DEC_SEP = ',';   // ★ 若粘贴后解析失败，改成 '\n'

        function rsaCopyDecimal(kind, btn) {
            const ids = kind === 'pub'
                ? ['rsa-pub-n', 'rsa-pub-e']
                : ['rsa-priv-n', 'rsa-priv-d', 'rsa-priv-p', 'rsa-priv-q',
                    'rsa-priv-dp', 'rsa-priv-dq', 'rsa-priv-qinv'];

            const vals = ids.map(id => {
                const el = document.getElementById(id);
                return el ? el.value.trim() : '';
            });

            if (vals.some(v => !v)) {
                flashBtn(btn, '请先生成密钥');
                return;
            }
            copyText(vals.join(RSA_DEC_SEP), btn);
        }

        function copyText(text, btn) {
            const done = () => flashBtn(btn, '已复制!');
            if (navigator.clipboard && window.isSecureContext) {
                navigator.clipboard.writeText(text).then(done).catch(fb);
            } else {
                fb();
            }
            function fb() {
                const ta = document.createElement('textarea');
                ta.value = text;
                document.body.appendChild(ta);
                ta.select();
                document.execCommand('copy');
                document.body.removeChild(ta);
                done();
            }
        }

        function flashBtn(btn, msg) {
            if (!btn.dataset.label) btn.dataset.label = btn.textContent;
            btn.textContent = t(msg);
            clearTimeout(btn._t);
            btn._t = setTimeout(() => {btn.textContent = btn.dataset.label;}, 1200);
        }


        // SM2密钥对生成
        function bytesToHex(bytes) {
            let s = '';
            for (let i = 0; i < bytes.length; i++) s += bytes[i].toString(16).padStart(2, '0');
            return s;
        }
        function _sm2HexToB64(hex) {return bytesToB64(hexToBytes(hex));}
        function _sm2B64ToHex(b64) {return bytesToHex(b64ToBytes(b64));}
        function _sm2ExtractPrivFromDer(der) {
            for (let i = 0; i < der.length - 34; i++) {
                if (der[i] === 0x04 && der[i + 1] === 0x20) {
                    let nonZero = false;
                    for (let j = i + 2; j < i + 34; j++) if (der[j] !== 0) {nonZero = true; break;}
                    if (nonZero) return bytesToHex(der.slice(i + 2, i + 34));
                }
            }
            return null;
        }

        // 私钥规范化：PEM / 裸DER / hex 全覆盖 → 统一输出 64 位 hex
        function _sm2NormPriv(priv) {
            const raw = String(priv == null ? '' : priv).trim();
            if (!raw) throw new Error('SM2 私钥为空');

            // ① PEM
            if (/-----BEGIN/i.test(raw)) {
                const b64 = raw.replace(/-----[^-]*-----/g, '').replace(/\s+/g, '');
                const key = _sm2ExtractPrivFromDer(b64ToBytes(b64));
                if (key) return key;
                throw new Error('无法从 PEM 中解析出 SM2 私钥（非 PKCS#8/EC 格式）');
            }

            // ② hex
            let h = raw.replace(/[\s:]/g, '').toLowerCase();
            if (h.startsWith('0x')) h = h.slice(2);
            if (/^[0-9a-f]+$/.test(h)) {
                if (h.length === 64) return h;
                try {                                   // 可能是 DER hex
                    const key = _sm2ExtractPrivFromDer(hexToBytes(h));
                    if (key) return key;
                } catch (e) { }
                throw new Error('SM2 私钥 hex 长度应为 64，实际 ' + h.length);
            }

            // ③ 裸 Base64 DER
            try {
                const key = _sm2ExtractPrivFromDer(b64ToBytes(raw));
                if (key) return key;
            } catch (e) { }

            throw new Error('无法识别的 SM2 私钥格式');
        }

        const _SM2_USER_ID = '1234567812345678';
        //const pk = _sm2NormPub(publicKeyText);

        // 裸 R||S(128 hex) → DER(hex)
        function _sm2RawToDer(rawHex) {
            const h = String(rawHex).replace(/\s/g, '').toLowerCase();
            if (h.length !== 128) return rawHex;
            const encInt = (bytes) => {
                let i = 0; while (i < bytes.length - 1 && bytes[i] === 0) i++;
                const v = Array.from(bytes.slice(i));
                if (v[0] & 0x80) v.unshift(0);
                return [0x02, v.length, ...v];
            };
            const body = [...encInt(hexToBytes(h.slice(0, 64))),
            ...encInt(hexToBytes(h.slice(64)))];
            return bytesToHex(new Uint8Array([0x30, body.length, ...body]));
        }

        // DER(hex) → 裸 R||S(128 hex)，同时校验 DER 结构
        function _sm2DerToRaw(derHex) {
            const bytes = hexToBytes(derHex);
            let pos = 0;
            const readLen = () => {
                if (pos >= bytes.length) throw new Error('DER 长度越界');
                let len = bytes[pos++];
                if (len & 0x80) {
                    const n = len & 0x7f;
                    if (n === 0 || n > 4) throw new Error('DER 长度字段非法');
                    len = 0;
                    for (let i = 0; i < n; i++) len = (len << 8) | bytes[pos++];
                }
                return len;
            };
            if (bytes.length < 8 || bytes[pos++] !== 0x30) throw new Error('SM2 签名不是合法 DER（缺少 SEQUENCE）');
            const seqLen = readLen();
            if (pos + seqLen !== bytes.length) throw new Error('SM2 签名 DER 长度不一致');
            const readInt = () => {
                if (pos >= bytes.length || bytes[pos++] !== 0x02) throw new Error('SM2 签名 DER 缺少 INTEGER');
                const len = readLen();
                if (len === 0 || pos + len > bytes.length) throw new Error('SM2 签名 DER 整数长度非法');
                let v = bytes.slice(pos, pos + len);
                pos += len;
                while (v.length > 1 && v[0] === 0) v = v.slice(1);
                if (v.length > 32) throw new Error('SM2 签名 DER 整数超出 32 字节');
                const out = new Uint8Array(32);
                out.set(v, 32 - v.length);
                return bytesToHex(out);
            };
            const r = readInt();
            const s = readInt();
            if (pos !== bytes.length) throw new Error('SM2 签名 DER 末尾存在冗余数据');
            return r + s;
        }

        function sigFmtAlgChange() {
            const isSm2 = document.getElementById('sigfmt-alg').value === 'sm2';
            ['sigfmt-in-fmt', 'sigfmt-out-fmt'].forEach(id => {
                const sel = document.getElementById(id);
                if (!sel) return;
                Array.from(sel.options).forEach(o => { if (o.value === 'raw') o.disabled = !isSm2; });
                if (!isSm2 && sel.value === 'raw') sel.value = 'base64';
            });
            const hint = document.getElementById('sigfmt-hint');
            if (hint) hint.textContent = t(isSm2
                ? 'SM2 签名支持 DER ↔ 裸 R||S（128 位 hex）以及 Base64 ↔ Hex 互转。'
                : 'RSA 签名支持 Base64 ↔ Hex 互转，不支持裸 R||S 格式。');
            document.getElementById('sigfmt-input').placeholder = t(isSm2
                ? '粘贴 SM2 签名：Base64 / Hex（DER）/ 裸 R||S（128 位 hex）...'
                : '粘贴 RSA 签名：Base64 / Hex...');
            document.getElementById('sigfmt-output').value = '';
            setStatus('sigfmt-status', isSm2 ? '等待转换 SM2 签名（DER ↔ 裸 R||S、Base64 ↔ Hex）' : '等待转换 RSA 签名（Base64 ↔ Hex）');
        }

        function sigFmtConvert() {
            const alg = document.getElementById('sigfmt-alg').value;
            const inFmt = document.getElementById('sigfmt-in-fmt').value;
            const outFmt = document.getElementById('sigfmt-out-fmt').value;
            const raw = document.getElementById('sigfmt-input').value.trim();
            const outEl = document.getElementById('sigfmt-output');
            if (!raw) {
                setStatus('sigfmt-status', '转换失败：请输入要转换的签名', 'error');
                return;
            }
            try {
                if (alg === 'rsa') {
                    if (inFmt === 'raw' || outFmt === 'raw') {
                        throw new Error('RSA 签名不支持裸 R||S 格式，仅 SM2 可用');
                    }
                    const compact = raw.replace(/\s+/g, '');
                    const hexOnly = compact.replace(/:/g, '');
                    let bytes;
                    if (inFmt === 'hex') {
                        if (!/^[0-9a-fA-F]+$/.test(hexOnly) || hexOnly.length % 2 !== 0) throw new Error('输入不是合法的十六进制签名');
                        bytes = hexToBytes(hexOnly);
                    } else if (inFmt === 'base64') {
                        try { bytes = b64ToBytes(compact); } catch (e) { throw new Error('输入不是合法的 Base64 签名'); }
                    } else {
                        bytes = (/^[0-9a-fA-F]+$/.test(hexOnly) && hexOnly.length % 2 === 0)
                            ? hexToBytes(hexOnly) : b64ToBytes(compact);
                    }
                    if (!bytes.length) throw new Error('签名为空');
                    outEl.value = outFmt === 'hex' ? bytesToHex(bytes) : bytesToB64(bytes);
                    setStatus('sigfmt-status', 'RSA 签名转换成功：' + bytes.length + ' 字节 → ' + (outFmt === 'hex' ? 'Hex' : 'Base64'), 'success');
                } else {
                    const compact = raw.replace(/\s+/g, '');
                    const isHex = /^[0-9a-fA-F]+$/.test(compact) && compact.length % 2 === 0;
                    let derHex;
                    if (inFmt === 'raw') {
                        if (!isHex || compact.length !== 128) throw new Error('裸 R||S 签名应为 128 位十六进制（64 字节）');
                        derHex = _sm2RawToDer(compact.toLowerCase());
                    } else if (inFmt === 'hex') {
                        if (!isHex) throw new Error('输入不是合法的十六进制签名');
                        derHex = compact.length === 128 ? _sm2RawToDer(compact.toLowerCase()) : compact.toLowerCase();
                    } else if (inFmt === 'base64') {
                        let h;
                        try { h = bytesToHex(b64ToBytes(compact)); } catch (e) { throw new Error('输入不是合法的 Base64 签名'); }
                        derHex = h.length === 128 ? _sm2RawToDer(h) : h;
                    } else if (isHex) {
                        derHex = compact.length === 128 ? _sm2RawToDer(compact.toLowerCase()) : compact.toLowerCase();
                    } else {
                        let h;
                        try { h = bytesToHex(b64ToBytes(compact)); } catch (e) { throw new Error('签名格式无法识别（既不是 Hex 也不是 Base64）'); }
                        derHex = h.length === 128 ? _sm2RawToDer(h) : h;
                    }
                    const rawHex = _sm2DerToRaw(derHex);
                    const derBytes = hexToBytes(derHex);
                    let out, desc;
                    if (outFmt === 'base64') {
                        out = bytesToB64(derBytes);
                        desc = 'Base64（DER，' + derBytes.length + ' 字节）';
                    } else if (outFmt === 'hex') {
                        out = derHex;
                        desc = 'Hex（DER，' + derBytes.length + ' 字节）';
                    } else {
                        out = rawHex;
                        desc = '裸 R||S（64 字节，128 位 hex）';
                    }
                    outEl.value = out;
                    setStatus('sigfmt-status', 'SM2 签名转换成功：' + desc, 'success');
                }
            } catch (e) {
                outEl.value = '';
                setStatus('sigfmt-status', '转换失败：' + e.message, 'error');
            }
        }

        // 签名输入嗅探：Base64(DER) / hex(DER) / hex(裸128) / Base64(裸) → 统一 DER hex
        function _sm2SigToDerHex(sigText) {
            const raw = String(sigText).trim().replace(/\s/g, '');
            if (!raw) throw new Error('签名为空');
            if (/^[0-9a-fA-F]+$/.test(raw) && raw.length % 2 === 0) {
                const h = raw.toLowerCase();
                return h.length === 128 ? _sm2RawToDer(h) : h;
            }
            const h = bytesToHex(b64ToBytes(raw));
            return h.length === 128 ? _sm2RawToDer(h) : h;
        }

        //SM2 签名
        function sm2GetUserId() {
            const el = document.getElementById('sm2-sign-userid');
            return el ? el.value : _SM2_USER_ID;
        }

        function sm2Sign() {
            try {
                const msg = document.getElementById('sm2-sign-msg').value;
                const privText = document.getElementById('sm2-sign-private-key').value;
                const pubText = document.getElementById('sm2-sign-public-key').value;
                if (!privText) throw new Error('请先输入SM2私钥');
                if (!pubText) throw new Error('SM2签名需要公钥参与 ZA 计算，请填写公钥');
                if (!msg) throw new Error('请输入签名原文');

                const priv = _sm2NormPriv(privText);
                const pub = _sm2NormPub(pubText);
                const userId = sm2GetUserId();
                const derHex = sm2.doSignature(msg, priv, {
                    der: true, hash: true, publicKey: pub, userId: userId
                });

                document.getElementById('sm2-signature').value = _sm2HexToB64(derHex);
                syncConvertBtn('sm2-signature');
                const nat = document.getElementById('sm2-signature-native');
                if (nat) nat.value = derHex;
                setStatus('sm2-sign-result',
                    '签名成功（DER ' + (derHex.length / 2) + ' 字节，userId=' + userId + '）', 'success');
            } catch (e) {
                setStatus('sm2-sign-result', '错误: ' + e.message, 'error');
            }
        }


        // SM2验签
        function sm2Verify() {
            try {
                const msg = document.getElementById('sm2-sign-msg').value;
                const sigText = document.getElementById('sm2-signature').value;
                const pubText = document.getElementById('sm2-sign-public-key').value;
                if (!pubText) throw new Error('请先输入SM2公钥');
                if (!sigText.trim()) throw new Error('请先输入签名');

                const pub = _sm2NormPub(pubText);
                const derHex = _sm2SigToDerHex(sigText);
                const ok = sm2.doVerifySignature(msg, derHex, pub, {
                    der: true, hash: true, userId: sm2GetUserId()
                });
                setStatus('sm2-sign-result', ok
                    ? '验签通过 ✓'
                    : '验签失败 ✗（消息 / 签名 / 公钥 / userId 四者之一不匹配）', ok ? 'success' : 'error');
            } catch (e) {
                setStatus('sm2-sign-result', '错误: ' + e.message, 'error');
            }
        }
        //if (pk.length !== 130 || !pk.startsWith('04')) {
        //    throw new Error('公钥规范化失败：得到 ' + pk.length + ' 位，应以 04 开头共 130 位');
        //}
        //const hexRaw = sm2.doEncrypt(plaintext, pk, mode);

        // 公钥规范化：确保 04 开头、130 hex
        function _sm2ExtractPointFromDer(der) {
            for (let i = der.length - 65; i >= 0; i--) {
                if (der[i] === 0x04) {
                    let nonZero = false;
                    for (let j = i + 1; j < i + 65; j++) {
                        if (der[j] !== 0) {nonZero = true; break;}
                    }
                    if (nonZero) return bytesToHex(der.slice(i, i + 65));
                }
            }
            return null;
        }

        // 公钥规范化：PEM / 裸DER / hex / 带0x / 缺04 全覆盖
        function _sm2NormPub(pub) {
            const raw = String(pub == null ? '' : pub).trim();
            if (!raw) throw new Error('SM2 公钥为空');

            // ① PEM
            if (/-----BEGIN/i.test(raw)) {
                const b64 = raw.replace(/-----[^-]*-----/g, '').replace(/\s+/g, '');
                const der = b64ToBytes(b64);
                const pt = _sm2ExtractPointFromDer(der);
                if (pt) return pt;
                throw new Error('PEM 中未找到 04 开头的公钥点');
            }

            // ② hex（含 0x / 冒号 / 空格）
            let h = raw.replace(/[\s:]/g, '').toLowerCase();
            if (h.startsWith('0x')) h = h.slice(2);

            if (/^[0-9a-f]+$/.test(h)) {
                if (h.length === 130 && h.startsWith('04')) return h;
                if (h.length === 128) return '04' + h;
                if (h.length === 126) return '0400' + h;      // X 前导零丢失
                if (h.length === 127) return '040' + h;
                if (h.length === 125) return '04000' + h;
                // 其他长度：试着当 DER hex
                try {
                    const pt = _sm2ExtractPointFromDer(hexToBytes(h));
                    if (pt) return pt;
                } catch (e) { }
                throw new Error('SM2 公钥 hex 长度异常：' + h.length + '（应为 130 或 128）');
            }

            // ③ 裸 Base64 DER
            try {
                const pt = _sm2ExtractPointFromDer(b64ToBytes(raw));
                if (pt) return pt;
            } catch (e) { }

            throw new Error('无法识别的 SM2 公钥格式（既不是 hex 也不是 PEM/DER）');
        }

        // 自动嗅探解密：hex/Base64 × 带/不带04 × C1C3C2/C1C2C3
        function sm2StdDecrypt(cipherText, privKey) {
            const raw = String(cipherText == null ? '' : cipherText).trim();
            if (!raw) throw new Error('密文为空');

            const compact = raw.replace(/\s+/g, '');
            const hexCands = [];
            if (/^[0-9a-fA-F]+$/.test(compact) && compact.length % 2 === 0) {
                hexCands.push(compact.toLowerCase());
            } else {
                try {hexCands.push(_sm2B64ToHex(compact));} catch (e) { }
            }
            if (!hexCands.length) throw new Error('密文既不是合法 hex 也不是合法 Base64');

            const tried = [];
            for (const h0 of hexCands) {
                const variants = [h0];
                if (h0.startsWith('04')) variants.push(h0.slice(2));
                else variants.push('04' + h0);

                for (const h of variants) {
                    for (const mode of [1, 0]) {
                        const tag = (mode === 1 ? 'C1C3C2' : 'C1C2C3') +
                            '/' + (h.startsWith('04') ? '带04' : '无04');
                        try {
                            const r = sm2.doDecrypt(h, privKey, mode, {output: 'string'});
                            // doDecrypt 内部已通过 C3 校验保证解密正确，空明文也应视为成功
                            if (typeof r === 'string') return r;
                        } catch (e) { }
                        tried.push(tag);
                    }
                }
            }
            throw new Error('SM2 解密失败，已尝试：' + tried.join('、'));
        }

        function generateSM2Keys() {
            try {
                const keyPair = sm2.generateKeyPairHex();

                // sm2.js 返回 130 位 hex（04 + X(64) + Y(64)），兼容个别版本不带 04 的情况
                let pub = keyPair.publicKey.toLowerCase();
                if (pub.length === 128) pub = '04' + pub;

                const priv = keyPair.privateKey.toLowerCase();
                const X = pub.slice(2, 66);
                const Y = pub.slice(66, 130);

                document.getElementById('sm2-pub').value = pub;
                document.getElementById('sm2-priv').value = priv;
                document.getElementById('sm2-pub-x').value = X;
                document.getElementById('sm2-pub-y').value = Y;

                const pubPem = sm2PubPem(pub);
                const privPem = sm2PrivPem(priv, pub);
                document.getElementById('sm2-pub-pem').value = pubPem;
                document.getElementById('sm2-priv-pem').value = privPem;
                recordGeneratedKeys('SM2', pubPem, privPem);

                showInlineError('sm2-error', '');
                document.getElementById('sm2-key-result').hidden = false;
            } catch (error) {
                showInlineError('sm2-error', '错误: ' + error.message);
                document.getElementById('sm2-key-result').hidden = false;
            }
        }

        function sm2Copy(id, btn) {
            copyField(id, btn);
        }

        // AES加密
        // 轻量 ASN.1 读取：跳过 tag，返回内容区 [start, end)
        function _nkAsn1Read(der, pos) {
            let p = pos + 1;
            let len = der[p++];
            if (len & 0x80) {
                const n = len & 0x7f;
                len = 0;
                for (let i = 0; i < n; i++) len = (len << 8) | der[p++];
            }
            return [p, p + len];
        }

        
        // PKCS#8 DER → PKCS#1 RSAPrivateKey DER
        // PKCS#8 = SEQUENCE{ version, AlgorithmIdentifier, OCTET STRING(PKCS#1) }

        
        // ---- PEM 剥离 ----
        function _rsaStripPem(text) {
            const m = String(text).match(/-----BEGIN ([^-]+)-----([\s\S]*?)-----END \1-----/);
            if (!m) return null;
            return {label: m[1].trim(), b64: m[2].replace(/\s+/g, '')};
        }

        // ---- 单个 token → 十进制字符串 ----
        function _rsaTokToDec(tok) {
            const s = String(tok).trim();
            if (!s) return null;
            if (/^0x[0-9a-f]+$/i.test(s)) return BigInt(s).toString();
            if (/^[0-9]+$/.test(s)) return BigInt(s).toString();
            if (/^[0-9a-f]+$/i.test(s)) return BigInt('0x' + s).toString();
            return null;
        }
        function _rsaParseNumbers(text) {
            const toks = String(text).split(/[\s,;|]+/).filter(Boolean);
            if (!toks.length) return null;
            const out = [];
            for (const t of toks) {
                const v = _rsaTokToDec(t);
                if (v === null) return null;
                out.push(v);
            }
            return out;
        }

        // ---- 公钥：任意输入 → {n, e} ----
        function rsaExtractPublic(text) {
            const src = String(text == null ? '' : text).trim();
            if (!src) throw new Error('RSA公钥为空');

            // ① rsa.js 原生文本格式
            const nMatch = src.match(/模数\s*\(?\s*n\s*\)?\s*[:：]\s*([0-9a-fA-Fx]+)/);
            if (nMatch) {
                const eMatch = src.match(/指数\s*\(?\s*e\s*\)?\s*[:：]\s*([0-9a-fA-Fx]+)/);
                return {n: _rsaTokToDec(nMatch[1]), e: eMatch ? _rsaTokToDec(eMatch[1]) : '65537'};
            }
            // ② PEM
            const pem = _rsaStripPem(src);
            if (pem) {
                const r = _rsaParseDer(b64ToBytes(pem.b64));
                if (r.type !== 'public') throw new Error('这是一把私钥，不能当公钥使用');
                return {n: r.n, e: r.e};
            }
            // ③ 裸 base64 DER（无头尾）
            if (/^[A-Za-z0-9+/=\s]+$/.test(src) && /[A-Za-z+/=]/.test(src)) {
                try {
                    const r = _rsaParseDer(b64ToBytes(src.replace(/\s+/g, '')));
                    if (r.type === 'public') return {n: r.n, e: r.e};
                } catch (e) { }
            }
            // ④ 裸 hex DER
            const hexOnly = src.replace(/\s+/g, '');
            if (/^[0-9a-fA-F]+$/.test(hexOnly) && hexOnly.length % 2 === 0 && /^30/i.test(hexOnly)) {
                try {
                    const r = _rsaParseDer(hexToBytes(hexOnly));
                    if (r.type === 'public') return {n: r.n, e: r.e};
                } catch (e) { }
            }
            // ⑤ 数值串：n,e 或 n,e,... 或单独 n
            const nums = _rsaParseNumbers(src);
            if (nums && nums.length >= 1) {
                if (nums.length === 1) return {n: nums[0], e: '65537'};
                return {n: nums[0], e: nums[1]};
            }
            throw new Error('RSA公钥无法识别（支持 PEM/DER、n,e 合并串、"模数(n)/指数(e)"文本）');
        }

        // ---- 私钥：任意输入 → {n, d} ----
        function rsaExtractPrivate(text) {
            const src = String(text == null ? '' : text).trim();
            if (!src) throw new Error('RSA私钥为空');

            // ① rsa.js 原生文本格式
            const nMatch = src.match(/模数\s*\(?\s*n\s*\)?\s*[:：]\s*([0-9a-fA-Fx]+)/);
            const dMatch = src.match(/指数\s*\(?\s*d\s*\)?\s*[:：]\s*([0-9a-fA-Fx]+)/);
            if (nMatch && dMatch) return {n: _rsaTokToDec(nMatch[1]), d: _rsaTokToDec(dMatch[1])};

            // ② PEM
            const pem = _rsaStripPem(src);
            if (pem) {
                const r = _rsaParseDer(b64ToBytes(pem.b64));
                if (r.type !== 'private') throw new Error('这是一把公钥，不能当私钥使用');
                return {n: r.n, d: r.d};
            }
            // ③ 裸 base64 DER
            if (/^[A-Za-z0-9+/=\s]+$/.test(src) && /[A-Za-z+/=]/.test(src)) {
                try {
                    const r = _rsaParseDer(b64ToBytes(src.replace(/\s+/g, '')));
                    if (r.type === 'private') return {n: r.n, d: r.d};
                } catch (e) { }
            }
            // ④ 裸 hex DER
            const hexOnly = src.replace(/\s+/g, '');
            if (/^[0-9a-fA-F]+$/.test(hexOnly) && hexOnly.length % 2 === 0 && /^30/i.test(hexOnly)) {
                try {
                    const r = _rsaParseDer(hexToBytes(hexOnly));
                    if (r.type === 'private') return {n: r.n, d: r.d};
                } catch (e) { }
            }
            // ⑤ 数值串
            const nums = _rsaParseNumbers(src);
            if (nums && nums.length >= 2) {
                if (nums.length === 8) return {n: nums[0], d: nums[2]};  // n,e,d,p,q,dp,dq,qinv
                if (nums.length === 7) return {n: nums[0], d: nums[1]};  // n,d,p,q,dp,dq,qinv
                return {n: nums[0], d: nums[1]};                          // n,d
            }
            throw new Error('RSA私钥无法识别（支持 PEM/DER、7或8值合并串、"模数(n)/指数(d)"文本）');
        }

        // ---- 输出 rsa.js 认识的原生文本 ----

        
        // 公钥 PEM(X.509 SubjectPublicKeyInfo) → 04+X+Y hex
        // 私钥 PEM(PKCS#8 或裸 ECPrivateKey) → 32字节 hex



        function signAlgChange() {
            const alg = document.getElementById('sign-alg').value;
            const rsaPanel = document.getElementById('sign-rsa-panel');
            const sm2Panel = document.getElementById('sign-sm2-panel');
            if (rsaPanel) rsaPanel.hidden = alg !== 'rsa';
            if (sm2Panel) sm2Panel.hidden = alg !== 'sm2';
        }

        function symAlgChange() {
            const alg = document.getElementById('sym-alg').value;
            const aesPanel = document.getElementById('sym-aes-panel');
            const sm4Panel = document.getElementById('sym-sm4-panel');
            if (aesPanel) aesPanel.hidden = alg !== 'aes';
            if (sm4Panel) sm4Panel.hidden = alg !== 'sm4';
        }

        function asymAlgChange() {
            const alg = document.getElementById('asym-alg').value;
            const rsaPanel = document.getElementById('asym-rsa-panel');
            const sm2Panel = document.getElementById('asym-sm2-panel');
            if (rsaPanel) rsaPanel.hidden = alg !== 'rsa';
            if (sm2Panel) sm2Panel.hidden = alg !== 'sm2';
        }

        function aesModeChange() {
            const mode = document.getElementById('aes-mode').value;
            const wrap = document.getElementById('aes-iv-wrap');
            const hint = document.getElementById('aes-mode-hint');
            const ecb = mode === 'ECB';
            if (wrap) wrap.hidden = ecb;
            if (hint) hint.textContent = t(ecb
                ? 'ECB 模式不使用 IV，已隐藏 IV 输入框'
                : mode === 'GCM'
                    ? 'GCM 模式需要 16 字节 IV（UTF-8 文本），密文含 16 字节认证标签；可点击「生成 IV」'
                    : mode + ' 模式需要 16 字节 IV（UTF-8 文本），可点击「生成 IV」');
        }

        function sm4ModeChange() {
            const mode = document.getElementById('sm4-mode').value;
            const wrap = document.getElementById('sm4-iv-wrap');
            const hint = document.getElementById('sm4-mode-hint');
            const ecb = mode === 'ecb';
            if (wrap) wrap.hidden = ecb;
            if (hint) hint.textContent = t(ecb
                ? 'ECB 模式不使用 IV，已隐藏 IV 输入框'
                : 'CBC 模式需要 32 位 hex IV，可点击「生成 IV」');
        }

        function rsaUpdateCryptLimit() {
            const el = document.getElementById('rsa-crypt-limit');
            if (!el) return;
            const padEl = document.getElementById('rsa-padding');
            const oaep = padEl && padEl.value === 'oaep';
            const overhead = oaep ? 66 : 11; // OAEP-SHA256: 2*hLen + 2 = 66；PKCS#1 v1.5: 11
            const padName = oaep ? 'OAEP（SHA-256）' : 'PKCS#1 v1.5';
            const base = `RSA ${padName} 单次加密明文上限 = 模长（字节）− ${overhead}（2048 位≈${256 - overhead} 字节）；超长文本请先使用 AES / SM4 加密。`;
            const pubEl = document.getElementById('rsa-public-key');
            const text = pubEl ? pubEl.value : '';
            if (!text.trim()) {
                el.textContent = t(base);
                return;
            }
            try {
                const k = rsaExtractPublic(text);
                const n = BigInt(k.n);
                const bits = n.toString(2).length;
                el.textContent = t('当前公钥约 ' + bits + ' 位，RSA ' + padName + ' 单次加密明文上限 ' +
                    Math.max(0, Math.ceil(bits / 8) - overhead) + ' 字节；超长文本请先使用 AES / SM4 加密。');
            } catch (e) {
                el.textContent = t(base);
            }
        }

        function rsaPaddingChange() {
            rsaUpdateCryptLimit();
        }

        function aesEncrypt() {
            const plaintext = document.getElementById('aes-plaintext').value;
            const key = document.getElementById('aes-key').value;
            const mode = document.getElementById('aes-mode').value;
            const iv = document.getElementById('aes-iv').value;
            setStatus('aes-result', '加密中...');
            new AES().encrypt(plaintext, key, mode, 'PKCS7', iv)
                .then(ciphertext => {
                    document.getElementById('aes-ciphertext').value = ciphertext;
                    syncConvertBtn('aes-ciphertext');
                    setStatus('aes-result', 'AES 加密成功，结果已填入密文框', 'success');
                })
                .catch(error => setStatus('aes-result', '错误: ' + error.message, 'error'));
        }

        // AES解密
        function aesDecrypt() {
            const input = document.getElementById('aes-ciphertext').value.trim();
            const key = document.getElementById('aes-key').value;
            const mode = document.getElementById('aes-mode').value;
            const iv = document.getElementById('aes-iv').value;

            if (!input) {
                setStatus('aes-result', '错误: 请先在密文框粘贴要解密的密文', 'error');
                return;
            }
            // 自动识别编码：Hex 密文先转为 Base64 再解密
            const ciphertext = looksLikeHex(input) ? bytesToB64(hexToBytes(hexNormalize(input))) : input;
            setStatus('aes-result', '解密中...');
            new AES().decrypt(ciphertext, key, mode, 'PKCS7', iv)
                .then(plaintext => {
                    document.getElementById('aes-plaintext').value = plaintext;
                    setStatus('aes-result', 'AES 解密成功，结果已填入明文框', 'success');
                })
                .catch(error => setStatus('aes-result', '错误: ' + error.message, 'error'));
        }

        // SM4加密
        function sm4Encrypt() {
            try {
                const plaintext = document.getElementById('sm4-plaintext').value;
                const key = document.getElementById('sm4-key').value;
                const mode = document.getElementById('sm4-mode').value;
                const iv = document.getElementById('sm4-iv').value;

                const ciphertext = sm4.encrypt(plaintext, key, {mode, iv});
                // 默认输出 Base64（sm4.encrypt 返回 hex，统一转为 Base64）
                document.getElementById('sm4-ciphertext').value = bytesToB64(hexToBytes(ciphertext));
                syncConvertBtn('sm4-ciphertext');
                setStatus('sm4-result', 'SM4 加密成功，结果已填入密文框', 'success');
            } catch (error) {
                setStatus('sm4-result', '错误: ' + error.message, 'error');
            }
        }

        // SM4解密
        function sm4Decrypt() {
            try {
                const ciphertext = document.getElementById('sm4-ciphertext').value.trim();
                const key = document.getElementById('sm4-key').value;
                const mode = document.getElementById('sm4-mode').value;
                const iv = document.getElementById('sm4-iv').value;

                if (!ciphertext) throw new Error('请先在密文框粘贴要解密的密文');
                // 自动识别编码：Base64 / Hex 均可解密，统一转为 hex 后交给 sm4.decrypt
                let ctHex;
                if (looksLikeHex(ciphertext)) {
                    ctHex = hexNormalize(ciphertext);
                } else {
                    const cleaned = cleanBase64(ciphertext);
                    if (!cleaned.ok) throw new Error(cleaned.error || 'Base64 编码非法');
                    ctHex = bytesToHex(b64ToBytes(cleaned.cleaned));
                }
                const plaintext = sm4.decrypt(ctHex, key, {mode, iv});
                document.getElementById('sm4-plaintext').value = plaintext;
                setStatus('sm4-result', 'SM4 解密成功，结果已填入明文框', 'success');
            } catch (error) {
                setStatus('sm4-result', '错误: ' + error.message, 'error');
            }
        }

        // RSA加密
        
        
        function rsaImportPublicKey(rsa, text) {
            const k = rsaExtractPublic(text);
            return {n: k.n, e: k.e};
        }
        function rsaImportPrivateKey(rsa, text) {
            const k = rsaExtractPrivate(text);
            return {n: k.n, d: k.d};
        }
        function bytesToB64(bytes) {
            let bin = '';
            const CHUNK = 0x8000;
            for (let i = 0; i < bytes.length; i += CHUNK) {
                bin += String.fromCharCode.apply(null, bytes.subarray(i, i + CHUNK));
            }
            return btoa(bin);
        }
        function b64ToBytes(b64) {
            const bin = atob(String(b64).replace(/\s+/g, ''));
            const out = new Uint8Array(bin.length);
            for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
            return out;
        }

        // === 密文 / 签名 Base64 ↔ Hex 一键互转 ===
        // 是否为偶数长度十六进制串（忽略空白、冒号、逗号）
        function looksLikeHex(s) {
            const h = String(s || '').replace(/[\s,:]+/g, '');
            return /^[0-9a-fA-F]+$/.test(h) && h.length % 2 === 0;
        }
        function hexNormalize(s) {
            return String(s || '').replace(/[\s,:]+/g, '').toLowerCase();
        }
        const CONVERT_STATUS_IDS = {
            'aes-ciphertext': 'aes-result',
            'sm4-ciphertext': 'sm4-result',
            'rsa-ciphertext': 'rsa-result',
            'sm2-ciphertext': 'sm2-result',
            'rsa-signature': 'rsa-sign-result',
            'sm2-signature': 'sm2-sign-result'
        };
        // 依据当前内容同步转换按钮文案：hex 内容 -> 「转 Base64」，否则 -> 「转 Hex」
        function syncConvertBtn(id) {
            const btn = document.getElementById(id + '-convert');
            if (!btn) return;
            const raw = document.getElementById(id).value.trim();
            btn.textContent = t(looksLikeHex(raw) ? '转 Base64' : '转 Hex');
        }
        function convertFieldEncoding(id, btn) {
            const el = document.getElementById(id);
            if (!el) return;
            const raw = el.value.trim();
            if (!raw) {
                if (btn) flashBtn(btn, '内容为空');
                return;
            }
            const toB64 = looksLikeHex(raw);
            let out;
            try {
                if (toB64) {
                    out = bytesToB64(hexToBytes(hexNormalize(raw)));
                } else {
                    const cleaned = cleanBase64(raw);
                    if (!cleaned.ok) throw new Error(cleaned.error || 'Base64 编码非法');
                    out = bytesToHex(b64ToBytes(cleaned.cleaned));
                }
            } catch (e) {
                const statusId = CONVERT_STATUS_IDS[id];
                if (statusId) setStatus(statusId, '错误: ' + e.message, 'error');
                return;
            }
            el.value = out;
            syncConvertBtn(id);
            const statusId = CONVERT_STATUS_IDS[id];
            if (statusId) setStatus(statusId, toB64 ? '已转换为 Base64' : '已转换为 Hex', 'success');
        }
        function _stdModLen(n) {
            return Math.ceil(BigInt(n).toString(16).length / 2);
        }
        function _stdI2osp(x, k) {
            let hex = BigInt(x).toString(16);
            if (hex.length % 2) hex = '0' + hex;
            if (hex.length > k * 2) throw new Error('整数超出模长');
            hex = hex.padStart(k * 2, '0');
            const out = new Uint8Array(k);
            for (let i = 0; i < k; i++) out[i] = parseInt(hex.substr(i * 2, 2), 16);
            return out;
        }
        function _stdOs2ip(bytes) {
            let v = 0n;
            for (let i = 0; i < bytes.length; i++) v = (v << 8n) | BigInt(bytes[i]);
            return v;
        }
        function _stdRandNonZero(len) {
            const buf = new Uint8Array(len);
            crypto.getRandomValues(buf);
            for (let i = 0; i < len; i++) if (buf[i] === 0) buf[i] = 1;
            return buf;
        }

        // EM = 00 || 02 || PS(非零随机) || 00 || M
        function _stdPadEncrypt(msgBytes, k) {
            if (msgBytes.length > k - 11) {
                throw new Error('明文过长：上限 ' + (k - 11) + ' 字节，当前 ' + msgBytes.length + ' 字节');
            }
            const psLen = k - msgBytes.length - 3;
            const em = new Uint8Array(k);
            em[0] = 0x00;
            em[1] = 0x02;
            em.set(_stdRandNonZero(psLen), 2);
            em[2 + psLen] = 0x00;
            em.set(msgBytes, 3 + psLen);
            return em;
        }
        function _stdUnpadEncrypt(em) {
            if (em[0] !== 0x00 || em[1] !== 0x02) throw new Error('padding 头错误（可能不是 PKCS#1 v1.5 密文）');
            let i = 2;
            while (i < em.length && em[i] !== 0x00) i++;
            if (i >= em.length) throw new Error('padding 分隔符缺失');
            return em.slice(i + 1);
        }
        const _SHA256_K = new Uint32Array([
            0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
            0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
            0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
            0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
            0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
            0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
            0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
            0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
        ]);
        function sha256Bytes(bytes) {
            const l = bytes.length, tl = ((l + 9 + 63) >> 6) << 6, m = new Uint8Array(tl);
            m.set(bytes); m[l] = 0x80;
            const bits = l * 8, hi = Math.floor(bits / 4294967296), lo = bits >>> 0;
            m[tl - 8] = hi >>> 24; m[tl - 7] = hi >>> 16; m[tl - 6] = hi >>> 8; m[tl - 5] = hi & 255;
            m[tl - 4] = lo >>> 24; m[tl - 3] = lo >>> 16; m[tl - 2] = lo >>> 8; m[tl - 1] = lo & 255;
            let h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a,
                h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
            const w = new Uint32Array(64), K = _SHA256_K;
            const rr = (x, n) => ((x >>> n) | (x << (32 - n))) >>> 0;
            for (let o = 0; o < tl; o += 64) {
                for (let i = 0; i < 16; i++)
                    w[i] = ((m[o + i * 4] << 24) | (m[o + i * 4 + 1] << 16) | (m[o + i * 4 + 2] << 8) | m[o + i * 4 + 3]) >>> 0;
                for (let i = 16; i < 64; i++) {
                    const x = w[i - 15], y = w[i - 2];
                    w[i] = (w[i - 16] + (rr(x, 7) ^ rr(x, 18) ^ (x >>> 3)) + w[i - 7] + (rr(y, 17) ^ rr(y, 19) ^ (y >>> 10))) >>> 0;
                }
                let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
                for (let i = 0; i < 64; i++) {
                    const S1 = (rr(e, 6) ^ rr(e, 11) ^ rr(e, 25)) >>> 0;
                    const ch = ((e & f) ^ (~e & g)) >>> 0;
                    const t1 = (h + S1 + ch + K[i] + w[i]) >>> 0;
                    const S0 = (rr(a, 2) ^ rr(a, 13) ^ rr(a, 22)) >>> 0;
                    const mj = ((a & b) ^ (a & c) ^ (b & c)) >>> 0;
                    const t2 = (S0 + mj) >>> 0;
                    h = g; g = f; f = e; e = (d + t1) >>> 0; d = c; c = b; b = a; a = (t1 + t2) >>> 0;
                }
                h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
                h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
            }
            const out = new Uint8Array(32);
            [h0, h1, h2, h3, h4, h5, h6, h7].forEach((v, i) => {
                out[i * 4] = v >>> 24; out[i * 4 + 1] = v >>> 16; out[i * 4 + 2] = v >>> 8; out[i * 4 + 3] = v & 255;
            });
            return out;
        }
        // 明文 → 标准 Base64 密文
        function rsaStdEncrypt(plainText, pubKeyObj) {
            const n = BigInt(pubKeyObj.n), e = BigInt(pubKeyObj.e);
            const k = _stdModLen(n);
            const msg = new TextEncoder().encode(plainText);
            const em = _stdPadEncrypt(msg, k);
            const c = rsaInstance.modPow(_stdOs2ip(em), e, n);
            return bytesToB64(_stdI2osp(c, k));
        }

        // 密文（Base64 / hex / 本站十进制）→ 明文
        function rsaStdDecrypt(cipherText, privKeyObj) {
            const s = String(cipherText == null ? '' : cipherText).trim();
            if (!s) throw new Error('密文为空');
            const n = BigInt(privKeyObj.n), d = BigInt(privKeyObj.d);
            const k = _stdModLen(n);

            // 本站原生：纯十进制
            if (/^\d+$/.test(s)) {
                return rsaInstance.decrypt(privKeyObj, s);
            }

            // 标准：hex 或 Base64
            let ct;
            if (/^[0-9a-fA-F]+$/.test(s) && s.length % 2 === 0) {
                ct = hexToBytes(s);
            } else {
                ct = b64ToBytes(s);
            }
            if (ct.length !== k) {
                throw new Error('密文长度不符：期望 ' + k + ' 字节，实际 ' + ct.length + ' 字节');
            }
            const em = _stdI2osp(rsaInstance.modPow(_stdOs2ip(ct), d, n), k);
            return new TextDecoder().decode(_stdUnpadEncrypt(em));
        }

        // RSA加密
        async function rsaOaepImportKey(pem, isPrivate) {
            const blocks = PKI.util.pemDecode(String(pem || ''));
            const expected = isPrivate ? 'PRIVATE KEY' : 'PUBLIC KEY';
            const b = blocks.find(x => x.type === expected);
            if (!b) throw new Error(`RSA-OAEP 需要标准 PEM ${expected}（不支持合并十进制 / PKCS#1 传统私钥）`);
            return window.crypto.subtle.importKey(
                isPrivate ? 'pkcs8' : 'spki',
                b.body,
                {name: 'RSA-OAEP', hash: 'SHA-256'},
                false,
                [isPrivate ? 'decrypt' : 'encrypt']
            );
        }

        async function rsaEncrypt() {
            try {
                const plaintext = document.getElementById('rsa-crypt-data').value;
                const publicKeyText = document.getElementById('rsa-public-key').value;

                if (!publicKeyText) {
                    throw new Error('请先输入RSA公钥');
                }

                const padEl = document.getElementById('rsa-padding');
                if (padEl && padEl.value === 'oaep') {
                    const key = await rsaOaepImportKey(publicKeyText, false);
                    const cipher = await window.crypto.subtle.encrypt(
                        {name: 'RSA-OAEP'}, key, new TextEncoder().encode(plaintext)
                    );
                    const stdB64 = bytesToB64(new Uint8Array(cipher));
                    document.getElementById('rsa-ciphertext').value = stdB64;
                    syncConvertBtn('rsa-ciphertext');
                    const nativeEl = document.getElementById('rsa-ciphertext-native');
                    if (nativeEl) nativeEl.value = t('（OAEP 模式无原生十进制格式）');
                    setStatus('rsa-result', 'RSA-OAEP 加密成功：密文 ' + stdB64.length + ' 字符（Base64），已填入密文框', 'success');
                    return;
                }

                const rsa = new RSA();
                const publicKey = rsaImportPublicKey(rsa, publicKeyText);

                // 标准格式：PKCS#1 v1.5 + Base64（可与 OpenSSL 互通）
                const stdB64 = rsaStdEncrypt(plaintext, publicKey);
                document.getElementById('rsa-ciphertext').value = stdB64;
                syncConvertBtn('rsa-ciphertext');

                // 本站原生：裸 RSA 十进制（放折叠区，失败不影响主流程）
                const nativeEl = document.getElementById('rsa-ciphertext-native');
                if (nativeEl) {
                    try {
                        nativeEl.value = rsa.encrypt(publicKey, plaintext);
                    } catch (e) {
                        nativeEl.value = t('（明文超出裸RSA长度限制，无原生格式）');
                    }
                }

                setStatus('rsa-result', '加密成功：标准密文 ' + stdB64.length + ' 字符（Base64），已填入密文框', 'success');
            } catch (error) {
                setStatus('rsa-result', '错误: ' + error.message, 'error');
            }
        }

        // RSA解密
        async function rsaDecrypt() {
            try {
                const ciphertext = document.getElementById('rsa-ciphertext').value.trim();
                const privateKeyText = document.getElementById('rsa-private-key').value;

                if (!privateKeyText) throw new Error('请先输入RSA私钥');
                if (!ciphertext) throw new Error('请先在密文框粘贴要解密的密文');

                const padEl = document.getElementById('rsa-padding');
                if (padEl && padEl.value === 'oaep') {
                    const key = await rsaOaepImportKey(privateKeyText, true);
                    const clean = cleanBase64(ciphertext);
                    if (!clean.ok) throw new Error(clean.error);
                    const plainBuf = await window.crypto.subtle.decrypt(
                        {name: 'RSA-OAEP'}, key, b64ToBytes(clean.cleaned)
                    );
                    document.getElementById('rsa-crypt-data').value = new TextDecoder().decode(plainBuf);
                    setStatus('rsa-result', 'RSA-OAEP 解密成功，结果已填入明文框', 'success');
                    return;
                }

                const rsa = new RSA();
                const privateKey = rsaImportPrivateKey(rsa, privateKeyText);

                // 自动分流：纯十进制走原生，其余走标准 Base64 / hex
                const plaintext = rsaStdDecrypt(ciphertext, privateKey);

                document.getElementById('rsa-crypt-data').value = plaintext;
                setStatus('rsa-result', 'RSA 解密成功，结果已填入明文框', 'success');
            } catch (error) {
                setStatus('rsa-result', '错误: ' + error.message, 'error');
            }
        }

        // SM2加密
        function sm2Encrypt() {
            try {
                const plaintext = document.getElementById('sm2-crypt-data').value;
                const publicKeyText = document.getElementById('sm2-public-key').value;
                if (!publicKeyText) throw new Error('请先输入SM2公钥');

                const mode = parseInt(document.getElementById('sm2-cipher-mode').value, 10);
                const enc = document.getElementById('sm2-output-encoding').value;

                const pk = _sm2NormPub(publicKeyText);
                const hexRaw = sm2.doEncrypt(plaintext, pk, mode);   // 原生输出，无04
                const hexStd = '04' + hexRaw;                        // 国标格式，带04

                document.getElementById('sm2-ciphertext').value =
                    enc === 'base64' ? _sm2HexToB64(hexStd) : hexStd;
                syncConvertBtn('sm2-ciphertext');
                document.getElementById('sm2-ciphertext-native').value = hexRaw;

                setStatus('sm2-result', '加密成功：' + (mode === 1 ? 'C1C3C2' : 'C1C2C3') + ' / ' + enc + '，已填入密文框', 'success');
            } catch (error) {
                setStatus('sm2-result', '错误: ' + error.message, 'error');
            }
        }

        // SM2解密
        function sm2Decrypt() {
            try {
                const ciphertext = document.getElementById('sm2-ciphertext').value.trim();
                const privateKeyText = document.getElementById('sm2-private-key').value;
                if (!privateKeyText) throw new Error('请先输入SM2私钥');
                if (!ciphertext) throw new Error('请先在密文框粘贴要解密的密文');

                const priv = _sm2NormPriv(privateKeyText);      // PEM → 64位hex
                const plaintext = sm2StdDecrypt(ciphertext, priv);

                document.getElementById('sm2-crypt-data').value = plaintext;
                const nativeEl = document.getElementById('sm2-ciphertext-native');
                if (nativeEl) nativeEl.value = '';

                setStatus('sm2-result', 'SM2 解密成功，结果已填入明文框（' + plaintext.length + ' 字符）', 'success');
            } catch (error) {
                setStatus('sm2-result', '错误: ' + error.message, 'error');
            }
        }

        // RSA签名验签
        function _der(bytes, pos) {
            if (pos + 2 > bytes.length) throw new Error('ASN.1 越界');
            const tag = bytes[pos++];
            let len = bytes[pos++];
            if (len & 0x80) {const n = len & 0x7f; len = 0; for (let i = 0; i < n; i++) len = (len << 8) | bytes[pos++];}
            if (pos + len > bytes.length) throw new Error('ASN.1 长度越界');
            return {tag, start: pos, end: pos + len};
        }
        function _bigToBytes(v, len) {
            let h = v.toString(16); if (h.length % 2) h = '0' + h;
            const b = hexToBytes(h);
            if (len && b.length < len) {const o = new Uint8Array(len); o.set(b, len - b.length); return o;}
            return b;
        }
        // 统一 DER 解析：支持 SPKI / PKCS#1 公钥 / PKCS#1 私钥 / PKCS#8，返回十进制字符串
        function _rsaParseDer(der) {
            const top = _der(der, 0);
            if (top.tag !== 0x30) throw new Error('不是 DER SEQUENCE');
            const kids = [];
            let p = top.start;
            while (p < top.end) {
                const t = _der(der, p);
                kids.push(t);
                p = t.end;
            }
            if (kids.length < 2) throw new Error('DER 结构过短');
            const k0 = kids[0], k1 = kids[1];
            const dec = (t) => bytesToBigInt(der.slice(t.start, t.end)).toString();

            // SPKI: SEQUENCE { AlgorithmIdentifier(SEQUENCE), BIT STRING }
            if (k0.tag === 0x30 && k1.tag === 0x03) {
                const inner = der.slice(k1.start + (der[k1.start] === 0x00 ? 1 : 0), k1.end);
                const seq = _der(inner, 0);
                const n = _der(inner, seq.start);
                const e = _der(inner, n.end);
                return {
                    type: 'public',
                    n: bytesToBigInt(inner.slice(n.start, n.end)).toString(),
                    e: bytesToBigInt(inner.slice(e.start, e.end)).toString()
                };
            }
            // PKCS#8: SEQUENCE { INTEGER version, SEQUENCE alg, OCTET STRING pkcs1 }
            if (k0.tag === 0x02 && k1.tag === 0x30 && kids.length >= 3 && kids[2].tag === 0x04) {
                return _rsaParseDer(der.slice(kids[2].start, kids[2].end));
            }
            // PKCS#1 公钥: SEQUENCE { INTEGER n, INTEGER e }
            if (k0.tag === 0x02 && k1.tag === 0x02 && kids.length === 2) {
                return {type: 'public', n: dec(k0), e: dec(k1)};
            }
            // PKCS#1 私钥: SEQUENCE { version, n, e, d, ... }
            if (k0.tag === 0x02 && k1.tag === 0x02 && kids.length >= 9) {
                return {type: 'private', n: dec(kids[1]), e: dec(kids[2]), d: dec(kids[3])};
            }
            throw new Error('无法识别的 RSA DER 结构');
        }
        function _rsaKey(text) {
            const raw = String(text).trim();
            if (!raw) throw new Error('RSA 密钥为空');
            let der;
            if (/-----BEGIN/i.test(raw)) {
                der = b64ToBytes(pemToB64(raw));
            } else {
                const h = raw.replace(/[\s:]/g, '');
                der = (/^[0-9a-fA-F]+$/.test(h) && h.length % 2 === 0) ? hexToBytes(h) : b64ToBytes(h);
            }
            const k = _rsaParseDer(der);
            return {
                n: BigInt(k.n),
                e: BigInt(k.e || 0),
                d: k.d ? BigInt(k.d) : undefined
            };
        }
        const _SHA256_DI = hexToBytes('3031300d060960864801650304020105000420');

        // RFC 8017 MGF1-SHA256 与 EMSA-PSS-SHA256（sLen = 32 字节盐）
        function _mgf1Sha256(seed, maskLen) {
            const out = new Uint8Array(maskLen);
            let offset = 0, counter = 0;
            const input = new Uint8Array(seed.length + 4);
            input.set(seed);
            while (offset < maskLen) {
                input[seed.length]     = (counter >>> 24) & 0xff;
                input[seed.length + 1] = (counter >>> 16) & 0xff;
                input[seed.length + 2] = (counter >>> 8) & 0xff;
                input[seed.length + 3] = counter & 0xff;
                const block = sha256Bytes(input);
                const n = Math.min(block.length, maskLen - offset);
                out.set(block.subarray(0, n), offset);
                offset += n;
                counter++;
            }
            return out;
        }

        function _emsaPssEncode(msg, emBits) {
            const hLen = 32, sLen = 32;
            const emLen = Math.ceil(emBits / 8);
            if (emLen < hLen + sLen + 2) throw new Error('密钥太短，无法使用 PSS 填充');
            const mHash = sha256Bytes(new TextEncoder().encode(msg));
            const salt = crypto.getRandomValues(new Uint8Array(sLen));
            const M = new Uint8Array(8 + hLen + sLen);
            M.set(mHash, 8);
            M.set(salt, 8 + hLen);
            const H = sha256Bytes(M);
            const DB = new Uint8Array(emLen - hLen - 1);
            DB[DB.length - sLen - 1] = 0x01;
            DB.set(salt, DB.length - sLen);
            const dbMask = _mgf1Sha256(H, DB.length);
            for (let i = 0; i < DB.length; i++) DB[i] ^= dbMask[i];
            const EM = new Uint8Array(emLen);
            EM.set(DB);
            EM.set(H, DB.length);
            EM[emLen - 1] = 0xbc;
            const unusedBits = 8 * emLen - emBits;
            if (unusedBits) EM[0] &= (0xff >>> unusedBits);
            return EM;
        }

        function _emsaPssVerify(msg, em, emBits) {
            const hLen = 32, sLen = 32;
            const emLen = Math.ceil(emBits / 8);
            if (em.length !== emLen || emLen < hLen + sLen + 2 || em[emLen - 1] !== 0xbc) return false;
            const unusedBits = 8 * emLen - emBits;
            if (unusedBits && (em[0] & (0xff << (8 - unusedBits) & 0xff)) !== 0) return false;
            const maskedDB = em.slice(0, emLen - hLen - 1);
            const H = em.slice(emLen - hLen - 1, emLen - 1);
            const dbMask = _mgf1Sha256(H, maskedDB.length);
            const DB = new Uint8Array(maskedDB.length);
            for (let i = 0; i < DB.length; i++) DB[i] = maskedDB[i] ^ dbMask[i];
            if (unusedBits) DB[0] &= (0xff >>> unusedBits);
            const psLen = DB.length - sLen - 1;
            for (let i = 0; i < psLen; i++) if (DB[i] !== 0) return false;
            if (DB[psLen] !== 0x01) return false;
            const salt = DB.slice(psLen + 1);
            const mHash = sha256Bytes(new TextEncoder().encode(msg));
            const M = new Uint8Array(8 + hLen + sLen);
            M.set(mHash, 8);
            M.set(salt, 8 + hLen);
            const H2 = sha256Bytes(M);
            let diff = 0;
            for (let i = 0; i < hLen; i++) diff |= H[i] ^ H2[i];
            return diff === 0;
        }

        // RSA签名
        function rsaSign() {
            try {
                const msg = document.getElementById('rsa-sign-msg').value;
                const privText = document.getElementById('rsa-sign-private-key').value;
                if (!privText) throw new Error('请先输入RSA私钥');
                if (!msg) throw new Error('请输入签名原文');

                const k = _rsaKey(privText);
                if (!k.d) throw new Error('这是公钥，签名需要私钥');

                const modLen = Math.ceil(k.n.toString(16).length / 2);
                const padding = (document.getElementById('rsa-sign-padding') || {}).value || 'pkcs1';
                let sigBytes, statusText;

                if (padding === 'pss') {
                    const EM = _emsaPssEncode(msg, k.n.toString(2).length - 1);
                    sigBytes = _bigToBytes(modPow(bytesToBigInt(EM), k.d, k.n), modLen);
                    statusText = '签名成功（PSS + SHA-256，' + sigBytes.length + ' 字节）';
                } else {
                    const hash = sha256Bytes(new TextEncoder().encode(msg));
                    const T = new Uint8Array(_SHA256_DI.length + 32);
                    T.set(_SHA256_DI);
                    T.set(hash, _SHA256_DI.length);
                    const psLen = modLen - 3 - T.length;
                    if (psLen < 8) throw new Error('密钥太短（至少 1024 位，建议 2048）');
                    const EM = new Uint8Array(modLen);
                    EM[0] = 0; EM[1] = 1;
                    for (let i = 0; i < psLen; i++) EM[2 + i] = 0xff;
                    EM[2 + psLen] = 0;
                    EM.set(T, 3 + psLen);
                    sigBytes = _bigToBytes(modPow(bytesToBigInt(EM), k.d, k.n), modLen);
                    statusText = '签名成功（PKCS#1 v1.5 + SHA-256，' + sigBytes.length + ' 字节）';
                }

                document.getElementById('rsa-signature').value = bytesToB64(sigBytes);
                syncConvertBtn('rsa-signature');
                const nat = document.getElementById('rsa-signature-native');
                if (nat) nat.value = bytesToHex(sigBytes);
                setStatus('rsa-sign-result', statusText, 'success');
            } catch (e) {
                setStatus('rsa-sign-result', '错误: ' + e.message, 'error');
            }
        }

        //RSA验签
        function rsaVerify() {
            try {
                const msg = document.getElementById('rsa-sign-msg').value;
                const sigText = document.getElementById('rsa-signature').value;
                const pubText = document.getElementById('rsa-sign-public-key').value;
                if (!pubText) throw new Error('请先输入RSA公钥');
                if (!sigText.trim()) throw new Error('请先输入签名');

                const k = _rsaKey(pubText);
                const modLen = Math.ceil(k.n.toString(16).length / 2);
                const padding = (document.getElementById('rsa-sign-padding') || {}).value || 'pkcs1';

                const raw = sigText.trim();
                const sig = /^[0-9a-fA-F\s:]+$/.test(raw)
                    ? hexToBytes(raw.replace(/[\s:]/g, ''))
                    : b64ToBytes(raw.replace(/\s+/g, ''));

                if (sig.length !== modLen) {
                    setStatus('rsa-sign-result',
                        '验签失败 ✗（签名长度 ' + sig.length + ' 字节，密钥模长 ' + modLen + ' 字节）', 'error');
                    return;
                }

                if (padding === 'pss') {
                    const EM = _bigToBytes(modPow(bytesToBigInt(sig), k.e, k.n), modLen);
                    const ok = _emsaPssVerify(msg, EM, k.n.toString(2).length - 1);
                    setStatus('rsa-sign-result', ok ? '验签通过 ✓' : '验签失败 ✗（消息 / 签名 / 公钥不匹配）', ok ? 'success' : 'error');
                    return;
                }

                const EM = _bigToBytes(modPow(bytesToBigInt(sig), k.e, k.n), modLen);
                if (EM[0] !== 0 || EM[1] !== 1) {
                    setStatus('rsa-sign-result', '验签失败 ✗（填充头不符）', 'error');
                    return;
                }
                let i = 2;
                while (i < EM.length && EM[i] === 0xff) i++;
                if (EM[i] !== 0) {
                    setStatus('rsa-sign-result', '验签失败 ✗（PS 分隔符缺失）', 'error');
                    return;
                }

                const T = EM.slice(i + 1);
                const hash = sha256Bytes(new TextEncoder().encode(msg));
                const expect = new Uint8Array(_SHA256_DI.length + 32);
                expect.set(_SHA256_DI);
                expect.set(hash, _SHA256_DI.length);

                let ok = T.length === expect.length;
                if (ok) for (let j = 0; j < T.length; j++) if (T[j] !== expect[j]) {ok = false; break;}

                setStatus('rsa-sign-result', ok
                    ? '验签通过 ✓'
                    : '验签失败 ✗（消息 / 签名 / 公钥不匹配）', ok ? 'success' : 'error');
            } catch (e) {
                setStatus('rsa-sign-result', '错误: ' + e.message, 'error');
            }
        }
        

        const HASH_ALG_META = {
            sha256: {name: 'SHA-256'},
            sha512: {name: 'SHA-512'},
            md5: {name: 'MD5'},
            sm3: {name: 'SM3'}
        };
        const HMAC_ALG_META = {
            sha256: {name: 'HMAC-SHA256'},
            sm3: {name: 'HMAC-SM3'}
        };
        let hashSelectedFile = null;

        function hashSwitchAlg() {
            const alg = document.getElementById('hash-alg').value;
            const meta = HASH_ALG_META[alg] || HASH_ALG_META.sha256;
            document.getElementById('hash-data').placeholder = t('请输入要计算 ' + meta.name + ' 的文本');
            document.getElementById('hash-btn').textContent = t('计算 ' + meta.name);
            document.getElementById('hash-result').textContent = t('文本 ' + meta.name + ' 结果');
            showInlineError('hash-error', '');
        }

        function hashFileSwitchAlg() {
            const alg = document.getElementById('hash-file-alg').value;
            const meta = HASH_ALG_META[alg] || HASH_ALG_META.sha256;
            document.getElementById('hash-file-btn').textContent = t('计算文件 ' + meta.name);
            document.getElementById('hash-file-result').textContent = t('文件 ' + meta.name + ' 结果');
            showInlineError('hash-error', '');
        }

        // 计算文本摘要（SHA-256 / SHA-512 / MD5 / SM3）
        function calculateHash() {
            const alg = document.getElementById('hash-alg').value;
            const meta = HASH_ALG_META[alg] || HASH_ALG_META.sha256;
            const input = document.getElementById('hash-data').value;
            showInlineError('hash-error', '');
            if (!input) {
                showInlineError('hash-error', '请输入要计算 ' + meta.name + ' 的文本');
                return;
            }
            try {
                const bytes = PKI.digest.digest(alg, input);
                const hex = PKI.util.bytesToHex(bytes);
                const lines = [
                    [meta.name + ' 十六进制小写:\n', hex],
                    [meta.name + ' 十六进制大写:\n', hex.toUpperCase()],
                    [meta.name + ' Base64:\n', PKI.util.bytesToBase64(bytes)]
                ];
                if (alg === 'md5') {
                    const hex16 = hex.substring(8, 24);
                    lines.push(['16位 MD5 小写:\n', hex16], ['16位 MD5 大写:\n', hex16.toUpperCase()]);
                }
                const formats = t(lines.map(pair => pair[0] + pair[1]).join('\n\n'));
                document.getElementById('hash-result').textContent =
                    t(meta.name + ' 哈希值:\n\n') + formats + t('\n\n输入文本: ') + input + t('\n字符数: ') + input.length;
            } catch (e) {
                showInlineError('hash-error', meta.name + ' 计算失败: ' + e.message);
            }
        }

        // 计算 HMAC（HMAC-SHA256 / HMAC-SM3）
        function hmacSwitchAlg() {
            const alg = document.getElementById('hmac-alg').value;
            const meta = HMAC_ALG_META[alg] || HMAC_ALG_META.sha256;
            document.getElementById('hmac-btn').textContent = t('计算 ' + meta.name);
            document.getElementById('hmac-result').textContent = t(meta.name + ' 结果');
            showInlineError('hmac-error', '');
        }

        // 按各输入框既有解析规则，固定格式生成安全随机密钥 / IV（silent 用于页面初始化静默填充）
        function generateHmacKey(silent) {
            const key = randomHex(32); // 64 位 hex = 32 字节，满足 RFC 2104 密钥长度 ≥ 摘要长度
            document.getElementById('hmac-key').value = key;
            if (silent !== true) setStatus('hmac-result', '已生成 32 字节 HMAC 密钥（64 位 hex）', 'success');
        }

        function generateAesKey(silent) {
            // AES 密钥按 UTF-8 文本字节解析，故使用可打印 ASCII 字符
            document.getElementById('aes-key').value = randomAlnum(32); // 32 字节 -> AES-256
            if (silent !== true) setStatus('aes-result', '已生成 AES-256 密钥（32 字节）', 'success');
        }

        function generateAesIv(silent) {
            document.getElementById('aes-iv').value = randomAlnum(16); // 16 字节 -> 一个分组
            if (silent !== true) setStatus('aes-result', '已生成 AES IV（16 字节）', 'success');
        }

        function generateSm4Key(silent) {
            // SM4 密钥按 32 位 hex 解析
            document.getElementById('sm4-key').value = randomHex(16);
            if (silent !== true) setStatus('sm4-result', '已生成 SM4 密钥（32 位 hex）', 'success');
        }

        function generateSm4Iv(silent) {
            // SM4 IV 按 32 位 hex 解析
            document.getElementById('sm4-iv').value = randomHex(16);
            if (silent !== true) setStatus('sm4-result', '已生成 SM4 IV（32 位 hex）', 'success');
        }

        function calculateHMAC() {
            const alg = document.getElementById('hmac-alg').value;
            const meta = HMAC_ALG_META[alg] || HMAC_ALG_META.sha256;
            const key = document.getElementById('hmac-key').value;
            const msg = document.getElementById('hmac-data').value;
            showInlineError('hmac-error', '');
            if (!key) {
                showInlineError('hmac-error', '请输入 HMAC 密钥');
                return;
            }
            if (!msg) {
                showInlineError('hmac-error', '请输入要计算 HMAC 的文本');
                return;
            }
            try {
                const bytes = PKI.digest.hmac(alg, PKI.util.utf8ToBytes(key), PKI.util.utf8ToBytes(msg));
                const hex = PKI.util.bytesToHex(bytes);
                document.getElementById('hmac-result').textContent =
                    t(meta.name + ' 结果:\n\n密钥: ') + key + t('\n\n' + meta.name + ' 十六进制小写:\n') + hex +
                    t('\n\n' + meta.name + ' 十六进制大写:\n') + hex.toUpperCase() +
                    t('\n\n' + meta.name + ' Base64:\n') + PKI.util.bytesToBase64(bytes) +
                    t('\n\n输入文本: ') + msg + t('\n字符数: ') + msg.length;
            } catch (e) {
                showInlineError('hmac-error', meta.name + ' 计算失败: ' + e.message);
            }
        }
        // 处理摘要文件选择
        function handleHashFileSelect(input) {
            hashSelectedFile = input.files[0] || null;
            document.getElementById('hash-file-info').textContent =
                hashSelectedFile ? hashSelectedFile.name + ' (' + formatFileSize(hashSelectedFile.size) + ')' : t('未选择文件');
            document.getElementById('hash-file-btn').disabled = !hashSelectedFile;
            showInlineError('hash-error', '');
        }
        // 格式化文件大小
        function formatFileSize(bytes) {
            if (bytes === 0) return '0 Bytes';
            const k = 1024;
            const sizes = ['Bytes', 'KB', 'MB', 'GB'];
            const i = Math.floor(Math.log(bytes) / Math.log(k));
            return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
        }

        // 计算文件摘要
        function calculateHashFile() {
            const algEl = document.getElementById('hash-file-alg');
            const meta = HASH_ALG_META[algEl.value] || HASH_ALG_META.sha256;
            if (!hashSelectedFile) {
                showInlineError('hash-error', '请先选择文件');
                return;
            }
            const resultElement = document.getElementById('hash-file-result');
            resultElement.textContent = t('计算中...');
            showInlineError('hash-error', '');
            const reader = new FileReader();
            reader.onload = function (e) {
                try {
                    const bytes = new Uint8Array(e.target.result);
                    resultElement.textContent = PKI.util.bytesToHex(PKI.digest.digest(algEl.value, bytes));
                } catch (error) {
                    resultElement.textContent = '';
                    showInlineError('hash-error', meta.name + ' 计算错误: ' + error.message);
                }
            };
            reader.onerror = function () {
                resultElement.textContent = '';
                showInlineError('hash-error', '文件读取错误，请重试');
            };
            reader.readAsArrayBuffer(hashSelectedFile);
        }


        // 数据编码
        function doConvEncode() {
            const label = document.getElementById('conv-type').value === 'base64' ? 'Base64' : 'Hex';
            if (!document.getElementById('conv-plain').value) {
                setStatus('conv-status', label + ' 编码失败：请输入要编码的明文', 'error');
                return;
            }
            label === 'Base64' ? doBase64Encode() : doBase16Encode();
            setStatus('conv-status', label + ' 编码成功：共 ' + document.getElementById('conv-cipher').value.length + ' 字符，已填入密文框', 'success');
        }
        function doConvDecode() {
            const label = document.getElementById('conv-type').value === 'base64' ? 'Base64' : 'Hex';
            if (!document.getElementById('conv-cipher').value.trim()) {
                setStatus('conv-status', label + ' 解码失败：请输入要解码的密文', 'error');
                return;
            }
            label === 'Base64' ? doBase64Decode() : doBase16Decode();
        }

        function convSwitchType() {
            const convType = document.getElementById('conv-type').value;
            const label = convType === 'base64' ? 'Base64' : 'Hex';
            document.getElementById('conv-title').textContent = t(label + ' 编解码');
            document.getElementById('conv-btn-encode').textContent = t(label + '编码');
            document.getElementById('conv-btn-decode').textContent = t(label + '解码');
            document.getElementById('conv-plain').placeholder = t('请输入要编码的明文');
            document.getElementById('conv-cipher').placeholder = t('请输入要解码的密文（' + label + '），编码结果也会显示在这里');
            document.getElementById('conv-cipher').value = '';
            const variantWrap = document.getElementById('conv-b64-variant-wrap');
            if (variantWrap) {
                variantWrap.hidden = convType !== 'base64';
                const row = document.getElementById('conv-row');
                if (row) row.classList.toggle('single', variantWrap.hidden);
            }
            setStatus('conv-status', '已切换为 ' + label + '，密文已清空');
        }

        function convSwitchVariant() {
            const v = document.getElementById('conv-b64-variant').value;
            setStatus('conv-status', '已切换为 ' + (v === 'urlsafe' ? 'URL-safe Base64（-_ 且无填充）' : '标准 Base64（+/ 与 = 填充）'));
        }

        // Base64 编码
        function doBase64Encode() {
            const data = document.getElementById("conv-plain").value;
            let out = GMSM.Base64.encode(data);
            const variant = document.getElementById('conv-b64-variant');
            if (variant && variant.value === 'urlsafe') {
                out = out.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
            }
            document.getElementById("conv-cipher").value = out;
        }

        // Base64 解码（自动兼容标准 / URL-safe / Data URL）
        function doBase64Decode() {
            try {
                const r = cleanBase64(document.getElementById("conv-cipher").value.trim());
                if (!r.ok) throw new Error(r.error);
                const plain = GMSM.Base64.decode(r.cleaned);
                document.getElementById("conv-plain").value = plain;
                setStatus('conv-status', 'Base64 解码成功：共 ' + plain.length + ' 字符，已填入明文框', 'success');
            } catch (e) {
                setStatus('conv-status', 'Base64 解码失败：' + e.message, 'error');
            }
        }

        // Base16 编码
        function doBase16Encode() {
            const data = document.getElementById("conv-plain").value;
            document.getElementById("conv-cipher").value = GMSM.Base16.encode(data);
        }

        // Base16 解码
        function doBase16Decode() {
            try {
                const plain = GMSM.Base16.decode(document.getElementById("conv-cipher").value.trim());
                document.getElementById("conv-plain").value = plain;
                setStatus('conv-status', 'Hex 解码成功：共 ' + plain.length + ' 字符，已填入明文框', 'success');
            } catch (e) {
                setStatus('conv-status', 'Hex 解码失败：' + e.message, 'error');
            }
        }

        // 基于文件魔数与 ZIP 内部结构的格式嗅探（修正浏览器给出的 application/octet-stream）
        function sniffFileType(bytes, fileName) {
            const b = bytes;
            if (!b || b.length < 4) return null;
            const starts = sig => sig.every((v, i) => b[i] === v);
            const asciiAt = (off, s) => {
                if (off + s.length > b.length) return false;
                for (let i = 0; i < s.length; i++) if (b[off + i] !== s.charCodeAt(i)) return false;
                return true;
            };
            const head = new Uint8Array(b.subarray(0, Math.min(65536, b.length)));
            const tail = b.length > 65536 ? new Uint8Array(b.subarray(b.length - 65536)) : head;
            const hasAscii = s => {
                const needle = new TextEncoder().encode(s);
                const scan = arr => {
                    outer: for (let i = 0; i + needle.length <= arr.length; i++) {
                        for (let j = 0; j < needle.length; j++) if (arr[i + j] !== needle[j]) continue outer;
                        return true;
                    }
                    return false;
                };
                return scan(head) || scan(tail);
            };
            const nameExt = (String(fileName || '').match(/\.([A-Za-z0-9]+)$/) || [,''])[1].toLowerCase();

            if (starts([0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A])) return {mime: 'image/png', ext: 'png'};
            if (starts([0xFF, 0xD8, 0xFF])) return {mime: 'image/jpeg', ext: 'jpg'};
            if (starts([0x47, 0x49, 0x46, 0x38])) return {mime: 'image/gif', ext: 'gif'};
            if (starts([0x42, 0x4D])) return {mime: 'image/bmp', ext: 'bmp'};
            if (starts([0x25, 0x50, 0x44, 0x46, 0x2D])) return {mime: 'application/pdf', ext: 'pdf'};
            if (starts([0x50, 0x4B, 0x03, 0x04]) || starts([0x50, 0x4B, 0x05, 0x06])) {
                // ZIP 家族：OFD 包内必有 OFD.xml，OOXML 包内有 [Content_Types].xml 及 word/xl/ppt 目录
                if (nameExt === 'ofd' || hasAscii('OFD.xml')) return {mime: 'application/ofd', ext: 'ofd'};
                if (hasAscii('[Content_Types].xml')) {
                    if (hasAscii('word/')) return {mime: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document', ext: 'docx'};
                    if (hasAscii('xl/')) return {mime: 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet', ext: 'xlsx'};
                    if (hasAscii('ppt/')) return {mime: 'application/vnd.openxmlformats-officedocument.presentationml.presentation', ext: 'pptx'};
                }
                return {mime: 'application/zip', ext: 'zip'};
            }
            if (asciiAt(0, 'RIFF') && asciiAt(8, 'WEBP')) return {mime: 'image/webp', ext: 'webp'};
            if (asciiAt(0, 'RIFF') && asciiAt(8, 'WAVE')) return {mime: 'audio/wav', ext: 'wav'};
            if (asciiAt(0, 'OggS')) return {mime: 'audio/ogg', ext: 'ogg'};
            if (asciiAt(4, 'ftyp')) return {mime: 'video/mp4', ext: 'mp4'};
            if (asciiAt(0, 'ID3') || (b[0] === 0xFF && (b[1] & 0xE0) === 0xE0)) return {mime: 'audio/mpeg', ext: 'mp3'};

            const decoder = new TextDecoder();
            const text = decoder.decode(new Uint8Array(b.subarray(0, Math.min(512, b.length)))).trimStart();
            if (text.startsWith('<svg')) return {mime: 'image/svg+xml', ext: 'svg'};
            if (text.startsWith('<?xml') || text.startsWith('<OFD')) return {mime: 'application/xml', ext: 'xml'};
            if (text.startsWith('{') || text.startsWith('[')) {
                try { JSON.parse(decoder.decode(b)); return {mime: 'application/json', ext: 'json'}; } catch (e) {}
            }
            return null;
        }

        // 文件转换
        document.addEventListener('DOMContentLoaded', () => {
            // --- 文件转 Base64 部分 ---
            const fileInput = document.getElementById("fileInput");
            const base64OutputDiv = document.getElementById("base64Output");

            if (typeof (FileReader) === 'undefined') {
                console.error("你的浏览器不支持 FileReader API。");
                fileInput.setAttribute('disabled', 'disabled');
                base64OutputDiv.textContent = t("你的浏览器不支持文件读取功能。");
            } else {
                fileInput.addEventListener('change', parseFileToBase64, false);
            }

            const dropZone = document.getElementById('fileDropZone');
            if (dropZone) {
                dropZone.addEventListener('dragover', e => {
                    e.preventDefault();
                    dropZone.classList.add('dragover');
                });
                dropZone.addEventListener('dragleave', () => dropZone.classList.remove('dragover'));
                dropZone.addEventListener('drop', e => {
                    e.preventDefault();
                    dropZone.classList.remove('dragover');
                    const f = e.dataTransfer && e.dataTransfer.files && e.dataTransfer.files[0];
                    if (f) parseFileToBase64({ target: { files: [f] } });
                });
            }

            function parseFileToBase64(event) {
                const file = event.target.files[0];
                const nameLabel = document.getElementById('fileNameLabel');
                if (!file) {
                    lastFileDataUrl = '';
                    base64OutputDiv.textContent = t("未选择文件。");
                    if (nameLabel) nameLabel.textContent = t('文件名: 未选择文件');
                    return;
                }
                if (nameLabel) nameLabel.textContent = t('文件名: ') + file.name;

                const reader = new FileReader();

                reader.onloadstart = () => {
                    base64OutputDiv.textContent = t("正在读取文件...");
                    // iframe 相关代码已移除
                };

                reader.onload = (e) => {
                    const base64 = e.target.result;
                    const comma = base64.indexOf(',');
                    const dataPart = comma > -1 ? base64.slice(comma + 1) : base64;
                    const declaredMime = comma > -1 ? (base64.slice(5, comma).match(/^([^;]+)/) || [,''])[1].toLowerCase() : '';
                    let result = base64;
                    let mime = declaredMime || file.type || 'application/octet-stream';
                    try {
                        const sniffed = sniffFileType(b64ToBytes(dataPart), file.name);
                        if (sniffed && (!declaredMime || declaredMime === 'application/octet-stream' || sniffed.ext === 'ofd')) {
                            result = 'data:' + sniffed.mime + ';base64,' + dataPart;
                            mime = sniffed.mime;
                        }
                    } catch (err) {}
                    const size = file.size < 1024 ? file.size + ' B'
                        : file.size < 1024 * 1024 ? (file.size / 1024).toFixed(1) + ' KB'
                        : (file.size / 1024 / 1024).toFixed(2) + ' MB';
                    const meta = document.getElementById('fileMetaLabel');
                    if (meta) meta.textContent = t(`文件大小: ${size} | 识别 MIME: ${mime}`);
                    lastFileDataUrl = result;
                    updateFileBase64Output();
                };

                reader.onerror = (e) => {
                    console.error("文件读取失败:", e);
                    base64OutputDiv.textContent = t("文件读取失败。");
                    // iframe 相关代码已移除
                };

                reader.readAsDataURL(file);
            }

            // --- Base64 转文件部分 ---
            const base64Input = document.getElementById('base64Input');
            const fileNameInput = document.getElementById('fileNameInput');
            const downloadButton = document.getElementById('downloadButton');
            const downloadError = document.getElementById('downloadError');
            const decodeTypeEl = document.getElementById('decodeInputType');

            // 将 Hex 输入统一转为 Base64，供后续嗅探与下载逻辑复用
            function normalizeDecodeInput(raw) {
                if (!decodeTypeEl || decodeTypeEl.value !== 'hex') return raw;
                const hex = raw.replace(/[\s,]/g, '');
                if (!hex) return '';
                if (!/^[0-9a-fA-F]+$/.test(hex) || hex.length % 2) {
                    throw new Error('Hex 编码非法：需为偶数位十六进制字符');
                }
                return bytesToB64(hexToBytes(hex));
            }

            decodeTypeEl.addEventListener('change', () => {
                base64Input.placeholder = t(decodeTypeEl.value === 'hex'
                    ? '粘贴 Hex 编码（如 89504e470d0a1a0a...）'
                    : '粘贴 data:image/png;base64,... 或纯 Base64 编码');
                fileNameInput.value = 'downloaded_file';
                base64Input.dispatchEvent(new Event('input'));
            });

            // MIME 类型到文件扩展名的映射表
            const mimeToExtMap = {
                'image/jpeg': 'jpg',
                'image/png': 'png',
                'image/gif': 'gif',
                'image/bmp': 'bmp',
                'image/webp': 'webp',
                'image/svg+xml': 'svg',
                'audio/mpeg': 'mp3',
                'audio/wav': 'wav',
                'audio/ogg': 'ogg',
                'video/mp4': 'mp4',
                'video/webm': 'webm',
                'video/ogg': 'ogg',
                'application/pdf': 'pdf',
                'application/ofd': 'ofd',
                'application/zip': 'zip',
                'application/gzip': 'gz',
                'application/json': 'json',
                'application/xml': 'xml',
                'application/msword': 'doc',
                'application/vnd.openxmlformats-officedocument.wordprocessingml.document': 'docx',
                'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet': 'xlsx',
                'application/vnd.ms-excel': 'xls',
                'application/vnd.ms-powerpoint': 'ppt',
                'application/vnd.openxmlformats-officedocument.presentationml.presentation': 'pptx',
                'text/plain': 'txt',
                'text/html': 'html',
                'text/css': 'css',
                'text/javascript': 'js',
                'application/javascript': 'js',
                'font/ttf': 'ttf',
                'font/woff': 'woff',
                'font/woff2': 'woff2',
                // 更多常见类型可以继续添加
            };

            // 根据 MIME 类型获取文件扩展名
            function getExtensionFromMime(mimeType) {
                return mimeToExtMap[mimeType.toLowerCase()] || null;
            }

            // 监听输入框的变化，自动填充文件名
            base64Input.addEventListener('input', () => {
                let base64String;
                try { base64String = normalizeDecodeInput(base64Input.value.trim()); }
                catch (e) { return; }
                const defaultFileName = "downloaded_file"; // 默认文件名

                // 尝试从 Base64 字符串中提取 MIME 类型
                const mimeMatch = base64String.match(/^data:(.*?);base64,/);
                let detectedMimeType = null;
                if (mimeMatch && mimeMatch[1]) {
                    detectedMimeType = mimeMatch[1];
                }

                let suggestedExtension = detectedMimeType ? getExtensionFromMime(detectedMimeType) : '';
                if (!suggestedExtension || detectedMimeType === 'application/octet-stream') {
                    const commaIndex = base64String.indexOf(',');
                    const dataPart = base64String.startsWith('data:') && commaIndex > -1
                        ? base64String.slice(commaIndex + 1) : base64String;
                    try {
                        const sniffed = sniffFileType(b64ToBytes(dataPart), '');
                        if (sniffed && (!suggestedExtension || sniffed.ext === 'ofd')) {
                            suggestedExtension = sniffed.ext;
                            detectedMimeType = sniffed.mime;
                        }
                    } catch (e) {}
                }

                // 仅在默认文件名（含自动后缀）时更新，不覆盖用户自定义文件名
                const currentName = fileNameInput.value.trim();
                if (currentName === defaultFileName || currentName.startsWith(defaultFileName + '.')) {
                    fileNameInput.value = suggestedExtension
                        ? `${defaultFileName}.${suggestedExtension}` : defaultFileName;
                }
            });
            base64Input.dispatchEvent(new Event('input'));

            downloadButton.addEventListener('click', () => {
                downloadError.textContent = ''; // 清空之前的错误信息
                let base64String;
                try { base64String = normalizeDecodeInput(base64Input.value.trim()); }
                catch (e) { downloadError.textContent = t(e.message); return; }
                let fileName = fileNameInput.value.trim(); // 获取用户输入的文件名

                if (!base64String) {
                    downloadError.textContent = t('请输入 Base64 或 Hex 编码。');
                    return;
                }

                try {
                    let base64Data = base64String;
                    let mimeType = '';

                    const commaIndex = base64String.indexOf(',');
                    if (commaIndex > -1 && base64String.startsWith('data:')) {
                        base64Data = base64String.substring(commaIndex + 1);
                        const mimeMatch = base64String.substring(0, commaIndex).match(/^data:([^;]+);base64/);
                        if (mimeMatch && mimeMatch[1]) mimeType = mimeMatch[1].toLowerCase();
                    }

                    // 将 Base64 字符串解码为二进制数据
                    const byteCharacters = atob(base64Data);
                    const byteNumbers = new Array(byteCharacters.length);
                    for (let i = 0; i < byteCharacters.length; i++) {
                        byteNumbers[i] = byteCharacters.charCodeAt(i);
                    }
                    const byteArray = new Uint8Array(byteNumbers);

                    // 内容嗅探：修正 application/octet-stream，精准识别 OFD / DOCX / XLSX / PPTX 等
                    const sniffed = sniffFileType(byteArray, '');
                    if (sniffed && (!mimeType || mimeType === 'application/octet-stream' || sniffed.ext === 'ofd')) {
                        mimeType = sniffed.mime;
                    }
                    if (!mimeType) mimeType = 'application/octet-stream';
                    const detectedExt = (sniffed && sniffed.ext) || getExtensionFromMime(mimeType) || '';

                    // 文件名补全与后缀校验
                    if (!fileName) {
                        fileName = 'downloaded_file' + (detectedExt ? '.' + detectedExt : '');
                    } else {
                        const dot = fileName.lastIndexOf('.');
                        const hasExt = dot > 0 && dot < fileName.length - 1;
                        if (!hasExt) {
                            if (detectedExt) fileName = fileName + '.' + detectedExt;
                        } else if (detectedExt) {
                            const baseName = fileName.slice(0, dot);
                            const userExtRaw = fileName.slice(dot + 1);
                            const normExt = e => ({jpeg: 'jpg', htm: 'html', tif: 'tiff'}[e] || e);
                            if (normExt(userExtRaw.toLowerCase()) !== normExt(detectedExt.toLowerCase())) {
                                const keepUserExt = window.confirm(t(
                                    `文件名后缀「.${userExtRaw}」与识别到的文件格式（${mimeType}，.${detectedExt}）不匹配。\n` +
                                    `是否仍使用当前后缀？\n\n确定：保留 .${userExtRaw}；取消：改为 .${detectedExt}`
                                ));
                                if (!keepUserExt) fileName = baseName + '.' + detectedExt;
                            }
                        }
                    }
                    fileNameInput.value = fileName;

                    // 创建 Blob 对象
                    const blob = new Blob([byteArray], {type: mimeType});

                    // 创建下载链接
                    const url = URL.createObjectURL(blob);
                    const a = document.createElement('a');
                    a.href = url;
                    a.download = fileName; // 设置下载的文件名

                    // 模拟点击下载
                    document.body.appendChild(a);
                    a.click();
                    document.body.removeChild(a);

                    // 释放 URL 对象
                    URL.revokeObjectURL(url);

                } catch (error) {
                    console.error("Base64 转文件失败:", error);
                    downloadError.textContent = t('转换失败，请检查 Base64 编码是否有效。错误: ' + error.message);
                }
            });
        });

        // 生成当前时间戳
        function formatUTC(date) {
            const p = n => String(n).padStart(2, '0');
            return `${date.getUTCFullYear()}-${p(date.getUTCMonth() + 1)}-${p(date.getUTCDate())} ` +
                `${p(date.getUTCHours())}:${p(date.getUTCMinutes())}:${p(date.getUTCSeconds())} UTC`;
        }

        function generateTimestamp() {
            const timestamp = Date.now();
            const date = new Date(timestamp);
            const milliseconds = timestamp.toString();               // 毫秒时间戳
            const seconds = Math.floor(timestamp / 1000).toString(); // 秒级时间戳
            document.getElementById('timestamp-milliseconds').textContent = milliseconds;
            document.getElementById('timestamp-seconds').textContent = seconds;
            const isoEl = document.getElementById('timestamp-iso');
            const utcEl = document.getElementById('timestamp-utc');
            if (isoEl) isoEl.textContent = date.toISOString();
            if (utcEl) utcEl.textContent = formatUTC(date);
            return timestamp;
        }

        // 转换时间戳
        function timeConvert() {
            const inputValue = document.getElementById('timestamp-input').value.trim();
            const detectedUnitEl = document.getElementById('detected-unit');
            const convertedTimeEl = document.getElementById('converted-time');

            // 清空上次结果
            detectedUnitEl.textContent = '';
            convertedTimeEl.textContent = '';

            if (!inputValue) {
                document.getElementById('detected-unit').textContent = '';
                setStatus('converted-time', '请输入时间戳', 'error');
                return;
            }

            const timestampStr = inputValue.replace(/[^0-9]/g, ''); // 去除非数字字符
            const length = timestampStr.length;

            // 判断位数
            let unit, timestamp;
            if (length === 10) {
                unit = '秒';
                timestamp = parseInt(timestampStr) * 1000;
            } else if (length === 13) {
                unit = '毫秒';
                timestamp = parseInt(timestampStr);
            } else {
                detectedUnitEl.textContent = t(`⚠️ 检测到 ${length} 位数字，无法确定单位`);
                convertedTimeEl.textContent = t('请确认输入的是10位（秒）或13位（毫秒）时间戳');
                return;
            }

            const date = new Date(timestamp);

            // 检查是否有效日期
            if (isNaN(date.getTime())) {
                detectedUnitEl.textContent = t('❌ 无效的时间戳');
                convertedTimeEl.textContent = '';
                return;
            }

            const formattedTime = formatDateTime(date);

            detectedUnitEl.textContent = t('✅ 检测为 ${length} 位 ${unit} 级时间戳')
                .replace('${length}', length).replace('${unit}', t(unit));
            convertedTimeEl.textContent = `${formattedTime}\nUTC: ${formatUTC(date)}\nISO 8601: ${date.toISOString()}`;
        }

        // 格式化日期时间
        function formatDateTime(date) {
            const year = date.getFullYear();
            const month = String(date.getMonth() + 1).padStart(2, '0');
            const day = String(date.getDate()).padStart(2, '0');
            const hours = String(date.getHours()).padStart(2, '0');
            const minutes = String(date.getMinutes()).padStart(2, '0');
            const seconds = String(date.getSeconds()).padStart(2, '0');

            return `${year}-${month}-${day} ${hours}:${minutes}:${seconds}`;

        }

        

        // 字符集定义
        const kgChars = {
            alphanumeric: 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789',
            hex: '0123456789abcdef',
            base64: 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'
        };

        // 统一安全随机源：crypto.getRandomValues + 拒绝采样（无模偏差）
        function randomFromChars(chars, len) {
            const max = Math.floor(256 / chars.length) * chars.length;
            let out = '';
            while (out.length < len) {
                const bytes = PKI.util.randomBytes(len - out.length);
                for (let i = 0; i < bytes.length && out.length < len; i++) {
                    if (bytes[i] < max) out += chars.charAt(bytes[i] % chars.length);
                }
            }
            return out;
        }

        function randomAlnum(len) {
            return randomFromChars(kgChars.alphanumeric, len);
        }

        function randomHex(byteCount) {
            return PKI.util.bytesToHex(PKI.util.randomBytes(byteCount), false);
        }

        // UUID v4 生成函数（RFC 4122）
        function kgGenerateUUID() {
            const b = PKI.util.randomBytes(16);
            b[6] = (b[6] & 0x0f) | 0x40;
            b[8] = (b[8] & 0x3f) | 0x80;
            const h = PKI.util.bytesToHex(b, false);
            return h.slice(0, 8) + '-' + h.slice(8, 12) + '-' + h.slice(12, 16) + '-' + h.slice(16, 20) + '-' + h.slice(20);
        }

        function kgTypeChange() {
            const wrap = document.getElementById('kg-charset-wrap');
            if (wrap) wrap.hidden = document.getElementById('kg-type').value !== 'alphanumeric';
        }

        function kgBuildChars() {
            let chars = '';
            if (document.getElementById('kg-upper').checked) chars += 'ABCDEFGHIJKLMNOPQRSTUVWXYZ';
            if (document.getElementById('kg-lower').checked) chars += 'abcdefghijklmnopqrstuvwxyz';
            if (document.getElementById('kg-digit').checked) chars += '0123456789';
            if (document.getElementById('kg-symbol').checked) chars += '!@#$%^&*';
            if (document.getElementById('kg-no-ambiguous').checked) chars = chars.replace(/[0O1lI]/g, '');
            if (!chars) throw new Error('请至少选择一种字符类型');
            return chars;
        }

        // 核心生成逻辑（支持批量与字符选项）
        function kgGenerate() {
            const lengthInput = document.getElementById('kg-length');
            const typeSelect = document.getElementById('kg-type');
            const outputEl = document.getElementById('kg-output');
            const footerEl = document.getElementById('kg-footer');

            let len = parseInt(lengthInput.value);
            const type = typeSelect.value;

            if (isNaN(len) || len <= 0) len = 12;
            lengthInput.value = len;
            document.getElementById('kg-char-count').textContent = t('字符数: ' + len);

            let count = parseInt(document.getElementById('kg-count').value);
            if (isNaN(count) || count < 1) count = 1;
            if (count > 50) count = 50;
            document.getElementById('kg-count').value = count;

            try {
                const chars = type === 'alphanumeric' ? kgBuildChars() : kgChars[type];
                const lines = [];
                for (let i = 0; i < count; i++) {
                    lines.push(type === 'uuid' ? kgGenerateUUID() : randomFromChars(chars, len));
                }
                outputEl.textContent = lines.join('\n');
                const displayLen = type === 'uuid' ? 36 : len;
                if (footerEl) footerEl.textContent = t(
                    (count > 1 ? `共 ${count} 条 | ` : '') + `长度: ${displayLen} 字符 | 类型: ${type}`
                );
            } catch (e) {
                outputEl.textContent = '';
                if (footerEl) footerEl.textContent = t('错误：' + e.message);
            }
        }

        // 复制功能
        function kgCopy(btn) {
            copyField('kg-output', btn);
        }


        //数据格式化
        function fmtClearError() {
            showInlineError('fmt-error', '');
        }

        // 数据格式化：格式类型 → 处理方式（首项为默认）
        const FMT_METHODS = {
            base64: [
                {value: 'clean', label: '清洗并校验'},
                {value: 'urlsafe', label: '转为 URL-safe Base64'},
                {value: 'strip', label: '仅去空白与非法字符'}
            ],
            json: [
                {value: 'format', label: '格式化（美化缩进）'},
                {value: 'minify', label: '压缩'},
                {value: 'validate', label: '语法校验'},
                {value: 'escape', label: '字符串转义'},
                {value: 'unescape', label: '字符串反转义'}
            ],
            xml: [
                {value: 'format', label: '格式化（美化缩进）'},
                {value: 'minify', label: '压缩'},
                {value: 'validate', label: '语法校验'},
                {value: 'escape', label: '实体转义'},
                {value: 'unescape', label: '实体反转义'}
            ],
            yaml: [
                {value: 'format', label: '缩进整理'},
                {value: 'minify', label: '压缩'},
                {value: 'validate', label: '语法校验'},
                {value: 'escape', label: '实体转义'},
                {value: 'unescape', label: '实体反转义'}
            ],
            html: [
                {value: 'escape', label: 'HTML 实体转义'},
                {value: 'unescape', label: 'HTML 实体反转义'}
            ],
            csv: [
                {value: 'tojson', label: 'CSV 转 JSON'},
                {value: 'fromjson', label: 'JSON 转 CSV'}
            ],
            url: [
                {value: 'encode', label: 'URL 编码'},
                {value: 'decode', label: 'URL 解码'}
            ]
        };
        const FMT_PLACEHOLDERS = {
            base64: '粘贴 Base64 内容（支持 Data URL / URL-safe / 转义）...',
            json: '粘贴 JSON 内容...',
            yaml: '粘贴 YAML 内容...',
            xml: '粘贴 XML 内容...',
            html: '粘贴需要转义或反转义的 HTML 文本...',
            csv: '粘贴 CSV（首行为表头）或 JSON 数组...',
            url: '粘贴要编码或解码的 URL / 文本...'
        };
        const FMT_HINTS = {
            base64: '清洗并校验：去 Data URL 头、空白与非法字符，补 = 并校验；URL-safe 转换会替换 +/ 并去尾部 =。',
            json: '语法校验会输出根类型与键数/元素数；转义与反转义针对 JSON 字符串字面量。',
            yaml: '由自研 js/yaml.js 提供：压缩会移除注释、空行与行尾空白（保留块标量内容）；语法校验为轻量校验；实体转义将文本转为 YAML 双引号标量。',
            xml: '语法校验基于浏览器 DOMParser；实体转义处理 & < > " \'。',
            html: '转义处理 & < > " \'；反转义支持常见命名实体及 &#123; / &#x1F600; 数字实体。',
            csv: 'CSV 转 JSON 以首行作为字段名，支持引号包裹与 "" 转义；JSON 转 CSV 需传入对象数组或单个对象。',
            url: 'URL 编码使用 encodeURIComponent；解码同时支持 %XX 与 + 表示空格。'
        };
        // XML 缩进美化（基于浏览器内置 DOMParser）
        function fmtFormatXML(xml) {
            const doc = new DOMParser().parseFromString(xml, 'application/xml');
            if (doc.querySelector('parsererror')) throw new Error('XML 语法错误');
            const indent = '  ';
            const serialize = (node, depth) => {
                if (node.nodeType === Node.TEXT_NODE) {
                    const text = node.nodeValue.trim();
                    return text ? indent.repeat(depth) + escapeXml(text) + '\n' : '';
                }
                if (node.nodeType !== Node.ELEMENT_NODE) return '';
                const tag = node.tagName;
                const attrs = Array.from(node.attributes)
                    .map(a => ` ${a.name}="${escapeXml(a.value)}"`).join('');
                const children = Array.from(node.childNodes);
                const elementChildren = children.filter(c => c.nodeType === Node.ELEMENT_NODE);
                const text = children.filter(c => c.nodeType === Node.TEXT_NODE)
                    .map(c => c.nodeValue.trim()).join('').trim();
                const pad = indent.repeat(depth);
                if (!elementChildren.length && !text) return `${pad}<${tag}${attrs}/>\n`;
                if (!elementChildren.length) return `${pad}<${tag}${attrs}>${escapeXml(text)}</${tag}>\n`;
                let out = `${pad}<${tag}${attrs}>\n`;
                children.forEach(c => { out += serialize(c, depth + 1); });
                out += `${pad}</${tag}>\n`;
                return out;
            };
            const escapeXml = s => s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
            return serialize(doc.documentElement, 0).trimEnd();
        }
        // 各处理方式的具体实现
        function fmtBase64Clean(input) {
            const r = cleanBase64(input);
            if (!r.ok) throw new Error(r.error);
            return r.cleaned;
        }
        function fmtBase64UrlSafe(input) {
            return fmtBase64Clean(input).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
        }
        function fmtBase64Strip(input) {
            let s = String(input).trim();
            const m = s.match(/^data:[^;]*;base64,([\s\S]+)$/i);
            if (m) s = m[1];
            s = s.replace(/\\n/g, '').replace(/\\r/g, '').replace(/\\t/g, '')
                .replace(/\\\//g, '/').replace(/\\"/g, '"').replace(/\\\\/g, '');
            return s.replace(/[^A-Za-z0-9+/=_-]/g, '');
        }

        function fmtJsonValidate(input) {
            const val = JSON.parse(input);
            const type = Array.isArray(val) ? '数组' : val === null ? 'null' : typeof val;
            const extra = Array.isArray(val) ? '元素数：' + val.length
                : (val && typeof val === 'object' ? '键数：' + Object.keys(val).length
                    : '值：' + String(val).slice(0, 80));
            return '✓ JSON 语法校验通过\n根类型：' + type + '\n' + extra;
        }
        function fmtJsonUnescape(input) {
            const val = JSON.parse(input);
            if (typeof val !== 'string') throw new Error('输入不是 JSON 字符串字面量（需用双引号包裹）');
            return val;
        }

        function fmtXmlParse(input) {
            const doc = new DOMParser().parseFromString(input, 'application/xml');
            if (doc.querySelector('parsererror')) throw new Error('XML 语法错误');
            return doc;
        }
        function fmtXmlMinify(input) {
            return new XMLSerializer().serializeToString(fmtXmlParse(input).documentElement)
                .replace(/>\s+</g, '><').trim();
        }
        function fmtXmlValidate(input) {
            const doc = fmtXmlParse(input);
            return '✓ XML 语法校验通过\n根元素：' + doc.documentElement.tagName +
                '\n元素总数：' + doc.getElementsByTagName('*').length;
        }
        function fmtXmlEscape(input) {
            return String(input).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
                .replace(/"/g, '&quot;').replace(/'/g, '&apos;');
        }
        function fmtXmlUnescape(input) {
            return String(input)
                .replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&quot;/g, '"')
                .replace(/&apos;/g, "'")
                .replace(/&#x([0-9a-fA-F]+);/g, (_, h) => String.fromCodePoint(parseInt(h, 16)))
                .replace(/&#(\d+);/g, (_, d) => String.fromCodePoint(parseInt(d, 10)))
                .replace(/&amp;/g, '&');
        }

        // 常见 HTML 命名实体（不含全部 HTML5 实体，数字实体通用支持）
        const HTML_ENTITIES = {
            amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", nbsp: '\u00A0',
            copy: '\u00A9', reg: '\u00AE', trade: '\u2122', euro: '\u20AC', pound: '\u00A3', yen: '\u00A5', cent: '\u00A2',
            sect: '\u00A7', para: '\u00B6', deg: '\u00B0', plusmn: '\u00B1', times: '\u00D7', divide: '\u00F7',
            frac12: '\u00BD', frac14: '\u00BC', frac34: '\u00BE', sup1: '\u00B9', sup2: '\u00B2', sup3: '\u00B3',
            micro: '\u00B5', middot: '\u00B7', bull: '\u2022', hellip: '\u2026', ndash: '\u2013', mdash: '\u2014',
            lsquo: '\u2018', rsquo: '\u2019', ldquo: '\u201C', rdquo: '\u201D', laquo: '\u00AB', raquo: '\u00BB',
            larr: '\u2190', rarr: '\u2192', uarr: '\u2191', darr: '\u2193', harr: '\u2194',
            check: '\u2713', cross: '\u2717', star: '\u2605', heart: '\u2665', spades: '\u2660', clubs: '\u2663', diams: '\u2666'
        };
        function fmtHtmlEscape(input) {
            return String(input).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
                .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
        }
        function fmtHtmlUnescape(input) {
            return String(input).replace(/&(#x[0-9a-fA-F]+|#\d+|[a-zA-Z][a-zA-Z0-9]+);/g, (m, code) => {
                if (code[0] === '#') {
                    try {
                        const cp = (code[1] === 'x' || code[1] === 'X')
                            ? parseInt(code.slice(2), 16) : parseInt(code.slice(1), 10);
                        return String.fromCodePoint(cp);
                    } catch (e) { return m; }
                }
                return Object.prototype.hasOwnProperty.call(HTML_ENTITIES, code) ? HTML_ENTITIES[code] : m;
            });
        }

        // CSV 解析（RFC 4180：引号包裹、"" 转义、CRLF/LF）
        function fmtCsvParse(text) {
            const rows = [];
            let row = [], field = '', inQuotes = false;
            for (let i = 0; i < text.length; i++) {
                const c = text[i];
                if (inQuotes) {
                    if (c === '"') {
                        if (text[i + 1] === '"') { field += '"'; i++; }
                        else inQuotes = false;
                    } else field += c;
                } else if (c === '"') {
                    inQuotes = true;
                } else if (c === ',') {
                    row.push(field); field = '';
                } else if (c === '\r' || c === '\n') {
                    if (c === '\r' && text[i + 1] === '\n') i++;
                    row.push(field); rows.push(row); row = []; field = '';
                } else field += c;
            }
            if (inQuotes) throw new Error('引号未闭合');
            if (field.length || row.length) { row.push(field); rows.push(row); }
            return rows.filter(r => r.some(cell => cell !== ''));
        }
        function fmtCsvToJson(input) {
            const rows = fmtCsvParse(String(input).replace(/^\uFEFF/, ''));
            if (!rows.length) throw new Error('CSV 内容为空');
            const headers = rows[0].map((h, i) => h.trim() || 'column' + (i + 1));
            const seen = new Set();
            headers.forEach((h, i) => {
                let name = h, n = 2;
                while (seen.has(name)) name = h + '_' + (n++);
                seen.add(name); headers[i] = name;
            });
            const list = rows.slice(1).map(r => {
                const obj = {};
                headers.forEach((h, i) => { obj[h] = r[i] !== undefined ? r[i] : ''; });
                return obj;
            });
            return JSON.stringify(list, null, 2);
        }
        function fmtJsonToCsv(input) {
            const data = JSON.parse(input);
            const list = Array.isArray(data) ? data : (data && typeof data === 'object' ? [data] : null);
            if (!list) throw new Error('JSON 根节点需为数组或对象');
            const keys = [];
            list.forEach(item => {
                if (item && typeof item === 'object') {
                    Object.keys(item).forEach(k => { if (!keys.includes(k)) keys.push(k); });
                }
            });
            if (!keys.length) throw new Error('未找到可导出的字段');
            const esc = v => {
                const s = v === null || v === undefined ? ''
                    : (typeof v === 'object' ? JSON.stringify(v) : String(v));
                return /[",\r\n]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s;
            };
            return [keys.map(esc).join(',')]
                .concat(list.map(item => keys.map(k => esc(item && typeof item === 'object' ? item[k] : '')).join(',')))
                .join('\r\n');
        }

        const FMT_RUNNERS = {
            base64: {
                clean: fmtBase64Clean,
                urlsafe: fmtBase64UrlSafe,
                strip: fmtBase64Strip
            },
            json: {
                format: input => JSON.stringify(JSON.parse(input), null, 2),
                minify: input => JSON.stringify(JSON.parse(input)),
                validate: fmtJsonValidate,
                escape: input => JSON.stringify(input),
                unescape: fmtJsonUnescape
            },
            xml: {
                format: fmtFormatXML,
                minify: fmtXmlMinify,
                validate: fmtXmlValidate,
                escape: fmtXmlEscape,
                unescape: fmtXmlUnescape
            },
            yaml: {
                format: input => {
                    const out = fmtFormatYAML(input);
                    if (typeof out !== 'string') throw new Error('YAML 解析失败');
                    return out;
                },
                minify: YAML.minify,
                validate: YAML.validate,
                escape: YAML.escape,
                unescape: YAML.unescape
            },
            html: {
                escape: fmtHtmlEscape,
                unescape: fmtHtmlUnescape
            },
            csv: {
                tojson: fmtCsvToJson,
                fromjson: fmtJsonToCsv
            },
            url: {
                encode: input => encodeURIComponent(input),
                decode: input => {
                    try { return decodeURIComponent(input.trim().replace(/\+/g, ' ')); }
                    catch (e) { throw new Error(e.message || '编码非法'); }
                }
            }
        };

        function fmtSwitchType() {
            const type = document.getElementById('fmt-type').value;
            const methodSel = document.getElementById('fmt-method');
            const methods = FMT_METHODS[type] || [];
            methodSel.innerHTML = '';
            methods.forEach(m => {
                const opt = document.createElement('option');
                opt.value = m.value;
                opt.textContent = t(m.label);
                methodSel.appendChild(opt);
            });
            document.getElementById('fmt-input').placeholder = t(FMT_PLACEHOLDERS[type] || '请输入内容...');
            const hint = document.getElementById('fmt-hint');
            if (hint) hint.textContent = t(FMT_HINTS[type] || '');
            fmtMethodChange();
        }

        function fmtMethodChange() {
            const type = document.getElementById('fmt-type').value;
            const method = document.getElementById('fmt-method').value;
            const meta = (FMT_METHODS[type] || []).find(m => m.value === method);
            const btn = document.getElementById('fmt-btn');
            if (btn) btn.textContent = t(meta ? meta.label : '处理');
            document.getElementById('fmt-output').value = '';
            fmtClearError();
        }

        function fmtProcess() {
            fmtClearError();
            const type = document.getElementById('fmt-type').value;
            const method = document.getElementById('fmt-method').value;
            const input = document.getElementById('fmt-input').value.trim();
            const output = document.getElementById('fmt-output');
            if (!input) { output.value = ''; return; }
            const runner = FMT_RUNNERS[type] && FMT_RUNNERS[type][method];
            if (!runner) { showInlineError('fmt-error', '未知的处理方式：' + type + ' / ' + method); return; }
            try {
                output.value = runner(input);
            } catch (e) {
                output.value = '';
                const meta = (FMT_METHODS[type] || []).find(m => m.value === method);
                showInlineError('fmt-error', (meta ? meta.label : '处理') + '失败：' + e.message);
            }
        }

        // BASE64 格式化
        function cleanBase64(input) {
            let s = String(input).trim();
            let m;

            // data URI
            if (m = s.match(/^data:[^;]*;base64,([\s\S]+)$/i)) s = m[1];

            // 字面量转义
            s = s.replace(/\\n/g, '').replace(/\\r/g, '').replace(/\\t/g, '')
                .replace(/\\\//g, '/').replace(/\\"/g, '"').replace(/\\\\/g, '');

            // 去所有空白（真换行、空格）
            s = s.replace(/\s+/g, '');

            // URL-safe
            if (/[-_]/.test(s) && !/[+/]/.test(s)) s = s.replace(/-/g, '+').replace(/_/g, '/');

            // 白名单（保留 + / =）
            s = s.replace(/[^A-Za-z0-9+/=]/g, '');

            const mod = s.length % 4;
            if (mod === 1) return {ok: false, cleaned: s, error: '长度非法(%4=1)'};
            if (mod === 2) s += '==';
            else if (mod === 3) s += '=';

            try {atob(s);} catch (e) {return {ok: false, cleaned: s, error: e.message};}
            return {ok: true, cleaned: s};
        }

        // YAML 格式化
        function fmtFormatYAML(yaml) {
            const lines = yaml.split('\n');
            let formattedLines = [];
            let prevIndent = 0;

            lines.forEach((line, index) => {
                // 跳过空行和纯注释行
                if (line.trim() === '' || line.trim().startsWith('#')) {
                    if (line.trim() === '') {
                        formattedLines.push('');
                    } else {
                        formattedLines.push(line.trim());
                    }
                    return;
                }

                // 计算当前缩进
                const currentIndent = line.search(/\S/);
                const trimmedLine = line.trim();

                // 处理列表项
                if (trimmedLine.startsWith('- ')) {
                    const itemIndent = currentIndent;
                    formattedLines.push(' '.repeat(itemIndent) + '- ' + trimmedLine.substring(2).trim());
                }
                // 处理键值对
                else if (trimmedLine.includes(': ')) {
                    const colonIndex = trimmedLine.indexOf(': ');
                    const key = trimmedLine.substring(0, colonIndex).trim();
                    const value = trimmedLine.substring(colonIndex + 2).trim();

                    // 如果值是多行文本或特殊格式
                    if (value.startsWith('|') || value.startsWith('>')) {
                        formattedLines.push(' '.repeat(currentIndent) + key + ': ' + value);
                    } else {
                        formattedLines.push(' '.repeat(currentIndent) + key + ': ' + value);
                    }
                }
                // 处理只有键的情况（值为空或下一行）
                else if (trimmedLine.endsWith(':') || trimmedLine.match(/:\s*$/)) {
                    const key = trimmedLine.replace(/:$/, '').trim();
                    formattedLines.push(' '.repeat(currentIndent) + key + ':');
                }
                // 处理纯文本值
                else {
                    formattedLines.push(' '.repeat(currentIndent) + trimmedLine);
                }

                prevIndent = currentIndent;
            });

            // 移除多余空行（最多保留一个连续空行）
            let result = [];
            let emptyCount = 0;
            formattedLines.forEach(line => {
                if (line === '') {
                    emptyCount++;
                    if (emptyCount <= 1) result.push(line);
                } else {
                    emptyCount = 0;
                    result.push(line);
                }
            });

            return result.join('\n');
        }

        function fmtClear() {
            document.getElementById('fmt-input').value = '';
            document.getElementById('fmt-output').value = '';
            fmtClearError();
        }

        function fmtCopy(btn) {
            copyField('fmt-output', btn);
        }

        function clearBase64Input() {
            document.getElementById('base64Input').value = '';
            document.getElementById('downloadError').textContent = '';
            const nameEl = document.getElementById('fileNameInput');
            if (nameEl) {
                const dot = nameEl.value.lastIndexOf('.');
                if (dot > 0 && dot < nameEl.value.length - 1) nameEl.value = nameEl.value.slice(0, dot);
            }
        }

        // === 双语言切换：清空输入与结果并恢复目标语言默认态 ===
        const INITIAL_FORM_STATE = [];
        const INITIAL_TEXT_STATE = [];
        function captureInitialState() {
            document.querySelectorAll('input, textarea, select').forEach(el => {
                INITIAL_FORM_STATE.push([el, el.value, el.checked, el.selectedIndex]);
            });
            document.querySelectorAll('.result, .error-text, .file-name, .hint').forEach(el => {
                if (!el.children.length) INITIAL_TEXT_STATE.push([el, el.textContent]);
            });
        }

        function resetPageForLanguage() {
            lastFileDataUrl = '';
            hashSelectedFile = null;
            generatedKeyStore.RSA.length = 0;
            generatedKeyStore.SM2.length = 0;
            generatedKeySeq.RSA = 0;
            generatedKeySeq.SM2 = 0;

            INITIAL_FORM_STATE.forEach(([el, value, checked, selectedIndex]) => {
                if (el.type === 'file') el.value = '';
                else if (el.tagName === 'SELECT') el.selectedIndex = selectedIndex;
                else if (el.type === 'checkbox' || el.type === 'radio') el.checked = checked;
                else el.value = t(value);
            });
            document.querySelectorAll('.output-panel').forEach(el => { el.hidden = true; });
            document.querySelectorAll('.kv-list, .ok-badge, .err-badge').forEach(el => {
                if (!el.id) el.remove();
            });

            INITIAL_TEXT_STATE.forEach(([el, text]) => {
                el.textContent = t(text);
                el.classList.remove('is-error', 'is-success');
                if (el.classList.contains('error-text')) el.hidden = true;
            });

            applyDefaultKeys();
            refreshKeySourceSelects();
            aesModeChange();
            sm4ModeChange();
            symAlgChange();
            asymAlgChange();
            signAlgChange();
            sigFmtAlgChange();
            rsaUpdateCryptLimit();
            hashSwitchAlg();
            hashFileSwitchAlg();
            hmacSwitchAlg();
            convSwitchType();
            fmtSwitchType();
            kgTypeChange();
            generateAesKey(true);
            generateAesIv(true);
            generateSm4Key(true);
            generateSm4Iv(true);
            generateHmacKey(true);
            clearFileToBase64();
            const decodeTypeEl = document.getElementById('decodeInputType');
            if (decodeTypeEl) decodeTypeEl.dispatchEvent(new Event('change'));
            const convStatus = document.getElementById('conv-status');
            if (convStatus) convStatus.textContent = t('等待编码 / 解码...');
            const fileInfo = document.getElementById('hash-file-info');
            if (fileInfo) fileInfo.textContent = '';
            Object.keys(CONVERT_STATUS_IDS).forEach(syncConvertBtn);
            if (typeof certResetForLanguage === 'function') certResetForLanguage();
            syncHelpFrameLang();
        }

        // ===== 通用内容弹窗（帮助文档 / 知识库）=====
        let activeModalKind = null;
        function modalSrc(kind) {
            return kind === 'kb' ? 'pages/kb.html'
                : (I18N.getLang() === 'en' ? 'pages/help-en.html' : 'pages/help.html');
        }

        function syncHelpFrameLang() {
            const modal = document.getElementById('help-modal');
            const frame = document.getElementById('help-frame');
            if (!modal || modal.hidden || !frame) return;
            frame.src = modalSrc(activeModalKind || 'help');
        }

        function openModal(kind) {
            const modal = document.getElementById('help-modal');
            const frame = document.getElementById('help-frame');
            if (!modal || !frame) return;
            activeModalKind = kind;
            frame.src = modalSrc(kind);
            const helpTitle = document.getElementById('modal-title-help');
            const kbTitle = document.getElementById('modal-title-kb');
            if (helpTitle) helpTitle.hidden = kind !== 'help';
            if (kbTitle) kbTitle.hidden = kind !== 'kb';
            modal.hidden = false;
            document.body.style.overflow = 'hidden';
        }

        function openHelpModal() { openModal('help'); }
        function openKbModal() { openModal('kb'); }

        function closeHelpModal() {
            const modal = document.getElementById('help-modal');
            if (!modal) return;
            modal.hidden = true;
            document.body.style.overflow = '';
            activeModalKind = null;
            const frame = document.getElementById('help-frame');
            if (frame) frame.src = 'about:blank';
        }

        document.addEventListener('keydown', (e) => {
            if (e.key === 'Escape') {
                const modal = document.getElementById('help-modal');
                if (modal && !modal.hidden) closeHelpModal();
            }
        });

        document.getElementById('copyright-year').textContent = new Date().getFullYear();
        const helpModalEl = document.getElementById('help-modal');
        if (helpModalEl) {
            helpModalEl.addEventListener('click', (e) => {
                if (e.target === helpModalEl) closeHelpModal();
            });
        }
        captureInitialState();
        applyDefaultKeys();
        refreshKeySourceSelects();
        aesModeChange();
        sm4ModeChange();
        symAlgChange();
        asymAlgChange();
        signAlgChange();
        sigFmtAlgChange();
        rsaUpdateCryptLimit();
        fmtSwitchType();
        generateAesKey(true);
        generateAesIv(true);
        generateSm4Key(true);
        generateSm4Iv(true);
        generateHmacKey(true);
        I18N.init();
        document.addEventListener('DOMContentLoaded', () => {
            if (I18N.getLang() === 'en') {
                resetPageForLanguage();
                I18N.applyToDom('en');
            }
        });

        // ===== PWA：注册 Service Worker（离线缓存，仅 HTTPS / localhost 环境生效） =====
        if ('serviceWorker' in navigator &&
            (location.protocol === 'https:' || location.hostname === 'localhost' || location.hostname === '127.0.0.1')) {
            window.addEventListener('load', () => {
                navigator.serviceWorker.register('sw.js').catch(() => {});
            });
        }

        console.log(
            '%cciphertools%c 国际、国密在线加密算法工具集合 · 纯本地离线 · MIT',
            'color:#3498db;font-weight:600;font-size:14px',
            'color:#7f8c8d;font-size:12px'
        );
