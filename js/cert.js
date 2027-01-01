/* 证书工具页面逻辑（基于自研 ASN.1 / PKI 库，纯离线运行） */

const CERT_EKU_OIDS = {
    serverAuth: '1.3.6.1.5.5.7.3.1',
    clientAuth: '1.3.6.1.5.5.7.3.2',
    codeSigning: '1.3.6.1.5.5.7.3.3',
    emailProtection: '1.3.6.1.5.5.7.3.4',
    timeStamping: '1.3.6.1.5.5.7.3.8',
    OCSPSigning: '1.3.6.1.5.5.7.3.9'
};

const CERT_KU_MAP = {
    digitalSignature: 0,
    nonRepudiation: 1,
    keyEncipherment: 2,
    dataEncipherment: 3,
    keyAgreement: 4,
    keyCertSign: 5,
    cRLSign: 6,
    encipherOnly: 7,
    decipherOnly: 8
};

const CERT_TEMPLATES = {
    serverAuth: {eku: ['serverAuth'], ku: ['digitalSignature', 'keyEncipherment'], critical: false},
    clientAuth: {eku: ['clientAuth'], ku: ['digitalSignature', 'keyAgreement'], critical: false},
    codeSigning: {eku: ['codeSigning'], ku: ['digitalSignature', 'nonRepudiation'], critical: false},
    emailProtection: {eku: ['emailProtection'], ku: ['digitalSignature', 'keyEncipherment'], critical: false},
    timeStamping: {eku: ['timeStamping'], ku: ['digitalSignature', 'nonRepudiation'], critical: true},
    OCSPSigning: {eku: ['OCSPSigning'], ku: ['digitalSignature', 'nonRepudiation'], critical: true}
};

const CERT_DN_NAMES = [
    ['CN', 'commonName'],
    ['O', 'organizationName'],
    ['OU', 'organizationalUnitName'],
    ['C', 'countryName'],
    ['ST', 'stateOrProvinceName'],
    ['L', 'localityName']
];

const CERT_SIG_NAMES = {
    '1.2.840.113549.1.1.4': 'MD5withRSA',
    '1.2.840.113549.1.1.5': 'SHA1withRSA',
    '1.2.840.113549.1.1.11': 'SHA256withRSA',
    '1.2.840.113549.1.1.12': 'SHA384withRSA',
    '1.2.840.113549.1.1.13': 'SHA512withRSA',
    '1.2.156.10197.1.501': 'SM3withSM2'
};

let certVerifyState = null;
let certGenState = {};
let certIssueState = {};

function certEl(id) {
    return document.getElementById(id);
}

function certVal(id) {
    const el = certEl(id);
    return el ? el.value.trim() : '';
}

function certEsc(s) {
    return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

function certErr(id, message) {
    showInlineError(id, message || '');
}

function certKv(rows) {
    return rows.map(([k, v]) =>
        `<span class="k">${certEsc(t(k))}</span><span class="v">${certEsc(t(v))}</span>`
    ).join('');
}

function certOk(id, title, rows) {
    const el = certEl(id);
    if (!el) return;
    el.classList.remove('is-error', 'is-success');
    el.innerHTML = `<span class="ok-badge">${certEsc(t(title))}</span>` +
        (rows ? `<div class="kv-list" style="margin-top:8px">${certKv(rows)}</div>` : '');
}

function certFail(id, title, errId, err) {
    const el = certEl(id);
    const msg = t(title + '：' + (err && err.message ? err.message : String(err || '')));
    if (el) {
        el.classList.add('is-error');
        el.classList.remove('is-success');
        el.textContent = msg;
    }
    if (errId) certErr(errId, msg);
}

function certDecodePemBlocks(text) {
    return PKI.util.pemDecode(String(text || ''));
}

function certPemBodyToDer(block) {
    return block.body;
}

function certDerToPem(der, type) {
    return PKI.util.pemEncode(type, der);
}

function certParseCertificate(text) {
    const raw = String(text || '').trim();
    if (!raw) throw new Error('内容为空');
    return PKI.x509.parseCertificate(raw);
}

function certParseCsr(text) {
    const raw = String(text || '').trim();
    if (!raw) throw new Error('内容为空');
    return PKI.x509.parseCsr(raw);
}

function certReadPrivateKey(pem, passphrase, errId) {
    const raw = String(pem || '').trim();
    if (!raw) throw new Error('私钥内容为空');
    const pass = passphrase || '';
    const key = PKI.rsa.readPrivateKeyPem(raw, pass);
    if (key && key.type === 'rsa') {
        if (!key.n || !key.e) throw new Error('RSA 私钥内容不完整');
        return key;
    }
    if (key && key.type === 'ec') {
        if (key.curveOid && key.curveOid !== PKI.x509.OID.sm2Curve) {
            throw new Error('仅支持 RSA / SM2 私钥（其他 EC 曲线暂未开放）');
        }
        if (!key.d) throw new Error('SM2 私钥内容不完整');
        if (!key.curveOid) key.curveOid = PKI.x509.OID.sm2Curve;
        return key;
    }
    throw new Error('仅支持 RSA / SM2 私钥');
}

function certPrivateKeyToPem(privKey) {
    return PKI.rsa.privateKeyToPem(privKey);
}

function certPublicKeyToPem(pubKey) {
    return PKI.rsa.publicKeyToPem(pubKey);
}

function certIsSm2Key(key) {
    return !!(key && key.type === 'ec' && (!key.curveOid || key.curveOid === PKI.x509.OID.sm2Curve));
}

function certPublicKeyLabel(pubKey) {
    if (pubKey && pubKey.type === 'rsa') return `RSA ${PKI.rsa.bitLength(pubKey.n)} bit`;
    if (pubKey && pubKey.type === 'ec') return certIsSm2Key(pubKey) ? 'SM2 256 bit' : `EC（${pubKey.curveOid || '未知曲线'}）`;
    return '未知公钥';
}

function certSigAlgLabel(key) {
    return certIsSm2Key(key) ? 'SM3withSM2' : 'SHA-256withRSA';
}

function certKeyMatches(pubKey, privKey) {
    if (!pubKey || !privKey) return false;
    if (pubKey.type === 'rsa' && privKey.type === 'rsa') {
        return pubKey.n === privKey.n && pubKey.e === privKey.e;
    }
    if (pubKey.type === 'ec' && privKey.type === 'ec') {
        try {
            const a = PKI.sm2.normalizePublicKey(pubKey).hex;
            const b = PKI.sm2.normalizePublicKey(PKI.sm2.publicKeyFromPrivate(privKey)).hex;
            return a === b;
        } catch (e) {
            return false;
        }
    }
    return false;
}

function certSubjectFromIds(prefix) {
    const attrs = [];
    CERT_DN_NAMES.forEach(([short, long]) => {
        const val = certVal(prefix + '-' + short.toLowerCase());
        if (val) attrs.push({name: long, value: val, shortName: short});
    });
    if (!attrs.length) throw new Error('请至少填写 Subject 中的 CN 等主题字段');
    return attrs;
}

function certSubjectString(attrs) {
    return attrs.map(a => `${a.shortName || a.name}=${a.value}`).join(', ');
}

function certFormatDate(d) {
    const pad = n => String(n).padStart(2, '0');
    return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

function certFingerprint(der, alg) {
    const bytes = alg === 'sha1' ? PKI.digest.sha1(der) : PKI.digest.sha256(der);
    const hex = PKI.util.bytesToHex(bytes, true);
    return {
        colon: hex.match(/.{2}/g).join(':'),
        hex: hex
    };
}

function certParseSan(text) {
    return String(text || '').split(/[,;\n]+/).map(s => s.trim()).filter(Boolean).map(item => {
        const m = item.match(/^(DNS|IP|EMAIL|URI)\s*:\s*(.+)$/i);
        if (m) {
            const kind = m[1].toUpperCase();
            const value = m[2].trim();
            if (kind === 'DNS') return {type: 2, value: value};
            if (kind === 'IP') return {type: 7, ip: value};
            if (kind === 'EMAIL') return {type: 1, value: value};
            return {type: 6, value: value};
        }
        if (/^\d{1,3}(\.\d{1,3}){3}$/.test(item) || /^[0-9a-f:]+$/i.test(item) && item.includes(':')) {
            return {type: 7, ip: item};
        }
        if (item.includes('@')) return {type: 1, value: item};
        return {type: 2, value: item};
    });
}

function certSanString(ext) {
    if (!ext || !ext.altNames || !ext.altNames.length) return '（无）';
    return ext.altNames.map(a => {
        if (a.type === 2) return 'DNS:' + a.value;
        if (a.type === 7) return 'IP:' + a.ip;
        if (a.type === 1) return 'EMAIL:' + a.value;
        if (a.type === 6) return 'URI:' + a.value;
        return JSON.stringify(a);
    }).join(', ');
}

function certCreateCsr(subject, pubKey, extensions, privKey, digest) {
    const out = PKI.x509.createCsr({
        digest: digest || 'sha256',
        subject: subject,
        publicKey: pubKey,
        extensions: extensions || [],
        privateKey: privKey
    });
    return out.pem;
}

function certCsrSanExtensions(sanText) {
    const altNames = certParseSan(sanText);
    if (!altNames.length) return [];
    return [{name: 'subjectAltName', altNames: altNames, critical: false}];
}

function certGetExtension(obj, name) {
    const found = (obj.extensions || []).find(e => e.name === name);
    if (found) return found;
    // CSR 的扩展位于 PKCS#9 extensionRequest 属性中
    if (obj.attributes) {
        for (const attr of obj.attributes) {
            const hit = (attr.extensions || []).find(e => e.name === name);
            if (hit) return hit;
        }
    }
    return null;
}

function certEkuKeys(ext) {
    if (!ext) return [];
    const keys = Object.keys(CERT_EKU_OIDS).filter(k => ext[k]);
    if (ext.oids) {
        ext.oids.forEach(oid => {
            const name = Object.keys(CERT_EKU_OIDS).find(k => CERT_EKU_OIDS[k] === oid);
            if (name && !keys.includes(name)) keys.push(name);
        });
    }
    return keys;
}

function certDescribeExtensions(cert) {
    const san = certGetExtension(cert, 'subjectAltName');
    const eku = certGetExtension(cert, 'extKeyUsage');
    const ku = certGetExtension(cert, 'keyUsage');
    const bc = certGetExtension(cert, 'basicConstraints');
    const sigOid = cert.siginfo && cert.siginfo.algorithmOid ? cert.siginfo.algorithmOid : '';
    return {
        san: certSanString(san),
        eku: certEkuKeys(eku).join(', ') || '（无）',
        ku: ku ? Object.keys(CERT_KU_MAP).filter(k => ku[k]).join(', ') || '（无）' : '（无）',
        ca: bc && bc.cA ? '是（CA:TRUE）' : '否',
        sig: sigOid || '未知',
        sigName: CERT_SIG_NAMES[sigOid] || sigOid || '未知'
    };
}

function certRandomSerial() {
    const bytes = PKI.util.randomBytes(8);
    let hex = PKI.util.bytesToHex(bytes, true);
    hex = hex.replace(/^0+/, '') || '1';
    return '00' + hex;
}

function certNormalizeSerial(input) {
    const s = String(input || '').replace(/[\s:]/g, '');
    if (!s) return certRandomSerial();
    if (/^\d+$/.test(s)) {
        let hex = BigInt(s).toString(16).toUpperCase();
        if (hex.length % 2) hex = '0' + hex;
        return hex;
    }
    if (/^[0-9a-fA-F]+$/.test(s)) return s.length % 2 ? '0' + s.toUpperCase() : s.toUpperCase();
    throw new Error('序列号仅支持十进制或十六进制数字');
}

function certBuildExtensions(prefix, extra) {
    const exts = [];
    const ekuKeys = Object.keys(CERT_EKU_OIDS).filter(k => certEl(prefix + '-eku-' + k) && certEl(prefix + '-eku-' + k).checked);
    const ekuCritical = !!(certEl(prefix + '-eku-critical') && certEl(prefix + '-eku-critical').checked);
    if (ekuKeys.length) {
        exts.push({name: 'extKeyUsage', eku: ekuKeys, critical: ekuCritical});
    }

    const kuObj = {name: 'keyUsage', critical: true};
    Object.keys(CERT_KU_MAP).forEach(k => {
        const el = certEl(prefix + '-ku-' + k);
        if (el && el.checked) kuObj[k] = true;
    });
    if (Object.keys(kuObj).length > 2) exts.push(kuObj);

    const sanText = extra && extra.san !== undefined ? extra.san : certVal(prefix + '-san');
    const altNames = certParseSan(sanText);
    if (altNames.length) exts.push({name: 'subjectAltName', altNames: altNames, critical: false});

    if (extra && extra.ca) {
        exts.unshift({name: 'basicConstraints', cA: true, critical: true});
        exts.push({name: 'subjectKeyIdentifier'});
    } else {
        exts.unshift({name: 'basicConstraints', cA: false, critical: true});
    }
    return {exts: exts, eku: ekuKeys, ku: Object.keys(kuObj).filter(k => k !== 'name' && k !== 'critical')};
}

function certApplyTemplate(prefix) {
    const tpl = certVal(prefix + '-tpl');
    const cfg = CERT_TEMPLATES[tpl];
    if (!cfg) return;
    Object.keys(CERT_EKU_OIDS).forEach(k => {
        const el = certEl(prefix + '-eku-' + k);
        if (el) el.checked = cfg.eku.includes(k);
    });
    Object.keys(CERT_KU_MAP).forEach(k => {
        const el = certEl(prefix + '-ku-' + k);
        if (el) el.checked = cfg.ku.includes(k);
    });
    const crit = certEl(prefix + '-eku-critical');
    if (crit) crit.checked = !!cfg.critical;
    if (prefix === 'm-g') certUpdateGenSummary();
    if (prefix === 'm-s') certUpdateIssueSummary();
}

function certSubjectSummary(prefix) {
    return certVal(prefix + '-cn') || certVal(prefix + '-o') ? certSubjectString(
        CERT_DN_NAMES.map(([short, long]) => ({shortName: short, name: long, value: certVal(prefix + '-' + short.toLowerCase())}))
            .filter(a => a.value)
    ) : '（未填写）';
}

function certUpdateGenSummary() {
    const el = certEl('m-g-preview');
    if (!el) return;
    const kind = certVal('m-g-kind');
    const kindLabel = kind === 'ca' ? '自签根 CA（CA:TRUE）'
        : kind === 'self' ? '自签私有证书（无需 CA）' : 'PKCS#10 CSR';
    const keyType = certVal('m-g-key');
    const keyLabel = keyType === 'sm2' ? 'SM2 256 bit · SM3withSM2'
        : keyType === 'rsa4096' ? 'RSA 4096 · SHA-256withRSA' : 'RSA 2048 · SHA-256withRSA';
    const rows = [
        ['Subject DN', certSubjectSummary('m-g')],
        ['密钥算法', keyLabel],
        ['生成类型', kindLabel]
    ];
    if (kind !== 'ca') rows.push(['用途模板', certVal('m-g-tpl')], ['SAN', certVal('m-g-san') || '（无）']);
    el.innerHTML = '<div class="kv-list">' + certKv(rows) + '</div>';
}

function certUpdateIssueSummary() {
    const el = certEl('m-s-summary');
    if (!el) return;
    const src = certVal('m-s-src');
    const srcLabel = src === 'csr' ? '粘贴 CSR'
        : src === 'sm2csr' ? '页内填写 Subject / SAN 并生成 SM2 密钥'
            : '页内填写 Subject / SAN 并生成 RSA 密钥';
    el.innerHTML = '<div class="kv-list">' + certKv([
        ['签发方式', certVal('m-s-mode') === 'self' ? '自签私有证书（无 CA）' : 'CA 签发'],
        ['叶子来源', srcLabel],
        ['用途模板', certVal('m-s-tpl')]
    ]) + '</div>';
}

function certPickFile(inputId) {
    const el = certEl(inputId);
    if (el) el.click();
}

function certReadFile(input, targetId) {
    const file = input && input.files && input.files[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
        const el = certEl(targetId);
        if (el) el.value = String(reader.result || '');
        input.value = '';
    };
    reader.readAsText(file);
}

function certDownload(textareaId, fileName) {
    const el = certEl(textareaId);
    const text = el ? (el.value !== undefined ? el.value : el.textContent) : '';
    if (!text || !text.trim()) {
        flashBtn(certEl(textareaId), '内容为空');
        return;
    }
    let name = fileName;
    if (!name) {
        if (/BEGIN CERTIFICATE REQUEST/.test(text)) name = 'request.csr';
        else if (/BEGIN (RSA )?PRIVATE KEY/.test(text)) name = 'private-key.pem';
        else if (/BEGIN PUBLIC KEY/.test(text)) name = 'public-key.pem';
        else if (/BEGIN CERTIFICATE/.test(text)) name = 'certificate.crt';
        else name = 'converted.txt';
    }
    const blob = new Blob([text], {type: 'application/octet-stream'});
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = name;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function certCopyFingerprint(alg) {
    if (!certVerifyState || !certVerifyState[alg]) {
        certErr('m-v-error', '请先执行校验配对');
        return;
    }
    copyText(certVerifyState[alg], certEl('m-v-result'));
}

function certExportPublicKey() {
    if (!certVerifyState || !certVerifyState.cert) {
        certErr('m-v-error', '请先执行校验配对');
        return;
    }
    const pem = certPublicKeyToPem(certVerifyState.cert.publicKey);
    certEl('m-v-extra').innerHTML = certKv([
        ['导出公钥', '已生成，可复制下方 PEM'],
        ['PEM', pem.replace(/\s+/g, ' ').slice(0, 120) + ' ...']
    ]) + `<div style="grid-column:1/-1;margin-top:8px"><textarea id="m-v-pub-out" rows="3" readonly>${certEsc(pem)}</textarea>
        <div class="action-row"><button type="button" class="btn btn-ghost btn-sm" onclick="copyField('m-v-pub-out', this)">复制公钥 PEM</button>
        <button type="button" class="btn btn-ghost btn-sm" onclick="certDownload('m-v-pub-out','public-key.pem')">${certEsc(t('下载公钥'))}</button></div></div>`;
}

/* ---------- 1. 证书/私钥校验 ---------- */
function certVerifyMatch() {
    certErr('m-v-error', '');
    certVerifyState = null;
    try {
        const cert = certParseCertificate(certVal('m-v-cert'));
        if (!cert.publicKey || !(cert.publicKey.type === 'rsa' || certIsSm2Key(cert.publicKey))) {
            throw new Error('暂不支持该证书公钥算法（仅支持 RSA / SM2）');
        }
        const algSel = certVal('m-v-alg');
        if (algSel === 'sm2' && !certIsSm2Key(cert.publicKey)) throw new Error('所选算法类型为 SM2，但证书公钥不是 SM2');
        if (algSel === 'rsa' && cert.publicKey.type !== 'rsa') throw new Error('所选算法类型为 RSA，但证书公钥不是 RSA');
        const privKey = certReadPrivateKey(certVal('m-v-key'), certVal('m-v-pass'), null);
        if (algSel === 'sm2' && !certIsSm2Key(privKey)) throw new Error('所选算法类型为 SM2，但私钥不是 SM2 私钥');
        if (algSel === 'rsa' && privKey.type !== 'rsa') throw new Error('所选算法类型为 RSA，但私钥不是 RSA 私钥');
        const der = cert.der;
        const sha256 = certFingerprint(der, 'sha256');
        const sha1 = certFingerprint(der, 'sha1');
        const match = certKeyMatches(cert.publicKey, privKey);
        const ext = certDescribeExtensions(cert);
        const now = new Date();
        const notBefore = cert.validity.notBefore;
        const notAfter = cert.validity.notAfter;
        const expired = now < notBefore || now > notAfter;
        const daysLeft = Math.floor((notAfter - now) / 86400000);
        const selfSigned = certSubjectString(cert.subject.attributes) === certSubjectString(cert.issuer.attributes);

        certVerifyState = {cert: cert, privKey: privKey, der: der, sha256: sha256.colon, sha1: sha1.colon};

        if (match) {
            certOk('m-v-result', '✓ 证书与私钥匹配', [
                ['Subject', certSubjectString(cert.subject.attributes)],
                ['Issuer', certSubjectString(cert.issuer.attributes)],
                ['序列号', cert.serialNumber],
                ['有效期', `${certFormatDate(notBefore)} ~ ${certFormatDate(notAfter)}`],
                ['公钥算法', certPublicKeyLabel(cert.publicKey)],
                ['SHA-256', sha256.colon]
            ]);
        } else {
            const el = certEl('m-v-result');
            el.classList.add('is-error');
            el.innerHTML = t('<span class="err-badge">✗ 证书与私钥不匹配</span>') + '<div class="kv-list" style="margin-top:8px">' + certKv([
                ['证书公钥', certPublicKeyLabel(cert.publicKey)],
                ['私钥对应公钥', certPublicKeyLabel(privKey)]
            ]) + '</div>';
            certErr('m-v-error', '证书公钥与私钥不一致，请确认是否配套');
        }
        certEl('m-v-extra').innerHTML = certKv([
            ['SHA-256', sha256.colon],
            ['SHA-1', sha1.colon],
            ['版本/签名', `X.509 v${cert.version} · ${ext.sigName}`],
            ['是否自签', selfSigned ? '是（Subject = Issuer）' : '否（Subject ≠ Issuer）'],
            ['剩余有效', expired ? '已过期 / 尚未生效' : `${daysLeft} 天（有效）`],
            ['私钥格式', `${privKey.type === 'ec' ? 'PKCS#8' : 'PKCS#1/PKCS#8'} · ${certPublicKeyLabel(privKey)}`],
            ['EKU', ext.eku],
            ['SAN', ext.san]
        ]);
    } catch (e) {
        certFail('m-v-result', '校验失败', 'm-v-error', e);
    }
}

/* ---------- 2. 格式转换 / 详情 / 链验证 ---------- */
function certConvert() {
    certErr('m-c-error', '');
    try {
        const inType = certVal('m-c-in');
        const outType = certVal('m-c-out');
        const data = certVal('m-c-data');
        let pemType = 'CERTIFICATE';
        let der = null;

        if (inType === 'cert-pem' || inType === 'cert-der') {
            const cert = certParseCertificate(data);
            pemType = 'CERTIFICATE';
            der = cert.der;
        } else if (inType === 'csr-pem' || inType === 'csr-der') {
            const csr = certParseCsr(data);
            pemType = 'CERTIFICATE REQUEST';
            der = csr.der;
        } else if (inType === 'sm2' || inType === 'auto') {
            let cert = null;
            try {
                cert = certParseCertificate(data);
            } catch (e) {
                cert = null;
            }
            if (cert) {
                pemType = 'CERTIFICATE';
                der = cert.der;
            } else {
                const csr = certParseCsr(data);
                pemType = 'CERTIFICATE REQUEST';
                der = csr.der;
            }
        } else if (inType === 'pub-pem') {
            const pub = PKI.rsa.parsePublicKey(data);
            if (pub.type === 'rsa') {
                pemType = 'PUBLIC KEY';
                der = PKI.rsa.publicKeyToSpkiDer(pub);
            } else if (pub.type === 'ec') {
                if (pub.curveOid && pub.curveOid !== PKI.x509.OID.sm2Curve) {
                    throw new Error('仅支持 RSA / SM2 公钥（其他 EC 曲线暂未开放）');
                }
                pemType = 'PUBLIC KEY';
                der = PKI.rsa.publicKeyToSpkiDer(pub);
            } else {
                throw new Error('暂不支持该公钥算法');
            }
        } else if (inType === 'priv-pem') {
            const priv = certReadPrivateKey(data, '', null);
            pemType = 'PRIVATE KEY';
            der = PKI.rsa.privateKeyToPkcs8Der(priv);
        } else {
            throw new Error('不支持的输入类型');
        }

        let out;
        if (outType === 'pem') out = certDerToPem(der, pemType);
        else if (outType === 'der-b64') out = PKI.util.bytesToBase64(der);
        else if (outType === 'der-hex') out = PKI.util.bytesToHex(der, true);
        else throw new Error('不支持的输出格式');
        certEl('m-c-res').value = out;
        setStatus('m-c-detail', '转换成功：' + pemType + ' → ' + outType, 'success');
    } catch (e) {
        certFail('m-c-detail', '转换失败', 'm-c-error', e);
    }
}

function certParseDetails() {
    certErr('m-c-error', '');
    try {
        const cert = certParseCertificate(certVal('m-c-data'));
        const der = cert.der;
        const sha256 = certFingerprint(der, 'sha256');
        const ext = certDescribeExtensions(cert);
        const now = new Date();
        const expired = now < cert.validity.notBefore || now > cert.validity.notAfter;
        certOk('m-c-detail', expired ? '✓ 解析成功（证书不在有效期内）' : '✓ 解析成功', [
            ['Subject', certSubjectString(cert.subject.attributes)],
            ['Issuer', certSubjectString(cert.issuer.attributes)],
            ['序列号', cert.serialNumber],
            ['有效期', `${certFormatDate(cert.validity.notBefore)} ~ ${certFormatDate(cert.validity.notAfter)}`],
            ['公钥算法', `${certPublicKeyLabel(cert.publicKey)} · ${ext.sigName}`],
            ['基本约束', ext.ca],
            ['SAN', ext.san],
            ['EKU', ext.eku],
            ['KeyUsage', ext.ku],
            ['SHA-256', sha256.colon]
        ]);
    } catch (e) {
        certFail('m-c-detail', '解析失败', 'm-c-error', e);
    }
}

function certVerifyChain() {
    certErr('m-c-error', '');
    try {
        const leaf = certParseCertificate(certVal('m-c-data'));
        const chainText = certVal('m-c-chain');
        if (!chainText) throw new Error('请粘贴中间/根证书链 PEM');
        const blocks = certDecodePemBlocks(chainText);
        if (!blocks.length) throw new Error('未找到有效证书 PEM 数据');
        const chainCerts = blocks.map(b => PKI.x509.parseCertificate(certPemBodyToDer(b)));

        const now = new Date();
        if (now < leaf.validity.notBefore || now > leaf.validity.notAfter) {
            throw new Error('叶子证书不在有效期内');
        }
        chainCerts.forEach((c, i) => {
            if (now < c.validity.notBefore || now > c.validity.notAfter) {
                throw new Error(`证书链第 ${i + 1} 张证书不在有效期内`);
            }
        });
        PKI.x509.verifyChain(leaf, chainCerts);

        const ext = certDescribeExtensions(leaf);
        certOk('m-c-detail', '✓ 证书链验证通过', [
            ['Subject', certSubjectString(leaf.subject.attributes)],
            ['Issuer', certSubjectString(leaf.issuer.attributes)],
            ['有效期', `${certFormatDate(leaf.validity.notBefore)} ~ ${certFormatDate(leaf.validity.notAfter)}`],
            ['SAN', ext.san],
            ['EKU', ext.eku],
            ['KeyUsage', ext.ku],
            ['链状态', `叶子 ← ${chainCerts.length} 张 CA 证书（签名有效 / 未过期）`]
        ]);
    } catch (e) {
        certFail('m-c-detail', '证书链验证失败', 'm-c-error', e);
    }
}

/* ---------- 3. CSR/根CA生成 ---------- */
function certReuseAlgo() {
    return certVal('m-g-key') === 'sm2' ? 'SM2' : 'RSA';
}

function certRefreshReuseSelects() {
    const sel = certEl('m-g-reuse-key');
    if (!sel) return;
    const prev = sel.value;
    const algo = certReuseAlgo();
    const list = (typeof generatedKeyStore !== 'undefined' && generatedKeyStore[algo]) ? generatedKeyStore[algo] : [];
    sel.innerHTML = '';
    if (!list.length) {
        const opt = document.createElement('option');
        opt.value = '';
        opt.textContent = t(`尚未生成 ${algo} 密钥对（请先到「密钥对生成」页申请）`);
        sel.appendChild(opt);
    } else {
        list.forEach(item => {
            const opt = document.createElement('option');
            opt.value = item.id;
            opt.textContent = `${algo} ${t('密钥')} ${item.label}`;
            sel.appendChild(opt);
        });
    }
    if (Array.from(sel.options).some(o => o.value === prev)) sel.value = prev;
}

function certGetReusableKey(selectId, errId) {
    const sel = certEl(selectId);
    const id = sel ? sel.value : '';
    const algo = certReuseAlgo();
    const list = (typeof generatedKeyStore !== 'undefined' && generatedKeyStore[algo]) ? generatedKeyStore[algo] : [];
    const item = list.find(k => k.id === id);
    if (!item) throw new Error(`尚未在「密钥对生成」页生成 ${algo} 密钥对，请先前往该页申请`);
    return certReadPrivateKey(item.priv, '', errId);
}

function certGenKeyChange() {
    if (certVal('m-g-src') === 'reuse') certRefreshReuseSelects();
    certUpdateGenSummary();
}

async function certResolveKey(prefix, errId) {
    const src = certVal(prefix + '-src');
    const keyType = certVal(prefix + '-key');
    if (src === 'reuse') return certGetReusableKey(prefix + '-reuse-key', errId);
    if (src === 'paste') return certReadPrivateKey(certVal(prefix + '-priv'), certVal(prefix + '-pass'), errId);
    if (keyType === 'sm2') return PKI.sm2.generateKeyPair().privateKey;
    const bits = keyType === 'rsa4096' ? 4096 : 2048;
    const pair = await PKI.rsa.generateKeyPair(bits);
    return pair.privateKey;
}

function certGenKindChange() {
    const kind = certVal('m-g-kind');
    const isCa = kind === 'ca';
    const isSelf = kind === 'self';
    certEl('m-g-san-wrap').hidden = isCa;
    certEl('m-g-ca-wrap').hidden = !isCa;
    certEl('m-g-self-wrap').hidden = !isSelf;
    certEl('m-g-tpl-wrap').hidden = isCa;
    certEl('m-g-adv-wrap').hidden = isCa;
    certEl('m-g-hint').textContent = t(isCa
        ? '生成自签根 CA，可直接带入「CA 签发证书」签发叶子证书。'
        : isSelf
            ? '证书申请：生成私钥并一步自签私有证书，无需先建根 CA。'
            : '证书申请：生成 PKCS#10 CSR，可交由「CA 签发证书」签发。');
    certEl('m-g-btn').textContent = t(isCa ? '生成自签根 CA' : isSelf ? '生成自签私有证书' : '生成 CSR');
    certEl('m-g-out-label').textContent = t(isCa ? '根证书 PEM' : isSelf ? '自签证书 PEM' : 'CSR PEM');
    certEl('m-g-out').placeholder = isCa || isSelf
        ? '-----BEGIN CERTIFICATE----- ...'
        : '-----BEGIN CERTIFICATE REQUEST----- ...';
    certUpdateGenSummary();
}

function certGenSrcChange() {
    const src = certVal('m-g-src');
    certEl('m-g-reuse-wrap').hidden = src !== 'reuse';
    certEl('m-g-paste-wrap').hidden = src !== 'paste';
    certEl('m-g-key-wrap').hidden = src !== 'new';
    if (src === 'reuse') certRefreshReuseSelects();
}

async function certGenerate() {
    certErr('m-g-error', '');
    try {
        const kind = certVal('m-g-kind');
        const privKey = await certResolveKey('m-g', 'm-g-error');
        const pubKey = PKI.rsa.publicKeyFromPrivate(privKey);
        const digest = certIsSm2Key(privKey) ? 'sm3' : 'sha256';
        const algoLabel = `${certPublicKeyLabel(pubKey)} · ${certSigAlgLabel(privKey)}`;
        const subject = certSubjectFromIds('m-g');

        if (kind === 'csr') {
            const csrPem = certCreateCsr(subject, pubKey, certCsrSanExtensions(certVal('m-g-san')), privKey, digest);
            certEl('m-g-out').value = csrPem;
            certEl('m-g-key-out').value = certPrivateKeyToPem(privKey);
            const pubFp = certFingerprint(PKI.rsa.publicKeyToSpkiDer(pubKey), 'sha256');
            certGenState = {csrPem: csrPem, certPem: '', keyPem: certPrivateKeyToPem(privKey)};
            certOk('m-g-preview', '✓ CSR 生成成功', [
                ['Subject DN', certSubjectString(subject)],
                ['密钥算法', algoLabel],
                ['公钥指纹', pubFp.colon]
            ]);
        } else if (kind === 'self') {
            const days = Math.max(1, parseInt(certVal('m-g-self-days'), 10) || 365);
            const built = certBuildExtensions('m-g', {san: certVal('m-g-san')});
            const cert = PKI.x509.createCertificate({
                digest: digest,
                issuer: subject,
                subject: subject,
                publicKey: pubKey,
                serialNumber: certNormalizeSerial(certVal('m-g-self-serial')),
                notBefore: new Date(Date.now() - 60000),
                notAfter: new Date(Date.now() + days * 86400000),
                extensions: built.exts,
                signerKey: privKey
            });
            const certPem = PKI.x509.certificateToPem(cert);
            certEl('m-g-out').value = certPem;
            certEl('m-g-key-out').value = certPrivateKeyToPem(privKey);
            certGenState = {csrPem: '', certPem: certPem, keyPem: certPrivateKeyToPem(privKey)};
            certOk('m-g-preview', '✓ 自签私有证书生成成功', [
                ['Subject DN', certSubjectString(subject)],
                ['密钥算法', algoLabel],
                ['用途（EKU）', built.eku.join(', ') || '（无 EKU）'],
                ['KeyUsage', built.ku.join(', ') || '（无 KeyUsage）'],
                ['SAN', certVal('m-g-san') || '（无）'],
                ['有效期', `${days} 天`]
            ]);
        } else {
            const days = Math.max(1, parseInt(certVal('m-g-days'), 10) || 3650);
            const cert = PKI.x509.createCertificate({
                digest: digest,
                issuer: subject,
                subject: subject,
                publicKey: pubKey,
                serialNumber: certNormalizeSerial(''),
                notBefore: new Date(Date.now() - 60000),
                notAfter: new Date(Date.now() + days * 86400000),
                extensions: [
                    {name: 'basicConstraints', cA: true, critical: true},
                    {name: 'keyUsage', keyCertSign: true, cRLSign: true, critical: true},
                    {name: 'subjectKeyIdentifier'}
                ],
                signerKey: privKey
            });
            const certPem = PKI.x509.certificateToPem(cert);
            certEl('m-g-out').value = certPem;
            certEl('m-g-key-out').value = certPrivateKeyToPem(privKey);
            certGenState = {csrPem: '', certPem: certPem, keyPem: certPrivateKeyToPem(privKey)};
            certOk('m-g-preview', '✓ 自签根 CA 生成成功', [
                ['Subject DN', certSubjectString(subject)],
                ['密钥算法', algoLabel],
                ['有效期', `${days} 天`],
                ['基本约束', 'CA:TRUE · keyCertSign, cRLSign']
            ]);
        }
    } catch (e) {
        certFail('m-g-preview', '生成失败', 'm-g-error', e);
    }
}

function certSendGenToIssue() {
    const out = certVal('m-g-out');
    if (!out) {
        certErr('m-g-error', '「CSR/根CA生成」尚无结果可带入');
        return;
    }
    if (/BEGIN CERTIFICATE REQUEST/.test(out)) {
        certEl('m-s-mode').value = 'ca';
        certIssueModeChange();
        certEl('m-s-src').value = 'csr';
        certIssueSrcChange();
        certEl('m-s-csr').value = out;
        if (certVal('m-g-key-out')) certEl('m-s-key-out').value = certVal('m-g-key-out');
        certEl('m-s-tpl').value = certVal('m-g-tpl');
        certApplyTemplate('m-s');
    } else if (certVal('m-g-kind') === 'self') {
        certEl('m-s-mode').value = 'self';
        certIssueModeChange();
        certEl('m-s-src').value = 'inline';
        certIssueSrcChange();
        ['cn', 'o', 'ou', 'c', 'st', 'l'].forEach(k => {
            certEl('m-s-' + k).value = certVal('m-g-' + k);
        });
        certEl('m-s-inline-san').value = certVal('m-g-san');
        certEl('m-s-tpl').value = certVal('m-g-tpl');
        certApplyTemplate('m-s');
    } else {
        certEl('m-s-mode').value = 'ca';
        certIssueModeChange();
        certEl('m-s-cacert').value = out;
        certEl('m-s-cakey').value = certVal('m-g-key-out');
        certEl('m-g-ca-wrap').hidden = false;
    }
    certErr('m-g-error', '');
    flashBtn(certEl('m-g-btn'), '已带入');
}

function certSendGenToVerify() {
    const certPem = certVal('m-g-out');
    const keyPem = certVal('m-g-key-out');
    if (!certPem || !/BEGIN CERTIFICATE-----/.test(certPem) || !keyPem) {
        certErr('m-g-error', '请先使用「证书申请 · 自签私有证书」或「生成自签根 CA」生成证书后再送回校验');
        return;
    }
    certEl('m-v-cert').value = certPem;
    certEl('m-v-key').value = keyPem;
    certErr('m-g-error', '');
    flashBtn(certEl('m-g-btn'), '已送回校验');
}

/* ---------- 4. CA 签发证书 / 自签（无根 CA） ---------- */
function certIssueModeChange() {
    const isSelf = certVal('m-s-mode') === 'self';
    certEl('m-s-ca-wrap').hidden = isSelf;
    if (isSelf && certVal('m-s-src') === 'csr') {
        certEl('m-s-src').value = 'inline';
        certIssueSrcChange();
    }
    certEl('m-s-out-label').textContent = t(isSelf ? '自签私有证书 PEM' : '叶子证书 PEM');
    certUpdateIssueSummary();
}

function certIssueSrcChange() {
    const isCsr = certVal('m-s-src') === 'csr';
    certEl('m-s-csr-wrap').hidden = !isCsr;
    certEl('m-s-inline-wrap').hidden = isCsr;
    certUpdateIssueSummary();
}

async function certIssue() {
    certErr('m-s-error', '');
    try {
        const mode = certVal('m-s-mode');
        const isSelf = mode === 'self';
        const src = certVal('m-s-src');
        const isCsr = src === 'csr';
        const isSm2Inline = src === 'sm2csr';
        let subject, pubKey, leafPrivKey = null, csrSan = '';

        if (isCsr) {
            const csr = certParseCsr(certVal('m-s-csr'));
            if (!csr.verify()) throw new Error('CSR 签名验证失败，请检查内容是否完整');
            subject = csr.subject.attributes;
            pubKey = csr.publicKey;
            if (!pubKey || !(pubKey.type === 'rsa' || certIsSm2Key(pubKey))) {
                throw new Error('仅支持 RSA / SM2 算法的 CSR');
            }
            csrSan = certSanString(certGetExtension(csr, 'subjectAltName'));
        } else {
            leafPrivKey = isSm2Inline
                ? PKI.sm2.generateKeyPair().privateKey
                : (await PKI.rsa.generateKeyPair(2048)).privateKey;
            pubKey = PKI.rsa.publicKeyFromPrivate(leafPrivKey);
            subject = certSubjectFromIds('m-s');
        }

        let signerKey, issuerAttrs, caPem = '';
        if (isSelf) {
            if (!leafPrivKey) throw new Error('自签模式需要私钥，请选择页内填写 Subject / SAN 并生成密钥（RSA / SM2）');
            signerKey = leafPrivKey;
            issuerAttrs = subject;
        } else {
            const caCert = certParseCertificate(certVal('m-s-cacert'));
            if (!caCert.publicKey || !(caCert.publicKey.type === 'rsa' || certIsSm2Key(caCert.publicKey))) {
                throw new Error('暂不支持该 CA 证书公钥算法（仅支持 RSA / SM2）');
            }
            signerKey = certReadPrivateKey(certVal('m-s-cakey'), certVal('m-s-capass'), null);
            if (!certKeyMatches(caCert.publicKey, signerKey)) throw new Error('CA 证书与 CA 私钥不匹配');
            const caExt = certDescribeExtensions(caCert);
            if (caExt.ca !== '是（CA:TRUE）') throw new Error('该 CA 证书未设置 CA:TRUE 基本约束');
            issuerAttrs = caCert.subject.attributes;
            caPem = PKI.x509.certificateToPem(caCert);
        }

        const digest = certIsSm2Key(signerKey) ? 'sm3' : 'sha256';
        const days = Math.max(1, parseInt(certVal('m-s-days'), 10) || 365);
        const sanText = [csrSan === '（无）' ? '' : csrSan, isCsr ? '' : certVal('m-s-inline-san'), certVal('m-s-san')].filter(Boolean).join(', ');
        const built = certBuildExtensions('m-s', {san: sanText});
        const cert = PKI.x509.createCertificate({
            digest: digest,
            issuer: issuerAttrs,
            subject: subject,
            publicKey: pubKey,
            serialNumber: certNormalizeSerial(certVal('m-s-serial')),
            notBefore: new Date(Date.now() - 60000),
            notAfter: new Date(Date.now() + days * 86400000),
            extensions: built.exts,
            signerKey: signerKey
        });

        const certPem = PKI.x509.certificateToPem(cert);
        certEl('m-s-out').value = certPem;
        certEl('m-s-key-out-wrap').hidden = !leafPrivKey;
        certEl('m-s-key-out').value = leafPrivKey ? certPrivateKeyToPem(leafPrivKey) : '';
        certEl('m-s-chain').value = isSelf || !caPem ? certPem : certPem + '\n' + caPem;
        certIssueState = {certPem: certPem, keyPem: certEl('m-s-key-out').value};

        certOk('m-s-summary', '✓ 证书签发成功', [
            ['签发方式', isSelf ? '自签私有证书（无 CA）' : 'CA 签发'],
            ['签名算法', certSigAlgLabel(signerKey)],
            ['Subject', certSubjectString(subject)],
            ['Issuer', certSubjectString(issuerAttrs)],
            ['有效期', `${certFormatDate(cert.validity.notBefore)} ~ ${certFormatDate(cert.validity.notAfter)}（${days} 天）`],
            ['用途', built.eku.join(', ') || '（无 EKU）'],
            ['KeyUsage', built.ku.join(', ') || '（无 KeyUsage）'],
            ['序列号', cert.serialNumber]
        ]);
        certEl('m-s-summary').firstElementChild.textContent = t('签发摘要');
    } catch (e) {
        certFail('m-s-summary', '签发失败', 'm-s-error', e);
    }
}

function certSendToVerify() {
    const certPem = certVal('m-s-out');
    const keyPem = certVal('m-s-key-out');
    if (!certPem) {
        certErr('m-s-error', '尚无签发的证书可送回校验');
        return;
    }
    certEl('m-v-cert').value = certPem;
    certEl('m-v-key').value = keyPem;
    certErr('m-s-error', '');
    flashBtn(certEl('m-s-out'), '已送回校验');
}

function certClear(scope) {
    const map = {
        verify: ['m-v-cert', 'm-v-key', 'm-v-pass', 'm-v-error', 'm-v-result', 'm-v-extra'],
        convert: ['m-c-data', 'm-c-res', 'm-c-error', 'm-c-detail'],
        details: ['m-c-chain', 'm-c-error', 'm-c-detail'],
        gen: ['m-g-priv', 'm-g-pass', 'm-g-cn', 'm-g-o', 'm-g-ou', 'm-g-c', 'm-g-st', 'm-g-l', 'm-g-san',
            'm-g-days', 'm-g-self-days', 'm-g-self-serial', 'm-g-error', 'm-g-out', 'm-g-key-out', 'm-g-preview'],
        issue: ['m-s-cacert', 'm-s-cakey', 'm-s-capass', 'm-s-csr', 'm-s-cn', 'm-s-o', 'm-s-ou', 'm-s-c',
            'm-s-st', 'm-s-l', 'm-s-inline-san', 'm-s-san', 'm-s-error', 'm-s-out', 'm-s-key-out',
            'm-s-chain', 'm-s-summary']
    };
    clearFields((map[scope] || []).join(','));
    if (scope === 'verify') {
        certVerifyState = null;
        certEl('m-v-result').textContent = t('等待校验证书与私钥...');
        certEl('m-v-extra').innerHTML = t('<span class="k">状态</span><span class="v">校验后显示</span>');
    }
    if (scope === 'convert') certEl('m-c-detail').textContent = t('等待解析证书详情...');
    if (scope === 'details') certEl('m-c-detail').textContent = t('等待解析证书详情...');
    if (scope === 'gen') {
        certGenState = {};
        certUpdateGenSummary();
    }
    if (scope === 'issue') {
        certIssueState = {};
        certUpdateIssueSummary();
    }
}

/* 切换语言时重置证书工具到目标语言的干净初始态 */
function certResetForLanguage() {
    certVerifyState = null;
    certGenState = {};
    certIssueState = {};
    ['verify', 'convert', 'gen', 'issue'].forEach(certClear);
    certGenKindChange();
    certGenSrcChange();
    certIssueModeChange();
    certApplyTemplate('m-g');
    certApplyTemplate('m-s');
    certRefreshReuseSelects();
    certUpdateGenSummary();
    certUpdateIssueSummary();
}

/* 初始化证书工具 */
(function certInit() {
    if (typeof PKI === 'undefined' || !PKI.x509 || !PKI.rsa || !PKI.asn1) {
        console.error('自研 PKI 库未加载，证书工具不可用');
        return;
    }
    certGenKindChange();
    certGenSrcChange();
    certIssueModeChange();
    certApplyTemplate('m-g');
    certApplyTemplate('m-s');
    certRefreshReuseSelects();
    certUpdateGenSummary();
    certUpdateIssueSummary();
    CERT_DN_NAMES.forEach(([short]) => {
        const el = certEl('m-g-' + short.toLowerCase());
        if (el) el.addEventListener('input', () => certUpdateGenSummary());
    });
})();
