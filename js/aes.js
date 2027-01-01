// 标准AES类实现（Web Crypto API；ECB/CFB/OFB 基于 AES-CBC 单块原语实现）
class AES {
    // 加密函数
    async encrypt(plaintext, keyMaterial, mode, padding, ivMaterial) {
        try {
            const keyBytes = this.checkKey(keyMaterial);
            const data = new TextEncoder().encode(plaintext);
            const iv = this.checkIv(mode, ivMaterial);
            let out;

            if (mode === 'ECB' || mode === 'CFB' || mode === 'OFB') {
                // ECB 分组模式需 PKCS#7 填充；CFB/OFB 为流模式，不填充，密文长度等于明文长度
                const input = mode === 'ECB' ? this.pkcs7Pad(data) : data;
                const blocks = this.splitBlocks(input, mode !== 'ECB');
                const chunks = [];
                let feedback = iv;
                for (const block of blocks) {
                    const ks = await this.ecbBlock(keyBytes, feedback, true);
                    if (mode === 'ECB') {
                        chunks.push(await this.ecbBlock(keyBytes, block, true));
                    } else if (mode === 'CFB') {
                        const c = this.xor(block, ks);
                        chunks.push(c);
                        feedback = c;
                    } else { // OFB
                        chunks.push(this.xor(block, ks));
                        feedback = ks;
                    }
                }
                out = this.concatBytes(chunks);
            } else {
                const cryptoKey = await window.crypto.subtle.importKey(
                    'raw', keyBytes, {name: this.getAlgorithmName(mode)}, false, ['encrypt']
                );
                const algorithm = {name: this.getAlgorithmName(mode), iv};
                if (mode === 'CTR') {
                    algorithm.counter = iv;
                    algorithm.length = 64;
                } else if (mode === 'GCM') {
                    algorithm.tagLength = 128;
                }
                out = new Uint8Array(await window.crypto.subtle.encrypt(algorithm, cryptoKey, data));
            }
            return this.arrayBufferToBase64(out.buffer);
        } catch (error) {
            throw new Error(`加密失败: ${error.message}`);
        }
    }

    // 解密函数
    async decrypt(ciphertext, keyMaterial, mode, padding, ivMaterial) {
        try {
            const keyBytes = this.checkKey(keyMaterial);
            const iv = this.checkIv(mode, ivMaterial);
            let data;

            if (mode === 'ECB' || mode === 'CFB' || mode === 'OFB') {
                const cipherBytes = new Uint8Array(this.base64ToArrayBuffer(ciphertext));
                const blocks = this.splitBlocks(cipherBytes, mode !== 'ECB');
                const chunks = [];
                let feedback = iv;
                for (const block of blocks) {
                    const ks = await this.ecbBlock(keyBytes, feedback, true);
                    if (mode === 'ECB') {
                        chunks.push(await this.ecbBlock(keyBytes, block, false));
                    } else if (mode === 'CFB') {
                        chunks.push(this.xor(block, ks));
                        feedback = block;
                    } else { // OFB
                        chunks.push(this.xor(block, ks));
                        feedback = ks;
                    }
                }
                const joined = this.concatBytes(chunks);
                data = mode === 'ECB' ? this.pkcs7Unpad(joined) : joined;
            } else {
                let cipher;
                try {
                    cipher = this.base64ToArrayBuffer(ciphertext);
                } catch (e) {
                    throw new Error('无效的Base64编码密文');
                }
                const cryptoKey = await window.crypto.subtle.importKey(
                    'raw', keyBytes, {name: this.getAlgorithmName(mode)}, false, ['decrypt']
                );
                const algorithm = {name: this.getAlgorithmName(mode), iv};
                if (mode === 'CTR') {
                    algorithm.counter = iv;
                    algorithm.length = 64;
                } else if (mode === 'GCM') {
                    algorithm.tagLength = 128;
                }
                data = new Uint8Array(await window.crypto.subtle.decrypt(algorithm, cryptoKey, cipher));
            }
            return new TextDecoder().decode(data);
        } catch (error) {
            throw new Error(`解密失败: ${error.message}`);
        }
    }

    checkKey(keyMaterial) {
        const keyBytes = new TextEncoder().encode(keyMaterial);
        if (![128, 192, 256].includes(keyBytes.length * 8)) {
            throw new Error(`无效的密钥长度: ${keyBytes.length * 8}位。必须是128、192或256位`);
        }
        return keyBytes;
    }

    checkIv(mode, ivMaterial) {
        if (mode === 'ECB') return new Uint8Array(16);
        const ivBytes = new TextEncoder().encode(ivMaterial);
        if (ivBytes.length !== 16) {
            throw new Error(`IV长度必须为16字节，当前为${ivBytes.length}字节`);
        }
        return ivBytes;
    }

    // 用 AES-CBC 单块 + 零 IV 模拟 AES 单块加/解密
    async ecbBlock(keyBytes, block, encrypt) {
        const zero = new Uint8Array(16);
        if (encrypt) {
            const cryptoKey = await window.crypto.subtle.importKey(
                'raw', keyBytes, {name: 'AES-CBC'}, false, ['encrypt']
            );
            const result = await window.crypto.subtle.encrypt(
                {name: 'AES-CBC', iv: zero}, cryptoKey, block
            );
            return new Uint8Array(result, 0, 16);
        }
        // 部分浏览器拒绝单块 AES-CBC 解密：构造合法 PKCS#7 尾块，取前 16 字节即 D(block)
        const pad = new Uint8Array(16).fill(16);
        const tail = await this.ecbBlock(keyBytes, this.xor(block, pad), true);
        const pair = this.concatBytes([block, tail]);
        const cryptoKey = await window.crypto.subtle.importKey(
            'raw', keyBytes, {name: 'AES-CBC'}, false, ['decrypt']
        );
        const result = await window.crypto.subtle.decrypt(
            {name: 'AES-CBC', iv: zero}, cryptoKey, pair
        );
        return new Uint8Array(result, 0, 16);
    }

    pkcs7Pad(data) {
        const padLen = 16 - (data.length % 16);
        const out = new Uint8Array(data.length + padLen);
        out.set(data);
        out.fill(padLen, data.length);
        return out;
    }

    pkcs7Unpad(data) {
        const padLen = data[data.length - 1];
        if (padLen < 1 || padLen > 16 || padLen > data.length) throw new Error('PKCS#7 填充无效');
        for (let i = data.length - padLen; i < data.length; i++) {
            if (data[i] !== padLen) throw new Error('PKCS#7 填充无效');
        }
        return data.slice(0, data.length - padLen);
    }

    splitBlocks(data, allowPartial) {
        if (!allowPartial && data.length % 16 !== 0) throw new Error('密文长度不是 16 字节的整数倍');
        const blocks = [];
        for (let i = 0; i < data.length; i += 16) blocks.push(data.subarray(i, i + 16));
        return blocks;
    }

    xor(a, b) {
        const out = new Uint8Array(a.length);
        for (let i = 0; i < a.length; i++) out[i] = a[i] ^ b[i];
        return out;
    }

    concatBytes(chunks) {
        const out = new Uint8Array(chunks.reduce((sum, c) => sum + c.length, 0));
        let offset = 0;
        for (const c of chunks) {out.set(c, offset); offset += c.length;}
        return out;
    }

    // 获取算法名称（Web Crypto API格式）
    getAlgorithmName(mode) {
        return {CBC: 'AES-CBC', CTR: 'AES-CTR', GCM: 'AES-GCM'}[mode];
    }

    // ArrayBuffer转Base64
    arrayBufferToBase64(buffer) {
        const bytes = new Uint8Array(buffer);
        let binary = '';
        for (let i = 0; i < bytes.byteLength; i++) {
            binary += String.fromCharCode(bytes[i]);
        }
        return btoa(binary);
    }

    // Base64转ArrayBuffer
    base64ToArrayBuffer(base64) {
        const binaryString = atob(base64);
        const bytes = new Uint8Array(binaryString.length);
        for (let i = 0; i < binaryString.length; i++) {
            bytes[i] = binaryString.charCodeAt(i);
        }
        return bytes.buffer;
    }
}
