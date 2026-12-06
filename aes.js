// 标准AES类实现（使用Web Crypto API）
class AES {
    // 加密函数
    async encrypt(plaintext, keyMaterial, mode, padding, ivMaterial) {
        try {
            // 将字符串转换为ArrayBuffer
            const encoder = new TextEncoder();
            const plaintextBuffer = encoder.encode(plaintext);
            
            // 准备密钥材料
            const keyBytes = encoder.encode(keyMaterial);
            const keyLengthBits = keyBytes.length * 8;
            
            // 验证密钥长度
            if (![128, 192, 256].includes(keyLengthBits)) {
                throw new Error(`无效的密钥长度: ${keyLengthBits}位。必须是128、192或256位`);
            }
            
            // 导入密钥
            const cryptoKey = await window.crypto.subtle.importKey(
                'raw',
                keyBytes,
                { name: this.getAlgorithmName(mode) },
                false,
                ['encrypt']
            );
            
            // 准备IV
            let ivBuffer = new ArrayBuffer(16);
            if (mode !== 'ECB') {
                const ivBytes = encoder.encode(ivMaterial);
                if (ivBytes.length !== 16) {
                    throw new Error(`IV长度必须为16字节，当前为${ivBytes.length}字节`);
                }
                ivBuffer = ivBytes.buffer;
            }
            
            // 加密参数
            const algorithm = {
                name: this.getAlgorithmName(mode),
                iv: ivBuffer
            };
            
            // 特殊处理CTR模式
            if (mode === 'CTR') {
                algorithm.counter = ivBuffer;
                algorithm.length = 64;
            }
            
            // 执行加密
            const ciphertextBuffer = await window.crypto.subtle.encrypt(
                algorithm,
                cryptoKey,
                plaintextBuffer
            );
            
            // 转换为Base64字符串
            return this.arrayBufferToBase64(ciphertextBuffer);
        } catch (error) {
            throw new Error(`加密失败: ${error.message}`);
        }
    }
    
    // 解密函数
    async decrypt(ciphertext, keyMaterial, mode, padding, ivMaterial) {
        try {
            // 将Base64字符串转换为ArrayBuffer
            let ciphertextBuffer;
            try {
                ciphertextBuffer = this.base64ToArrayBuffer(ciphertext);
            } catch (e) {
                throw new Error('无效的Base64编码密文');
            }
            
            // 准备密钥材料
            const encoder = new TextEncoder();
            const keyBytes = encoder.encode(keyMaterial);
            const keyLengthBits = keyBytes.length * 8;
            
            // 验证密钥长度
            if (![128, 192, 256].includes(keyLengthBits)) {
                throw new Error(`无效的密钥长度: ${keyLengthBits}位。必须是128、192或256位`);
            }
            
            // 导入密钥
            const cryptoKey = await window.crypto.subtle.importKey(
                'raw',
                keyBytes,
                { name: this.getAlgorithmName(mode) },
                false,
                ['decrypt']
            );
            
            // 准备IV
            let ivBuffer = new ArrayBuffer(16);
            if (mode !== 'ECB') {
                const ivBytes = encoder.encode(ivMaterial);
                if (ivBytes.length !== 16) {
                    throw new Error(`IV长度必须为16字节，当前为${ivBytes.length}字节`);
                }
                ivBuffer = ivBytes.buffer;
            }
            
            // 解密参数
            const algorithm = {
                name: this.getAlgorithmName(mode),
                iv: ivBuffer
            };
            
            // 特殊处理CTR模式
            if (mode === 'CTR') {
                algorithm.counter = ivBuffer;
                algorithm.length = 64;
            }
            
            // 执行解密
            try {
                const plaintextBuffer = await window.crypto.subtle.decrypt(
                    algorithm,
                    cryptoKey,
                    ciphertextBuffer
                );
                
                // 转换为字符串
                const decoder = new TextDecoder();
                return decoder.decode(plaintextBuffer);
            } catch (error) {
                throw new Error('解密失败: 可能是密钥、IV或密文不正确');
            }
        } catch (error) {
            throw new Error(`解密失败: ${error.message}`);
        }
    }
    
    // 获取算法名称（Web Crypto API格式）
    getAlgorithmName(mode) {
        const modes = {
            'CBC': 'AES-CBC',
            'ECB': 'AES-ECB',
            'CFB': 'AES-CFB',
            'OFB': 'AES-OFB',
            'CTR': 'AES-CTR'
        };
        return modes[mode] || 'AES-CBC';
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

// 创建全局AES实例
const aes = new AES();

// 包装函数 - 处理异步操作
function aesEncryptWrapper() {
    // 显示加载状态
    document.getElementById('aes-result').innerHTML = "加密中...";
    
    // 获取输入值
    const plaintext = document.getElementById('aes-plaintext').value;
    const key = document.getElementById('aes-key').value;
    const mode = document.getElementById('aes-mode').value;
    const iv = document.getElementById('aes-iv').value;
    
    // 调用异步加密函数
    aes.encrypt(plaintext, key, mode, 'PKCS7', iv)
        .then(ciphertext => {
            // 显示加密结果
            document.getElementById('aes-result').innerHTML = `加密结果:\n${ciphertext}`;
        })
        .catch(error => {
            // 显示错误信息
            document.getElementById('aes-result').innerHTML = `错误: ${error.message}`;
        });
}

// 包装函数 - 处理异步操作
function aesDecryptWrapper() {
    // 显示加载状态
    document.getElementById('aes-result').innerHTML = "解密中...";
    
    // 从结果框中获取密文
    const resultElement = document.getElementById('aes-result');
    let ciphertext = resultElement.innerText;
    
    // 移除前缀（如果存在）
    if (ciphertext.startsWith('加密结果:\n')) {
        ciphertext = ciphertext.substring('加密结果:\n'.length);
    } else if (ciphertext.startsWith('解密结果:\n')) {
        ciphertext = ciphertext.substring('解密结果:\n'.length);
    } else if (ciphertext === "加密中..." || ciphertext === "解密中...") {
        // 如果还在处理中，使用之前的值
        ciphertext = "";
    }
    
    // 获取其他输入值
    const key = document.getElementById('aes-key').value;
    const mode = document.getElementById('aes-mode').value;
    const iv = document.getElementById('aes-iv').value;
    
    // 调用异步解密函数
    aes.decrypt(ciphertext, key, mode, 'PKCS7', iv)
        .then(plaintext => {
            // 显示解密结果
            document.getElementById('aes-result').innerHTML = `解密结果:\n${plaintext}`;
        })
        .catch(error => {
            // 显示错误信息
            document.getElementById('aes-result').innerHTML = `错误: ${error.message}`;
        });
}