/**
 * RSA算法JavaScript实现
 * 包含密钥生成、加密、解密、签名和验证功能
 */

class RSA {
    constructor() {
        this.n = null; // 模数
        this.e = 65537n; // 公钥指数 (通常使用65537)
        this.d = null; // 私钥指数
        this.p = null; // 素数p
        this.q = null; // 素数q
    }
    
    // 生成RSA密钥对
    generateKeys(bitLength = 512) {
        console.log(`开始生成${bitLength}位RSA密钥对...`);
        
        // 生成两个大素数
        this.p = this.generatePrime(bitLength / 2);
        console.log(`生成素数 p: ${this.p.toString().substring(0, 20)}...`);
        
        this.q = this.generatePrime(bitLength / 2);
        console.log(`生成素数 q: ${this.q.toString().substring(0, 20)}...`);
        
        // 确保p和q不同
        while (this.p === this.q) {
            console.log("p和q相同，重新生成q...");
            this.q = this.generatePrime(bitLength / 2);
        }
        
        // 计算模数n
        this.n = this.p * this.q;
        console.log(`计算模数 n = p * q: ${this.n.toString().substring(0, 20)}...`);
        
        // 计算欧拉函数φ(n) = (p-1)(q-1)
        const phi = (this.p - 1n) * (this.q - 1n);
        console.log(`计算欧拉函数 φ(n): ${phi.toString().substring(0, 20)}...`);
        
        // 计算私钥指数d = e^(-1) mod φ(n)
        this.d = this.modInverse(this.e, phi);
        console.log(`计算私钥指数 d: ${this.d.toString().substring(0, 20)}...`);
        
        return {
            publicKey: {
                n: this.n.toString(),
                e: this.e.toString()
            },
            privateKey: {
                n: this.n.toString(),
                d: this.d.toString()
            }
        };
    }
    
    // 导出公钥
    exportPublicKey(publicKey) {
        return `模数(n): ${publicKey.n}\n指数(e): ${publicKey.e}`;
    }
    
    // 导出私钥
    exportPrivateKey(privateKey) {
        return `模数(n): ${privateKey.n}\n指数(d): ${privateKey.d}`;
    }
    
    // 导入公钥
    importPublicKey(pubKeyStr) {
        // 解析文本格式
        const nMatch = pubKeyStr.match(/模数\(n\):\s*(\d+)/);
        const eMatch = pubKeyStr.match(/指数\(e\):\s*(\d+)/);
        
        if (!nMatch || !eMatch) {
            throw new Error('无效的RSA公钥格式');
        }
        
        return {
            n: nMatch[1],
            e: eMatch[1]
        };
    }
    
    // 导入私钥
    importPrivateKey(privKeyStr) {
        // 解析文本格式
        const nMatch = privKeyStr.match(/模数\(n\):\s*(\d+)/);
        const dMatch = privKeyStr.match(/指数\(d\):\s*(\d+)/);
        
        if (!nMatch || !dMatch) {
            throw new Error('无效的RSA私钥格式');
        }
        
        return {
            n: nMatch[1],
            d: dMatch[1]
        };
    }
    
    // 生成大素数
    generatePrime(bitLength) {
        const min = 1n << BigInt(bitLength - 1);
        const max = (1n << BigInt(bitLength)) - 1n;
        
        let candidate;
        let attempts = 0;
        const maxAttempts = 1000;
        
        do {
            attempts++;
            if (attempts > maxAttempts) {
                throw new Error(`无法在${maxAttempts}次尝试内找到${bitLength}位素数`);
            }
            
            candidate = this.randomBigInt(min, max);
            if (candidate % 2n === 0n) candidate += 1n;
        } while (!this.isPrime(candidate));
        
        return candidate;
    }
    
    // 生成指定范围内的随机大整数
    randomBigInt(min, max) {
        const range = max - min;
        const bits = this.bitLength(range);
        let result;
        
        do {
            result = 0n;
            for (let i = 0; i < bits; i++) {
                result = (result << 1n) | BigInt(Math.floor(Math.random() * 2));
            }
            result = min + (result % (range + 1n));
        } while (result < min || result > max);
        
        return result;
    }
    
    // 计算大整数的位数
    bitLength(num) {
        return num.toString(2).length;
    }
    
    // Miller-Rabin 素数检测
    isPrime(n, k = 10) {
        if (n <= 1n) return false;
        if (n === 2n || n === 3n) return true;
        if (n % 2n === 0n) return false;
        
        let s = 0n;
        let d = n - 1n;
        while (d % 2n === 0n) {
            d /= 2n;
            s++;
        }
        
        for (let i = 0; i < k; i++) {
            const a = this.randomBigInt(2n, n - 2n);
            let x = this.modPow(a, d, n);
            
            if (x === 1n || x === n - 1n) continue;
            
            let continueLoop = false;
            for (let j = 1n; j < s; j++) {
                x = this.modPow(x, 2n, n);
                if (x === n - 1n) {
                    continueLoop = true;
                    break;
                }
            }
            
            if (continueLoop) continue;
            return false;
        }
        
        return true;
    }
    
    // 模幂运算 (base^exp % mod)
    modPow(base, exp, mod) {
        // 确保所有参数都是BigInt
        base = BigInt(base);
        exp = BigInt(exp);
        mod = BigInt(mod);
        
        if (mod === 1n) return 0n;
        let result = 1n;
        base = base % mod;
        
        while (exp > 0n) {
            if (exp % 2n === 1n) {
                result = (result * base) % mod;
            }
            exp = exp >> 1n;
            base = (base * base) % mod;
        }
        
        return result;
    }
    
    // 模逆运算
    modInverse(a, m) {
        // 确保所有参数都是BigInt
        a = BigInt(a);
        m = BigInt(m);
        
        // 扩展欧几里得算法
        let [g, x, y] = this.extendedGCD(a, m);
        if (g !== 1n) {
            throw new Error('模逆不存在');
        }
        return (x % m + m) % m;
    }
    
    // 扩展欧几里得算法
    extendedGCD(a, b) {
        // 确保所有参数都是BigInt
        a = BigInt(a);
        b = BigInt(b);
        
        if (b === 0n) {
            return [a, 1n, 0n];
        }
        
        const [g, x1, y1] = this.extendedGCD(b, a % b);
        const x = y1;
        const y = x1 - (a / b) * y1;
        
        return [g, x, y];
    }
    
    // RSA加密
    encrypt(publicKey, message) {
        const m = this.stringToBigInt(message);
        if (this.bitLength(m) > this.bitLength(BigInt(publicKey.n))) {
            throw new Error("消息过长，无法用此密钥加密");
        }
        const c = this.modPow(m, BigInt(publicKey.e), BigInt(publicKey.n));
        return c.toString();
    }
    
    // RSA解密
    decrypt(privateKey, ciphertext) {
        const m = this.modPow(BigInt(ciphertext), BigInt(privateKey.d), BigInt(privateKey.n));
        return this.bigIntToString(m);
    }
    
    // RSA签名
    sign(privateKey, message) {
        const m = this.stringToBigInt(message);
        const s = this.modPow(m, BigInt(privateKey.d), BigInt(privateKey.n));
        return s.toString();
    }
    
    // RSA验证签名 
    verify(publicKey, message, signature) {
        try {
            // 确保签名是有效的数字字符串
            if (!signature || typeof signature !== 'string') {
                throw new Error("签名值无效，必须是字符串");
            }
            
            // 清理签名值：移除非数字字符
            const cleanSignature = signature.replace(/\D/g, '');
            if (cleanSignature === '') {
                throw new Error("签名值无效，提取不到任何数字");
            }
            
            const m = this.stringToBigInt(message);
            const mPrime = this.modPow(cleanSignature, BigInt(publicKey.e), BigInt(publicKey.n));
            
            // 比较数值而不是字符串表示
            return m === mPrime;
        } catch (error) {
            console.error("验证签名时出错:", error);
            throw new Error("签名验证失败: " + error.message);
        }
    }
    
    // 字符串转BigInt
    stringToBigInt(str) {
        const encoder = new TextEncoder();
        const bytes = encoder.encode(str);
        let result = 0n;
        
        for (let i = 0; i < bytes.length; i++) {
            result = (result << 8n) | BigInt(bytes[i]);
        }
        
        return result;
    }
    
    // BigInt转字符串
    bigIntToString(bigint) {
        const bytes = [];
        let temp = BigInt(bigint);
        
        if (temp === 0n) {
            return "";
        }
        
        while (temp > 0n) {
            bytes.unshift(Number(temp & 0xffn));
            temp = temp >> 8n;
        }
        
        const decoder = new TextDecoder();
        return decoder.decode(new Uint8Array(bytes));
    }
}

// 全局RSA实例
const rsaInstance = new RSA();

// 生成RSA密钥对
function generateRSAKeys() {
    try {
        const keyLength = parseInt(document.getElementById('rsa-key-length').value);
        const rsa = new RSA();
        const keys = rsa.generateKeys(keyLength);
        
        // 使用导出方法
        const publicKey = rsa.exportPublicKey(keys.publicKey);
        const privateKey = rsa.exportPrivateKey(keys.privateKey);
        
        // 显示结果
        document.getElementById('rsa-key-result').innerHTML = 
            `公钥:\n${publicKey}\n\n私钥:\n${privateKey}`;
        
        // 自动填充到输入框
        document.getElementById('rsa-public-key').value = publicKey;
        document.getElementById('rsa-private-key').value = privateKey;
        document.getElementById('rsa-sign-public-key').value = publicKey;
        document.getElementById('rsa-sign-private-key').value = privateKey;
    } catch (error) {
        document.getElementById('rsa-key-result').innerHTML = `错误: ${error.message}`;
    }
}

// RSA加密
function rsaEncrypt() {
    try {
        const plaintextElement = document.getElementById('rsa-crypt-data');
        const publicKeyElement = document.getElementById('rsa-public-key');
        const ciphertextElement = document.getElementById('rsa-ciphertext');
        const resultElement = document.getElementById('rsa-result');
        
        if (!plaintextElement || !publicKeyElement || !ciphertextElement || !resultElement) {
            throw new Error('找不到必要的DOM元素');
        }
        
        const plaintext = plaintextElement.value;
        const publicKeyText = publicKeyElement.value;
        
        if (!publicKeyText) {
            throw new Error('请先输入RSA公钥');
        }
        
        // 使用importPublicKey方法解析公钥
        const publicKey = rsaInstance.importPublicKey(publicKeyText);
        const ciphertext = rsaInstance.encrypt(publicKey, plaintext);
        
        // 显示加密结果
        ciphertextElement.value = ciphertext;
        resultElement.textContent = `加密结果:\n${ciphertext}`;
    } catch (error) {
        const resultElement = document.getElementById('rsa-result');
        if (resultElement) {
            resultElement.textContent = `错误: ${error.message}`;
        } else {
            console.error(`错误: ${error.message}`);
        }
    }
}

// RSA解密
function rsaDecrypt() {
    try {
        const ciphertextElement = document.getElementById('rsa-crypt-data');
        const privateKeyElement = document.getElementById('rsa-private-key');
        const plaintextElement = document.getElementById('rsa-plaintext');
        const resultElement = document.getElementById('rsa-result');
        
        if (!ciphertextElement || !privateKeyElement || !plaintextElement || !resultElement) {
            throw new Error('找不到必要的DOM元素');
        }
        
        const ciphertext = ciphertextElement.value;
        const privateKeyText = privateKeyElement.value;
        
        if (!privateKeyText) {
            throw new Error('请先输入RSA私钥');
        }
        
        if (!ciphertext) {
            throw new Error('请输入密文');
        }
        
        // 使用importPrivateKey方法解析私钥
        const privateKey = rsaInstance.importPrivateKey(privateKeyText);
        const plaintext = rsaInstance.decrypt(privateKey, ciphertext);
        
        // 显示解密结果
        plaintextElement.value = plaintext;
        resultElement.textContent = `解密结果:\n${plaintext}`;
    } catch (error) {
        const resultElement = document.getElementById('rsa-result');
        if (resultElement) {
            resultElement.textContent = `错误: ${error.message}`;
        } else {
            console.error(`错误: ${error.message}`);
        }
    }
}

// RSA签名
function rsaSign() {
    try {
        const dataElement = document.getElementById('rsa-sign-data');
        const privateKeyElement = document.getElementById('rsa-sign-private-key');
        const signatureValueElement = document.getElementById('rsa-signature-value');
        const resultElement = document.getElementById('rsa-sign-result');
        
        if (!dataElement || !privateKeyElement || !signatureValueElement || !resultElement) {
            throw new Error('找不到必要的DOM元素');
        }
        
        const data = dataElement.value;
        const privateKeyText = privateKeyElement.value;
        
        if (!privateKeyText) {
            throw new Error('请先输入RSA私钥');
        }
        
        // 使用importPrivateKey方法解析私钥
        const privateKey = rsaInstance.importPrivateKey(privateKeyText);
        const signature = rsaInstance.sign(privateKey, data);
        
        // 显示签名结果
        signatureValueElement.value = signature;
        resultElement.textContent = "签名成功！签名值已复制到上方文本框";
    } catch (error) {
        const resultElement = document.getElementById('rsa-sign-result');
        if (resultElement) {
            resultElement.textContent = `错误: ${error.message}`;
        } else {
            console.error(`错误: ${error.message}`);
        }
    }
}

// RSA验签
function rsaVerify() {
    try {
        const dataElement = document.getElementById('rsa-sign-data');
        const publicKeyElement = document.getElementById('rsa-sign-public-key');
        const signatureValueElement = document.getElementById('rsa-signature-value');
        const resultElement = document.getElementById('rsa-sign-result');
        
        if (!dataElement || !publicKeyElement || !signatureValueElement || !resultElement) {
            throw new Error('找不到必要的DOM元素');
        }
        
        const data = dataElement.value;
        const publicKeyText = publicKeyElement.value;
        const signature = signatureValueElement.value;
        
        if (!publicKeyText) {
            throw new Error('请先输入RSA公钥');
        }
        
        if (!signature) {
            throw new Error('请输入签名值');
        }
        
        // 使用importPublicKey方法解析公钥
        const publicKey = rsaInstance.importPublicKey(publicKeyText);
        
        // 验证签名
        const isValid = rsaInstance.verify(publicKey, data, signature);
        
        // 显示验签结果
        if (isValid) {
            resultElement.innerHTML = '<span style="color:green; font-weight:bold">✓ 验签结果: 签名有效</span>';
        } else {
            resultElement.innerHTML = '<span style="color:red; font-weight:bold">✗ 验签结果: 签名无效</span>';
        }
    } catch (error) {
        const resultElement = document.getElementById('rsa-sign-result');
        if (resultElement) {
            resultElement.textContent = `错误: ${error.message}`;
        } else {
            console.error(`错误: ${error.message}`);
        }
    }
}