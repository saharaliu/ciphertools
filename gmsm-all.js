/**
 * gmsm.js - 国密算法工具库（SM2/SM3/SM4 + Base64 编码解码）
 * 适用于浏览器环境，无需 Node.js
 */

(function (global) {
    // 检查依赖是否已加载
    if (typeof sm2 === 'undefined' || typeof sm3 === 'undefined' || typeof sm4 === 'undefined') {
        console.error("依赖的 sm2/sm3/sm4 未加载");
        return;
    }

    const GMSM = {
        /**
         * 编码解码工具
         */
        Base64: {
            /**
             * Base64 编码
             * @param {string} data - 要编码的字符串
             * @returns {string} - Base64 编码结果
             */
            encode: function (data) {
                return btoa(unescape(encodeURIComponent(data)));
            },

            /**
             * Base64 解码
             * @param {string} base64 - Base64 字符串
             * @returns {string} - 解码后的字符串
             */
            decode: function (base64) {
                return decodeURIComponent(escape(atob(base64)));
            }
        },

        
        Base16: {
            /**
            * Base16 (十六进制) 编码
            * @param {string} data - 要编码的字符串
            * @returns {string} - Base16 编码结果（大写）
            */
            encode: function(data) {
                // 使用TextEncoder获取UTF-8字节数组
                const encoder = new TextEncoder();
                const bytes = encoder.encode(data);
            
                let hex = '';
                for (let i = 0; i < bytes.length; i++) {
                    // 将每个字节转换为两位十六进制，不足两位前面补0
                    hex += bytes[i].toString(16).padStart(2, '0').toUpperCase();
                }
                return hex;
            },
        
            /**
            * Base16 (十六进制) 解码
             * @param {string} hexStr - Base16 字符串（不区分大小写）
             * @returns {string} - 解码后的字符串
             */
            decode: function(hexStr) {
                // 移除所有非十六进制字符并转为大写
                hexStr = hexStr.replace(/[^0-9a-fA-F]/g, '').toUpperCase();
            
                // 检查长度是否为偶数
                if (hexStr.length % 2 !== 0) {
                    throw new Error('十六进制字符串长度必须为偶数');
                }
            
                // 创建字节数组
                const bytes = new Uint8Array(hexStr.length / 2);
                for (let i = 0; i < hexStr.length; i += 2) {
                    const byteValue = parseInt(hexStr.substr(i, 2), 16);
                    if (isNaN(byteValue)) {
                        throw new Error('无效的十六进制字符');
                    }
                    bytes[i/2] = byteValue;
                }
            
                // 使用TextDecoder将字节数组转为字符串
                const decoder = new TextDecoder();
                return decoder.decode(bytes);
            }
        },

        /**
         * SM2 椭圆曲线公钥加密算法
         */
        SM2: {
            generateKeyPair: function () {
                return sm2.generateKeyPairHex();
            },
            encrypt: function (publicKey, msg) {
                return sm2.doEncrypt(msg, publicKey);
            },
            decrypt: function (privateKey, cipherText) {
                return sm2.doDecrypt(cipherText, privateKey);
            },
            sign: function (privateKey, msg) {
                return sm2.doSignature(msg, privateKey);
            },
            verify: function (publicKey, msg, signValue) {
                return sm2.doVerifySignature(msg, signValue, publicKey);
            }
        },

        /**
         * SM3 哈希摘要算法（含验证）
         */
        SM3: {
            hash: function (msg) {
                return sm3(msg);
            },
            verify: function (msg, expectedHash) {
                return sm3(msg) === expectedHash;
            }
        },

        /**
         * SM4 对称加密算法
         */
        SM4: {
            encryptECB: function (key, data) {
                return sm4.encrypt(data, key);
            },
            decryptECB: function (key, cipherText) {
                return sm4.decrypt(cipherText, key);
            },
            encryptCBC: function (key, iv, data) {
                return sm4.encrypt(data, key, {
                    mode: sm4.Mode.CBC,
                    iv
                });
            },
            decryptCBC: function (key, iv, cipherText) {
                return sm4.decrypt(cipherText, key, {
                    mode: sm4.Mode.CBC,
                    iv
                });
            }
        }
    };

    // 挂载到 window
    global.GMSM = GMSM;

})(typeof window !== 'undefined' ? window : {});