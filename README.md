# CipherTools · 国际、国密在线加密算法工具集合

🔗 **在线使用：[https://saharaliu.github.io/ciphertools/](https://saharaliu.github.io/ciphertools/)**

纯前端实现的国际与国密加密算法工具集合，所有计算在浏览器本地完成，数据不上传服务器，零第三方依赖、零外部网络请求，可完全离线运行。

> **CipherTools — Standard & ShangMi (SM) Online Cryptography Toolkit**
> A fully client-side, offline-first cryptography toolkit with zero dependencies. All computations happen locally in your browser; nothing is ever uploaded.

## 功能概览

| 页签 | 功能 |
|---|---|
| 密钥对生成 | RSA（1024/2048/4096 位）、SM2 密钥对生成与多格式解析 |
| 加密/解密 | AES（多种模式与填充）、SM4、RSA（PKCS#1 v1.5 / OAEP）、SM2（C1C3C2 / C1C2C3）；密文与签名支持 Base64 ↔ Hex 一键互转 |
| 签名/验签 | RSA、SM2 签名验签，DER ↔ 裸 R\|\|S 格式转换，SM2 userId / ZA 可配置 |
| 摘要算法 | MD5、SHA-256 / SHA-512、SM3 文本与文件摘要，HMAC-SHA256 / HMAC-SM3 |
| 编码转换 | Base64（含 URL-safe）/ Hex、JSON / YAML / XML / HTML / CSV 格式化 |
| 文件转换 | 文件 ↔ Base64 / Hex，自动识别文件类型 |
| 数据生成 | CSPRNG 随机密钥、UUID、时间戳（秒 / 毫秒 / ISO 8601 / UTC） |
| 证书工具 | X.509 解析与校验、PEM ↔ DER、CSR / 根 CA 生成、CA 签发、证书链验证 |

另附 [帮助文档](https://saharaliu.github.io/ciphertools/pages/help.html)（操作指导 + 密码学原理，[English](https://saharaliu.github.io/ciphertools/pages/help-en.html)）与 [知识库](https://saharaliu.github.io/ciphertools/pages/kb.html)（密码学笔记与实践文章）。

## 技术特点

- **自研实现**：SM2 / SM3 / SM4 / MD5 / ASN.1 / X.509 / PKI 均依据公开标准独立编写，不引入 node-forge 等第三方库；AES 基于浏览器原生 Web Crypto API。
- **纯本地离线**：无 CDN、无字体外链、无统计脚本；内置 Service Worker 支持离线缓存与 PWA 安装。
- **双语界面**：中 / EN 一键切换，密码学领域术语按场景定制翻译，切换时自动清空敏感数据并恢复示例。
- **响应式**：桌面与移动端自适应，页眉按钮与页签等宽布局，帮助文档弹窗在移动端全屏显示。
- **标准依据**：GB/T 32918（SM2）、GB/T 32905-2016（SM3）、GB/T 32907-2016（SM4）、RFC 1321（MD5）、RFC 5280 / 8017（X.509 / RSA）、ITU-T X.690（ASN.1）。

## 目录结构

```text
.
├── index.html            # 站点入口（单页多页签）
├── 404.html              # 自定义 404
├── LICENSE               # MIT 许可
├── sitemap.xml           # 站点地图
├── robots.txt            # 爬虫规则
├── manifest.json         # PWA 清单
├── sw.js                 # Service Worker（离线缓存）
├── css/style.css         # 全站样式
├── js/                   # 加密算法与页面逻辑（无第三方依赖）
├── assets/
│   ├── images/           # 社交分享封面图
│   └── icons/            # PWA 与 Apple Touch 图标
└── pages/
    ├── help.html         # 中文帮助文档
    ├── help-en.html      # 英文帮助文档
    ├── kb.html           # 知识库索引
    └── kb/               # 文章、样式、索引清单与写作模板
```

## 本地运行

任意静态 HTTP 服务器即可，无需构建步骤：

```bash
python3 -m http.server 8000
# 打开 http://localhost:8000/
```

也可直接双击 `index.html` 使用（Service Worker 仅在 HTTPS 或 localhost 下注册，不影响加解密功能）。

## 部署到 GitHub Pages

仓库 Settings → Pages → Source 选择主分支根目录即可；根目录已包含 `.nojekyll`，静态文件会原样发布。推送后可在 Google Search Console / Bing Webmaster Tools 提交 `sitemap.xml`。

## 新增知识库文章

1. 复制 `pages/kb/_template.html` 为 `pages/kb/your-article.html`，填写标题、日期、分类与正文；
2. 在 `pages/kb/articles.js` 数组追加一条记录（按日期倒序）；
3. 如需搜索引擎收录，在 `sitemap.xml` 增加对应 URL；
4. 推送即可，无需改动其它页面。

## 许可

[MIT License](LICENSE) © 2026 saharaliu。本项目全部代码与资源均可自由使用；若后续引入第三方代码，请在 LICENSE 中补充其版权与许可声明。

> ⚠️ 演示密钥仅用于本地测试，请勿用于生产环境。自签证书默认不受浏览器/系统信任。
