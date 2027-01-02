/* 知识库文章索引
 * 新增文章只需两步：
 *   1. 复制 pages/kb/_template.html 为 pages/kb/your-article.html，填写标题、日期与正文；
 *   2. 在下方数组追加一条记录（按 date 倒序排列），无需改动 pages/kb.html。
 * 字段：title 标题 / date 日期 YYYY-MM-DD / category 分类 / readTime 阅读时长 /
 *       summary 一句话摘要 / file 相对 pages/kb/ 的文件名 / lang 可选（zh 或 en）
 */
window.KB_ARTICLES = [
    {
        title: 'SM2 与 RSA：国密非对称算法怎么选',
        date: '2027-01-01',
        category: '国密算法',
        readTime: '约 5 分钟',
        summary: '从密钥长度、签名结构到 userId / ZA 与密文顺序，梳理 SM2 与 RSA 的选型差异和常见坑。',
        file: 'sm2-vs-rsa.html',
        lang: 'zh'
    }
];
