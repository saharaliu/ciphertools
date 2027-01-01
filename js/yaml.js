/* 轻量 YAML 工具函数（压缩 / 语法校验 / 实体转义与反转义）
 * 零第三方依赖，纯前端本地运行；支持常见块映射与块序列，
 * 不实现完整 YAML 1.2 规范（不支持锚点、复杂流集合等高级特性）。
 */
(function (global) {
    'use strict';

    function indentOf(line) {
        const m = line.match(/^ */);
        return m ? m[0].length : 0;
    }

    function stripInlineComment(line) {
        let inSingle = false, inDouble = false, escaped = false;
        for (let i = 0; i < line.length; i++) {
            const c = line[i];
            if (escaped) { escaped = false; continue; }
            if (inDouble && c === '\\') { escaped = true; continue; }
            if (c === '"' && !inSingle) inDouble = !inDouble;
            else if (c === "'" && !inDouble) inSingle = !inSingle;
            else if (c === '#' && !inSingle && !inDouble && (i === 0 || /\s/.test(line[i - 1]))) {
                return line.slice(0, i).replace(/\s+$/, '');
            }
        }
        return line.replace(/\s+$/, '');
    }

    function checkQuotedValue(value) {
        if (!value) return null;
        if (value[0] === '"') {
            let i = 1;
            while (i < value.length) {
                if (value[i] === '\\') { i += 2; continue; }
                if (value[i] === '"') return i === value.length - 1 ? null : '双引号后存在多余字符';
                i++;
            }
            return '双引号未闭合';
        }
        if (value[0] === "'") {
            let i = 1;
            while (i < value.length) {
                if (value[i] === "'") {
                    if (value[i + 1] === "'") { i += 2; continue; }
                    return i === value.length - 1 ? null : '单引号后存在多余字符';
                }
                i++;
            }
            return '单引号未闭合';
        }
        return null;
    }

    function parseLine(line) {
        const content = line.trim();
        const indent = indentOf(line);
        let body = content;
        const isItem = /^-\s/.test(body) || body === '-';
        if (isItem) body = body === '-' ? '' : body.slice(2).trim();
        let key = null, value = null;
        if (body) {
            let colon = -1;
            let inSingle = false, inDouble = false, escaped = false;
            for (let i = 0; i < body.length; i++) {
                const c = body[i];
                if (escaped) { escaped = false; continue; }
                if (inDouble && c === '\\') { escaped = true; continue; }
                if (c === '"' && !inSingle) inDouble = !inDouble;
                else if (c === "'" && !inDouble) inSingle = !inSingle;
                else if (c === ':' && !inSingle && !inDouble &&
                    (i + 1 === body.length || /\s/.test(body[i + 1]))) {
                    colon = i;
                    break;
                }
            }
            if (colon > 0) {
                key = body.slice(0, colon).trim();
                value = colon + 1 < body.length ? body.slice(colon + 1).trim() : '';
            }
        }
        return {indent: indent, isItem: isItem, key: key, value: value, content: body};
    }

    function normalizeInput(input) {
        return String(input == null ? '' : input).replace(/\r\n?/g, '\n');
    }

    function validate(input) {
        const lines = normalizeInput(input).split('\n');
        const errors = [];
        let keyCount = 0, itemCount = 0;
        const scopeKeys = {};
        for (let idx = 0; idx < lines.length; idx++) {
            const line = lines[idx];
            const no = idx + 1;
            if (/^\t/.test(line)) {
                errors.push('第 ' + no + ' 行：缩进使用了 Tab（YAML 不允许）');
                continue;
            }
            const trimmed = line.trim();
            if (trimmed === '' || trimmed.startsWith('#') || /^(---|\.\.\.)$/.test(trimmed)) continue;
            const info = parseLine(stripInlineComment(line));
            if (info.isItem) itemCount++;
            Object.keys(scopeKeys).forEach(k => { if (Number(k) > info.indent) delete scopeKeys[k]; });
            if (info.key !== null) {
                keyCount++;
                const scope = scopeKeys[info.indent] || (scopeKeys[info.indent] = new Set());
                if (scope.has(info.key)) errors.push('第 ' + no + ' 行：同级重复键 "' + info.key + '"');
                else scope.add(info.key);
            }
            const qErr = checkQuotedValue(info.value !== null ? info.value : info.content);
            if (qErr) errors.push('第 ' + no + ' 行：' + qErr);
        }
        if (errors.length) throw new Error(errors.slice(0, 5).join('；'));
        return '✓ YAML 语法校验通过\n行数：' + lines.length + '\n键值对：' + keyCount +
            '\n列表项：' + itemCount + '\n（轻量校验，不替代完整 YAML 1.2 解析器）';
    }

    function minify(input) {
        const text = normalizeInput(input);
        validate(text);
        const lines = text.split('\n');
        const out = [];
        let blockIndent = -1;
        for (let i = 0; i < lines.length; i++) {
            const line = lines[i];
            const trimmed = line.trim();
            const indent = indentOf(line);
            if (blockIndent >= 0) {
                if (trimmed === '' || indent > blockIndent) {
                    out.push(line.replace(/\s+$/, ''));
                    continue;
                }
                blockIndent = -1;
            }
            if (trimmed === '' || trimmed.startsWith('#')) continue;
            const cleaned = stripInlineComment(line);
            if (!cleaned.trim()) continue;
            out.push(cleaned.replace(/\s+$/, ''));
            if (/:\s*[|>][+-]?\s*$/.test(cleaned) || /^-\s*[|>][+-]?\s*$/.test(cleaned.trim())) {
                blockIndent = indent;
            }
        }
        return out.join('\n');
    }

    const ESCAPE_MAP = {
        '\\': '\\\\', '"': '\\"', '\n': '\\n', '\r': '\\r', '\t': '\\t',
        '\0': '\\0', '\x07': '\\a', '\x08': '\\b', '\x0b': '\\v', '\x0c': '\\f', '\x1b': '\\e'
    };
    const UNESCAPE_MAP = {
        '0': '\0', 'a': '\x07', 'b': '\x08', 't': '\t', '\t': '\t',
        'n': '\n', 'v': '\x0b', 'f': '\x0c', 'r': '\r', 'e': '\x1b',
        ' ': ' ', '"': '"', '/': '/', '\\': '\\',
        'N': '\u0085', '_': '\u00a0', 'L': '\u2028', 'P': '\u2029'
    };

    function escape(input) {
        const s = String(input == null ? '' : input);
        let out = '';
        for (let i = 0; i < s.length; i++) {
            const ch = s[i];
            if (Object.prototype.hasOwnProperty.call(ESCAPE_MAP, ch)) out += ESCAPE_MAP[ch];
            else if (ch.codePointAt(0) < 0x20 || ch === '\u007f') {
                out += '\\u' + ch.codePointAt(0).toString(16).padStart(4, '0');
            } else out += ch;
        }
        return '"' + out + '"';
    }

    function unescape(input) {
        let s = String(input == null ? '' : input).trim();
        if (s.length >= 2 && s[0] === "'" && s[s.length - 1] === "'") {
            return s.slice(1, -1).replace(/''/g, "'");
        }
        if (s.length >= 2 && s[0] === '"' && s[s.length - 1] === '"') s = s.slice(1, -1);
        let out = '';
        for (let i = 0; i < s.length; i++) {
            if (s[i] !== '\\') { out += s[i]; continue; }
            const next = s[++i];
            if (next === undefined) throw new Error('末尾存在未完成的转义符');
            if (Object.prototype.hasOwnProperty.call(UNESCAPE_MAP, next)) out += UNESCAPE_MAP[next];
            else if (next === 'x' || next === 'u' || next === 'U') {
                const len = next === 'x' ? 2 : next === 'u' ? 4 : 8;
                const hex = s.slice(i + 1, i + 1 + len);
                if (!new RegExp('^[0-9a-fA-F]{' + len + '}$').test(hex)) {
                    throw new Error('非法 Unicode 转义：\\' + next + hex);
                }
                out += String.fromCodePoint(parseInt(hex, 16));
                i += len;
            } else throw new Error('非法 YAML 转义序列：\\' + next);
        }
        return out;
    }

    global.YAML = {
        validate: validate,
        minify: minify,
        escape: escape,
        unescape: unescape
    };
})(typeof window !== 'undefined' ? window : this);
