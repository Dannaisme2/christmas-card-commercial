'use strict';

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const { DatabaseSync } = require('node:sqlite');
const express = require('express');

/* =========================================================================
   0. 轻量 .env 读取（零额外依赖）
   ========================================================================= */
function loadDotEnv() {
    const envPath = path.join(__dirname, '.env');
    if (!fs.existsSync(envPath)) return;
    const lines = fs.readFileSync(envPath, 'utf8').split(/\r?\n/);
    for (const line of lines) {
        const trimmed = line.trim();
        if (!trimmed || trimmed.startsWith('#')) continue;
        const eq = trimmed.indexOf('=');
        if (eq <= 0) continue;
        const key = trimmed.slice(0, eq).trim();
        let val = trimmed.slice(eq + 1).trim();
        if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
            val = val.slice(1, -1);
        }
        if (!(key in process.env)) {
            process.env[key] = val;
        }
    }
}
loadDotEnv();

const PORT = Number(process.env.PORT || 3000);
const ADMIN_TOKEN = process.env.ADMIN_TOKEN || 'xmas-admin-2026-change-me';
const PUBLIC_BASE_URL = (process.env.PUBLIC_BASE_URL || '').replace(/\/+$/, '');
const DATA_DIR = path.resolve(__dirname, process.env.DATA_DIR || './data');
const UPLOADS_DIR = path.join(DATA_DIR, 'uploads');
const PUBLIC_DIR = path.join(__dirname, 'public');

fs.mkdirSync(DATA_DIR, { recursive: true });
fs.mkdirSync(UPLOADS_DIR, { recursive: true });

/* =========================================================================
   1. SQLite 初始化（内置 node:sqlite，零 C++ 编译依赖）
   ========================================================================= */
const dbPath = path.join(DATA_DIR, 'cards.db');
const db = new DatabaseSync(dbPath);
db.exec(`
    PRAGMA journal_mode = WAL;
    PRAGMA foreign_keys = ON;

    CREATE TABLE IF NOT EXISTS codes (
        code TEXT PRIMARY KEY,
        tier TEXT NOT NULL DEFAULT 'pro',
        max_uses INTEGER NOT NULL DEFAULT 1,
        used_count INTEGER NOT NULL DEFAULT 0,
        expire_days INTEGER NOT NULL DEFAULT 365,
        note TEXT NOT NULL DEFAULT '',
        disabled INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS cards (
        id TEXT PRIMARY KEY,
        code_used TEXT NOT NULL,
        tier TEXT NOT NULL DEFAULT 'pro',
        passcode_hash TEXT NOT NULL DEFAULT '',
        config_json TEXT NOT NULL,
        views INTEGER NOT NULL DEFAULT 0,
        expires_at TEXT NOT NULL,
        created_at TEXT NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_cards_created ON cards(created_at DESC);
    CREATE INDEX IF NOT EXISTS idx_codes_created ON codes(created_at DESC);
`);

/* =========================================================================
   2. 工具函数（ID/卡密生成、密码哈希、图片保存与校验）
   ========================================================================= */
const CODE_ALPHABET = '23456789ABCDEFGHJKLMNPQRSTUVWXYZ'; // 去除 0/O/1/I 防止买家看错
const ID_ALPHABET = '23456789abcdefghjkmnpqrstuvwxyz';

function randomFromAlphabet(alphabet, len) {
    const bytes = crypto.randomBytes(len);
    let out = '';
    for (let i = 0; i < len; i++) {
        out += alphabet[bytes[i] % alphabet.length];
    }
    return out;
}

function generateCardId() {
    return randomFromAlphabet(ID_ALPHABET, 10);
}

function generateRedeemCode(prefix = 'XMAS') {
    const cleanPrefix = String(prefix || 'XMAS').toUpperCase().replace(/[^A-Z0-9]/g, '').slice(0, 6) || 'XMAS';
    return `${cleanPrefix}-${randomFromAlphabet(CODE_ALPHABET, 4)}-${randomFromAlphabet(CODE_ALPHABET, 4)}`;
}

function hashPasscode(cardId, passcode) {
    const clean = String(passcode || '').trim();
    if (!clean) return '';
    return crypto.createHash('sha256').update(`${cardId}:${clean}`).digest('hex');
}

function sanitizeText(val, maxLen = 120) {
    return String(val ?? '').trim().slice(0, maxLen);
}

const ALLOWED_GIFT_TYPES = new Set(['apple', 'bear', 'heart', 'ring', 'snowman', 'card', 'photo']);
const MIME_TO_EXT = {
    'image/jpeg': 'jpg',
    'image/jpg': 'jpg',
    'image/png': 'png',
    'image/webp': 'webp'
};
const MAX_IMAGE_BYTES = 550 * 1024; // 单张压缩图上限 550KB

function saveDataUrlImage(dataUrl, cardId, filenameBase) {
    if (typeof dataUrl !== 'string' || !dataUrl.startsWith('data:image/')) {
        return null;
    }
    const match = /^data:(image\/(?:jpeg|jpg|png|webp));base64,([A-Za-z0-9+/=]+)$/.exec(dataUrl);
    if (!match) {
        throw new Error('图片格式仅支持 JPG / PNG / WebP');
    }
    const ext = MIME_TO_EXT[match[1]];
    const buf = Buffer.from(match[2], 'base64');
    if (buf.length === 0 || buf.length > MAX_IMAGE_BYTES) {
        throw new Error('单张图片体积超出限制（最大 550KB），请重新选择图片');
    }
    const cardUploadDir = path.join(UPLOADS_DIR, cardId);
    fs.mkdirSync(cardUploadDir, { recursive: true });
    const fileName = `${filenameBase}.${ext}`;
    fs.writeFileSync(path.join(cardUploadDir, fileName), buf);
    return `/uploads/${cardId}/${fileName}`;
}

function getBaseUrl(req) {
    if (PUBLIC_BASE_URL) return PUBLIC_BASE_URL;
    const proto = (req.headers['x-forwarded-proto'] || req.protocol || 'http').toString().split(',')[0].trim();
    const host = req.headers['x-forwarded-host'] || req.get('host');
    return `${proto}://${host}`;
}

function normalizeCode(raw) {
    return String(raw || '').trim().toUpperCase().replace(/\s+/g, '');
}

/* =========================================================================
   3. Express 应用与中间件
   ========================================================================= */
const app = express();
app.set('trust proxy', 1);
app.use(express.json({ limit: '14mb' }));

// 上传照片静态服务（长缓存）
app.use('/uploads', express.static(UPLOADS_DIR, {
    maxAge: '365d',
    immutable: true,
    fallthrough: false
}));

// 自托管 MediaPipe 静态目录（可选：执行 scripts/download-mediapipe.sh 后自动生效）
const mediapipeDir = path.join(PUBLIC_DIR, 'mediapipe');
if (fs.existsSync(mediapipeDir)) {
    app.use('/mediapipe', express.static(mediapipeDir, { maxAge: '30d' }));
}

app.use(express.static(PUBLIC_DIR, { index: false }));

// 管理员鉴权中间件
function requireAdmin(req, res, next) {
    const auth = String(req.headers.authorization || '');
    const token = auth.startsWith('Bearer ') ? auth.slice(7).trim() : String(req.headers['x-admin-token'] || '').trim();
    if (!token || token !== ADMIN_TOKEN) {
        return res.status(401).json({ error: '管理员密码无效' });
    }
    next();
}

/* =========================================================================
   4. 公开页面路由
   ========================================================================= */
app.get('/', (_req, res) => {
    res.sendFile(path.join(PUBLIC_DIR, 'index.html'));
});

app.get('/c/:id', (_req, res) => {
    res.sendFile(path.join(PUBLIC_DIR, 'index.html'));
});

app.get('/admin', (_req, res) => {
    res.sendFile(path.join(PUBLIC_DIR, 'admin.html'));
});

/* =========================================================================
   5. 用户端 API：核验卡密、生成私密贺卡、读取私密贺卡
   ========================================================================= */
app.post('/api/codes/verify', (req, res) => {
    const code = normalizeCode(req.body && req.body.code);
    if (!code) {
        return res.status(400).json({ valid: false, error: '请输入制作码' });
    }
    const row = db.prepare('SELECT * FROM codes WHERE code = ?').get(code);
    if (!row) {
        return res.status(404).json({ valid: false, error: '制作码不存在，请检查是否输入有误' });
    }
    if (row.disabled) {
        return res.status(403).json({ valid: false, error: '该制作码已停用' });
    }
    if (row.used_count >= row.max_uses) {
        return res.status(403).json({ valid: false, error: '该制作码已用完' });
    }
    return res.json({
        valid: true,
        code: row.code,
        tier: row.tier,
        remaining: row.max_uses - row.used_count,
        expireDays: row.expire_days
    });
});

app.post('/api/cards', (req, res) => {
    const body = req.body || {};
    const code = normalizeCode(body.code);
    if (!code) {
        return res.status(400).json({ error: '请输入有效的制作码（卡密）' });
    }

    const codeRow = db.prepare('SELECT * FROM codes WHERE code = ?').get(code);
    if (!codeRow) {
        return res.status(404).json({ error: '制作码不存在，请核对后再试' });
    }
    if (codeRow.disabled) {
        return res.status(403).json({ error: '该制作码已停用' });
    }
    if (codeRow.used_count >= codeRow.max_uses) {
        return res.status(403).json({ error: '该制作码已达到使用次数上限' });
    }

    const tier = 'pro';
    const allowCustomPhotos = true;

    // 生成不重复的随机私密卡片 ID
    let cardId = generateCardId();
    while (db.prepare('SELECT 1 FROM cards WHERE id = ?').get(cardId)) {
        cardId = generateCardId();
    }

    try {
        const title = sanitizeText(body.title || '圣诞快乐', 40) || '圣诞快乐';
        const subtitle = sanitizeText(body.subtitle || '致我最珍贵的朋友 · 愿星河与暖光常伴你', 80);
        const signature = sanitizeText(body.signature || '—— 你的朋友', 36) || '—— 你的朋友';
        const passcode = sanitizeText(body.passcode || '', 16);

        // 处理 3 个礼盒
        const rawGifts = Array.isArray(body.gifts) ? body.gifts.slice(0, 3) : [];
        const gifts = [];
        for (let i = 0; i < 3; i++) {
            const g = rawGifts[i] || {};
            let giftType = ALLOWED_GIFT_TYPES.has(g.giftType) ? g.giftType : 'apple';
            let photoUrl = null;
            if (allowCustomPhotos && g.photoImg) {
                photoUrl = saveDataUrlImage(g.photoImg, cardId, `gift_${i + 1}`);
            }
            gifts.push({
                giftType,
                message: sanitizeText(g.message || '', 120),
                photoUrl
            });
        }

        // 处理 12 张回忆照片
        const rawMemories = Array.isArray(body.memories) ? body.memories.slice(0, 12) : [];
        const memories = [];
        for (let i = 0; i < 12; i++) {
            const m = rawMemories[i] || {};
            let photoUrl = null;
            if (allowCustomPhotos && m.customImg) {
                photoUrl = saveDataUrlImage(m.customImg, cardId, `mem_${i + 1}`);
            }
            memories.push({
                message: sanitizeText(m.message || '', 120),
                photoUrl
            });
        }

        const now = new Date();
        const expiresAt = new Date(now.getTime() + (codeRow.expire_days || 30) * 86400 * 1000);
        const configObj = { title, subtitle, signature, gifts, memories };
        const passcodeHash = hashPasscode(cardId, passcode);

        // 原子扣减卡密并写入贺卡
        db.exec('BEGIN IMMEDIATE');
        try {
            const updateRes = db.prepare(
                'UPDATE codes SET used_count = used_count + 1 WHERE code = ? AND disabled = 0 AND used_count < max_uses'
            ).run(code);
            if (updateRes.changes !== 1) {
                throw new Error('CODE_EXHAUSTED');
            }
            db.prepare(`
                INSERT INTO cards (id, code_used, tier, passcode_hash, config_json, views, expires_at, created_at)
                VALUES (?, ?, ?, ?, ?, 0, ?, ?)
            `).run(cardId, code, tier, passcodeHash, JSON.stringify(configObj), expiresAt.toISOString(), now.toISOString());
            db.exec('COMMIT');
        } catch (txErr) {
            db.exec('ROLLBACK');
            throw txErr;
        }

        const shareUrl = `${getBaseUrl(req)}/c/${cardId}`;
        return res.status(201).json({
            id: cardId,
            shareUrl,
            tier,
            hasPasscode: Boolean(passcodeHash),
            expiresAt: expiresAt.toISOString()
        });
    } catch (err) {
        // 清理已写入的半成品上传目录
        const cardUploadDir = path.join(UPLOADS_DIR, cardId);
        if (fs.existsSync(cardUploadDir)) {
            fs.rmSync(cardUploadDir, { recursive: true, force: true });
        }
        if (err && err.message === 'CODE_EXHAUSTED') {
            return res.status(409).json({ error: '该制作码刚刚已被使用完，请更换新的制作码' });
        }
        console.error('Create card error:', err);
        return res.status(400).json({ error: err.message || '生成贺卡失败，请重试' });
    }
});

app.get('/api/cards/:id', (req, res) => {
    const id = String(req.params.id || '').trim();
    if (!/^[a-z0-9]{6,20}$/.test(id)) {
        return res.status(404).json({ error: '贺卡链接无效' });
    }
    const row = db.prepare('SELECT * FROM cards WHERE id = ?').get(id);
    if (!row) {
        return res.status(404).json({ error: '未找到该贺卡或已被删除' });
    }
    if (new Date(row.expires_at).getTime() < Date.now()) {
        return res.status(410).json({ error: '该圣诞贺卡已过期' });
    }

    const cfg = JSON.parse(row.config_json);

    // 若设置了查看密码，先校验密码再返回完整内容
    if (row.passcode_hash) {
        const provided = String(req.headers['x-card-passcode'] || req.query.passcode || '').trim();
        if (!provided) {
            return res.json({
                id: row.id,
                locked: true,
                tier: row.tier,
                title: cfg.title,
                subtitle: cfg.subtitle
            });
        }
        if (hashPasscode(row.id, provided) !== row.passcode_hash) {
            return res.status(403).json({ locked: true, error: '开启密码不正确，请重新输入' });
        }
    }

    db.prepare('UPDATE cards SET views = views + 1 WHERE id = ?').run(id);

    return res.json({
        id: row.id,
        locked: false,
        tier: row.tier,
        views: row.views + 1,
        expiresAt: row.expires_at,
        config: cfg
    });
});

/* =========================================================================
   6. 管理员 API（批量生成卡密、管理卡密、查看与清理卡片）
   ========================================================================= */
app.get('/api/admin/stats', requireAdmin, (_req, res) => {
    const totalCodes = db.prepare('SELECT COUNT(*) AS c FROM codes').get().c;
    const usedCodes = db.prepare('SELECT COUNT(*) AS c FROM codes WHERE used_count >= max_uses').get().c;
    const totalCards = db.prepare('SELECT COUNT(*) AS c FROM cards').get().c;
    const totalViews = db.prepare('SELECT COALESCE(SUM(views), 0) AS s FROM cards').get().s;
    res.json({ totalCodes, usedCodes, totalCards, totalViews });
});

app.get('/api/admin/codes', requireAdmin, (_req, res) => {
    const rows = db.prepare('SELECT * FROM codes ORDER BY created_at DESC LIMIT 300').all();
    res.json({ codes: rows });
});

app.post('/api/admin/codes/generate', requireAdmin, (req, res) => {
    const body = req.body || {};
    const count = Math.max(1, Math.min(100, Number(body.count) || 10));
    const tier = 'pro';
    const maxUses = Math.max(1, Math.min(50, Number(body.maxUses) || 1));
    const expireDays = Math.max(1, Math.min(3650, Number(body.expireDays) || 30));
    const note = sanitizeText(body.note || '', 80);
    const prefix = body.prefix || 'XMAS';
    const now = new Date().toISOString();

    const insertStmt = db.prepare(`
        INSERT INTO codes (code, tier, max_uses, used_count, expire_days, note, disabled, created_at)
        VALUES (?, ?, ?, 0, ?, ?, 0, ?)
    `);

    const generated = [];
    db.exec('BEGIN IMMEDIATE');
    try {
        for (let i = 0; i < count; i++) {
            let c = generateRedeemCode(prefix);
            while (db.prepare('SELECT 1 FROM codes WHERE code = ?').get(c)) {
                c = generateRedeemCode(prefix);
            }
            insertStmt.run(c, tier, maxUses, expireDays, note, now);
            generated.push(c);
        }
        db.exec('COMMIT');
    } catch (err) {
        db.exec('ROLLBACK');
        return res.status(500).json({ error: '批量生成卡密失败' });
    }

    res.status(201).json({ generated, tier, maxUses, expireDays, note });
});

app.post('/api/admin/codes/:code/toggle', requireAdmin, (req, res) => {
    const code = normalizeCode(req.params.code);
    const row = db.prepare('SELECT disabled FROM codes WHERE code = ?').get(code);
    if (!row) return res.status(404).json({ error: '卡密不存在' });
    const next = row.disabled ? 0 : 1;
    db.prepare('UPDATE codes SET disabled = ? WHERE code = ?').run(next, code);
    res.json({ code, disabled: next });
});

app.get('/api/admin/cards', requireAdmin, (req, res) => {
    const baseUrl = getBaseUrl(req);
    const rows = db.prepare('SELECT id, code_used, tier, passcode_hash, config_json, views, expires_at, created_at FROM cards ORDER BY created_at DESC LIMIT 200').all();
    const cards = rows.map((r) => {
        let title = '';
        let photoCount = 0;
        try {
            const cfg = JSON.parse(r.config_json);
            title = cfg.title || '';
            photoCount = (cfg.memories || []).filter((m) => m.photoUrl).length + (cfg.gifts || []).filter((g) => g.photoUrl).length;
        } catch (e) {}
        return {
            id: r.id,
            shareUrl: `${baseUrl}/c/${r.id}`,
            codeUsed: r.code_used,
            tier: r.tier,
            hasPasscode: Boolean(r.passcode_hash),
            title,
            photoCount,
            views: r.views,
            expiresAt: r.expires_at,
            createdAt: r.created_at
        };
    });
    res.json({ cards });
});

app.delete('/api/admin/cards/:id', requireAdmin, (req, res) => {
    const id = String(req.params.id || '').trim();
    const del = db.prepare('DELETE FROM cards WHERE id = ?').run(id);
    if (del.changes === 0) return res.status(404).json({ error: '卡片不存在' });
    const dir = path.join(UPLOADS_DIR, id);
    if (fs.existsSync(dir)) {
        fs.rmSync(dir, { recursive: true, force: true });
    }
    res.json({ deleted: id });
});

app.get('/healthz', (_req, res) => {
    res.json({ ok: true, time: new Date().toISOString() });
});

app.listen(PORT, '0.0.0.0', () => {
    console.log(`🎄 Christmas Card Commercial Server running at http://0.0.0.0:${PORT}`);
    console.log(`🔑 Admin dashboard: http://localhost:${PORT}/admin`);
    console.log(`💾 SQLite DB: ${dbPath}`);
});
