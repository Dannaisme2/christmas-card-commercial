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
const EXPIRE_DAYS = Math.max(1, Math.min(365, Number(process.env.EXPIRE_DAYS || 30)));
const MEDIA_SECRET = process.env.MEDIA_SECRET || crypto.createHash('sha256').update(`media:${ADMIN_TOKEN}`).digest('hex');
const DATA_DIR = path.resolve(__dirname, process.env.DATA_DIR || './data');
const UPLOADS_DIR = path.join(DATA_DIR, 'uploads');
const PUBLIC_DIR = path.join(__dirname, 'public');

fs.mkdirSync(DATA_DIR, { recursive: true });
fs.mkdirSync(UPLOADS_DIR, { recursive: true });

/* =========================================================================
   1. SQLite 初始化（内置 node:sqlite，兼容旧库结构）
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
        expire_days INTEGER NOT NULL DEFAULT 30,
        note TEXT NOT NULL DEFAULT '',
        disabled INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL
    );

    CREATE TABLE IF NOT EXISTS cards (
        id TEXT PRIMARY KEY,
        code_used TEXT NOT NULL DEFAULT 'FREE',
        tier TEXT NOT NULL DEFAULT 'social',
        passcode_hash TEXT NOT NULL DEFAULT '',
        config_json TEXT NOT NULL,
        views INTEGER NOT NULL DEFAULT 0,
        expires_at TEXT NOT NULL,
        created_at TEXT NOT NULL
    );

    CREATE INDEX IF NOT EXISTS idx_cards_created ON cards(created_at DESC);
`);

/* =========================================================================
   2. 工具函数（ID 生成、暗号哈希、签名媒体 Token、防刷限流、文件保存）
   ========================================================================= */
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

function hashPasscode(cardId, passcode) {
    const clean = String(passcode || '').trim();
    if (!clean) return '';
    return crypto.createHash('sha256').update(`${cardId}:${clean}`).digest('hex');
}

function sanitizeText(val, maxLen = 120) {
    return String(val ?? '').trim().slice(0, maxLen);
}

function signToken(purpose, cardId, ttlMs) {
    const exp = Date.now() + ttlMs;
    const payload = `${purpose}:${cardId}:${exp}`;
    const sig = crypto.createHmac('sha256', MEDIA_SECRET).update(payload).digest('hex').slice(0, 32);
    return `${exp}.${sig}`;
}

function verifyToken(purpose, cardId, token) {
    const raw = String(token || '').trim();
    const dot = raw.indexOf('.');
    if (dot <= 0) return false;
    const exp = Number(raw.slice(0, dot));
    const sig = raw.slice(dot + 1);
    if (!Number.isFinite(exp) || exp < Date.now() || !sig) return false;
    const payload = `${purpose}:${cardId}:${exp}`;
    const expected = crypto.createHmac('sha256', MEDIA_SECRET).update(payload).digest('hex').slice(0, 32);
    if (sig.length !== expected.length) return false;
    return crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected));
}

function getClientIp(req) {
    const fwd = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim();
    return fwd || req.ip || req.socket?.remoteAddress || 'unknown';
}

// 暗号防暴力破解：同一 IP 对同一卡片连续输错 5 次，锁定 10 分钟
const failMap = new Map();
const MAX_FAILS = 5;
const LOCK_MS = 10 * 60 * 1000;

function checkPasscodeLock(ip, cardId) {
    const key = `${ip}:${cardId}`;
    const rec = failMap.get(key);
    if (!rec) return { locked: false };
    if (rec.lockedUntil && rec.lockedUntil > Date.now()) {
        const mins = Math.max(1, Math.ceil((rec.lockedUntil - Date.now()) / 60000));
        return { locked: true, remainMin: mins };
    }
    if (rec.lockedUntil && rec.lockedUntil <= Date.now()) {
        failMap.delete(key);
    }
    return { locked: false };
}

function recordPasscodeFail(ip, cardId) {
    const key = `${ip}:${cardId}`;
    const now = Date.now();
    const rec = failMap.get(key) || { count: 0, lockedUntil: 0 };
    rec.count += 1;
    if (rec.count >= MAX_FAILS) {
        rec.lockedUntil = now + LOCK_MS;
        rec.count = 0;
    }
    failMap.set(key, rec);
    return rec;
}

function clearPasscodeFail(ip, cardId) {
    failMap.delete(`${ip}:${cardId}`);
}

// 免费版防刷：同一 IP 每 24 小时最多生成 12 张贺卡
const createRateMap = new Map();
const CREATE_LIMIT_PER_DAY = Number(process.env.CREATE_LIMIT_PER_DAY || 12);
const DAY_MS = 24 * 60 * 60 * 1000;

function checkCreateRate(ip) {
    const now = Date.now();
    const arr = (createRateMap.get(ip) || []).filter((ts) => now - ts < DAY_MS);
    if (arr.length >= CREATE_LIMIT_PER_DAY) {
        createRateMap.set(ip, arr);
        return false;
    }
    arr.push(now);
    createRateMap.set(ip, arr);
    return true;
}

const IMAGE_MIME_TO_EXT = {
    'image/jpeg': 'jpg',
    'image/jpg': 'jpg',
    'image/png': 'png',
    'image/webp': 'webp'
};
const VIDEO_MIME_TO_EXT = {
    'video/mp4': 'mp4',
    'video/webm': 'webm',
    'video/quicktime': 'mov'
};
const EXT_TO_CONTENT_TYPE = {
    jpg: 'image/jpeg',
    jpeg: 'image/jpeg',
    png: 'image/png',
    webp: 'image/webp',
    mp4: 'video/mp4',
    webm: 'video/webm',
    mov: 'video/quicktime'
};
const MAX_IMAGE_BYTES = 1024 * 1024;       // 单张压缩图上限 1MB
const MAX_VIDEO_BYTES = 20 * 1024 * 1024;  // 单个礼盒视频上限 20MB

function saveDataUrlImage(dataUrl, cardId, filenameBase) {
    if (typeof dataUrl !== 'string' || !dataUrl.startsWith('data:image/')) {
        return null;
    }
    const match = /^data:(image\/(?:jpeg|jpg|png|webp));base64,([A-Za-z0-9+/=]+)$/.exec(dataUrl);
    if (!match) {
        throw new Error('图片格式仅支持 JPG / PNG / WebP');
    }
    const ext = IMAGE_MIME_TO_EXT[match[1]];
    const buf = Buffer.from(match[2], 'base64');
    if (buf.length === 0 || buf.length > MAX_IMAGE_BYTES) {
        throw new Error('单张图片体积超出限制（最大 1MB），请重新选择图片');
    }
    const cardUploadDir = path.join(UPLOADS_DIR, cardId);
    fs.mkdirSync(cardUploadDir, { recursive: true });
    const fileName = `${filenameBase}.${ext}`;
    fs.writeFileSync(path.join(cardUploadDir, fileName), buf);
    return fileName;
}

function extractFilename(raw) {
    if (!raw || typeof raw !== 'string') return null;
    const base = path.basename(raw.split('?')[0]);
    return /^[a-z0-9_]+\.(jpg|jpeg|png|webp|mp4|webm|mov)$/i.test(base) ? base : null;
}

function buildProtectedMediaUrl(cardId, fileOrUrl, token) {
    const fn = extractFilename(fileOrUrl);
    if (!fn) return null;
    return `/api/cards/${encodeURIComponent(cardId)}/media/${encodeURIComponent(fn)}?token=${encodeURIComponent(token)}`;
}

function getBaseUrl(req) {
    if (PUBLIC_BASE_URL) return PUBLIC_BASE_URL;
    const proto = (req.headers['x-forwarded-proto'] || req.protocol || 'http').toString().split(',')[0].trim();
    const host = req.headers['x-forwarded-host'] || req.get('host');
    return `${proto}://${host}`;
}

function decodeHeaderPasscode(raw) {
    const s = String(raw || '').trim();
    if (!s) return '';
    try {
        return decodeURIComponent(s).trim();
    } catch {
        return s;
    }
}

/* =========================================================================
   3. Express 应用与中间件（注意：不再公开暴露 /uploads 目录！）
   ========================================================================= */
const app = express();
app.set('trust proxy', 1);
app.use(express.json({ limit: '18mb' }));

// 自托管 MediaPipe 静态目录（可选）
const mediapipeDir = path.join(PUBLIC_DIR, 'mediapipe');
if (fs.existsSync(mediapipeDir)) {
    app.use('/mediapipe', express.static(mediapipeDir, { maxAge: '30d' }));
}

app.use(express.static(PUBLIC_DIR, { index: false }));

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
   5. 用户端 API：免费制作（必填暗号）、上传礼盒视频、两层解锁、签名媒体流
   ========================================================================= */
app.post('/api/cards', (req, res) => {
    const ip = getClientIp(req);
    if (!checkCreateRate(ip)) {
        return res.status(429).json({ error: '今天制作贺卡次数已达上限，请明天再试' });
    }

    const body = req.body || {};
    const passcode = sanitizeText(body.passcode || '', 20);
    if (!passcode) {
        return res.status(400).json({ error: '请设置开启暗号，确保只有收卡人才能打开' });
    }
    const passcodeHint = sanitizeText(body.passcodeHint || '', 40);

    let cardId = generateCardId();
    while (db.prepare('SELECT 1 FROM cards WHERE id = ?').get(cardId)) {
        cardId = generateCardId();
    }

    try {
        const title = sanitizeText(body.title || '圣诞快乐', 40) || '圣诞快乐';
        const subtitle = sanitizeText(body.subtitle || '致我最珍贵的朋友 · 愿星河与暖光常伴你', 80);
        const signature = sanitizeText(body.signature || '—— 你的朋友', 36) || '—— 你的朋友';

        // 处理 3 个礼盒（仅支持 photo / video，且最多 1 个 video）
        const rawGifts = Array.isArray(body.gifts) ? body.gifts.slice(0, 3) : [];
        const gifts = [];
        let videoAssigned = false;
        for (let i = 0; i < 3; i++) {
            const g = rawGifts[i] || {};
            let giftType = (g.giftType === 'video' && !videoAssigned) ? 'video' : 'photo';
            if (giftType === 'video') videoAssigned = true;
            let photoFile = null;
            if (giftType === 'photo' && g.photoImg) {
                photoFile = saveDataUrlImage(g.photoImg, cardId, `gift_${i + 1}`);
            }
            gifts.push({
                giftType,
                message: sanitizeText(g.message || '', 120),
                photoFile,
                videoFile: null
            });
        }

        // 处理 9 张回忆照片
        const rawMemories = Array.isArray(body.memories) ? body.memories.slice(0, 9) : [];
        const memories = [];
        for (let i = 0; i < 9; i++) {
            const m = rawMemories[i] || {};
            let photoFile = null;
            if (m.customImg) {
                photoFile = saveDataUrlImage(m.customImg, cardId, `mem_${i + 1}`);
            }
            memories.push({
                message: sanitizeText(m.message || '', 120),
                photoFile
            });
        }

        const now = new Date();
        const expiresAt = new Date(now.getTime() + EXPIRE_DAYS * DAY_MS);
        const configObj = { title, subtitle, signature, passcodeHint, gifts, memories };
        const passcodeHash = hashPasscode(cardId, passcode);

        db.prepare(`
            INSERT INTO cards (id, code_used, tier, passcode_hash, config_json, views, expires_at, created_at)
            VALUES (?, 'FREE', 'social', ?, ?, 0, ?, ?)
        `).run(cardId, passcodeHash, JSON.stringify(configObj), expiresAt.toISOString(), now.toISOString());

        const shareUrl = `${getBaseUrl(req)}/c/${cardId}`;
        const uploadToken = signToken('upload', cardId, 10 * 60 * 1000);
        return res.status(201).json({
            id: cardId,
            shareUrl,
            uploadToken,
            hasPasscode: true,
            expiresAt: expiresAt.toISOString()
        });
    } catch (err) {
        const cardUploadDir = path.join(UPLOADS_DIR, cardId);
        if (fs.existsSync(cardUploadDir)) {
            fs.rmSync(cardUploadDir, { recursive: true, force: true });
        }
        console.error('Create card error:', err);
        return res.status(400).json({ error: err.message || '生成贺卡失败，请重试' });
    }
});

// 上传礼盒视频（原始二进制流，上限 20MB，校验短时效 uploadToken）
app.put(
    '/api/cards/:id/video',
    express.raw({
        type: '*/*',
        limit: '25mb'
    }),
    (req, res) => {
        const cardId = String(req.params.id || '').trim();
        if (!/^[a-z0-9]{6,20}$/.test(cardId)) {
            return res.status(404).json({ error: '贺卡不存在' });
        }
        const uploadToken = req.headers['x-upload-token'];
        if (!verifyToken('upload', cardId, uploadToken)) {
            return res.status(403).json({ error: '上传凭证已失效，请重新生成贺卡' });
        }
        const row = db.prepare('SELECT config_json FROM cards WHERE id = ?').get(cardId);
        if (!row) return res.status(404).json({ error: '贺卡不存在' });

        const buf = req.body;
        if (!Buffer.isBuffer(buf) || buf.length === 0) {
            return res.status(400).json({ error: '视频文件为空' });
        }
        if (buf.length > MAX_VIDEO_BYTES) {
            return res.status(413).json({ error: '视频体积不能超过 20MB' });
        }

        const ct = String(req.headers['content-type'] || 'video/mp4').split(';')[0].trim().toLowerCase();
        const ext = VIDEO_MIME_TO_EXT[ct] || 'mp4';
        const giftIndex = Math.max(0, Math.min(2, Number(req.query.giftIndex) || 0));

        try {
            const cardUploadDir = path.join(UPLOADS_DIR, cardId);
            fs.mkdirSync(cardUploadDir, { recursive: true });
            const fileName = `gift_video.${ext}`;
            fs.writeFileSync(path.join(cardUploadDir, fileName), buf);

            const cfg = JSON.parse(row.config_json);
            if (Array.isArray(cfg.gifts)) {
                cfg.gifts.forEach((g, i) => {
                    if (i === giftIndex) {
                        g.giftType = 'video';
                        g.videoFile = fileName;
                    } else if (g.giftType === 'video') {
                        g.giftType = 'photo';
                        g.videoFile = null;
                    }
                });
            }
            db.prepare('UPDATE cards SET config_json = ? WHERE id = ?').run(JSON.stringify(cfg), cardId);
            return res.json({ ok: true, giftIndex, fileName });
        } catch (err) {
            console.error('Upload video error:', err);
            return res.status(500).json({ error: '保存视频失败，请重试' });
        }
    }
);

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
    const ip = getClientIp(req);

    // 校验暗号（未输暗号前绝不泄露标题、那句话、照片和视频）
    if (row.passcode_hash) {
        const lockState = checkPasscodeLock(ip, id);
        if (lockState.locked) {
            return res.status(429).json({
                locked: true,
                error: `暗号连续输错次数过多，请 ${lockState.remainMin} 分钟后再试`
            });
        }
        const provided = decodeHeaderPasscode(req.headers['x-card-passcode'] || req.query.passcode || '');
        if (!provided) {
            return res.json({
                id: row.id,
                locked: true,
                passcodeHint: cfg.passcodeHint || ''
            });
        }
        if (hashPasscode(row.id, provided) !== row.passcode_hash) {
            const rec = recordPasscodeFail(ip, id);
            if (rec.lockedUntil && rec.lockedUntil > Date.now()) {
                return res.status(429).json({
                    locked: true,
                    error: '暗号已连续输错 5 次，为保护隐私已锁定 10 分钟'
                });
            }
            const left = MAX_FAILS - rec.count;
            return res.status(403).json({
                locked: true,
                error: `暗号不正确，还可以尝试 ${left} 次`
            });
        }
        clearPasscodeFail(ip, id);
    }

    db.prepare('UPDATE cards SET views = views + 1 WHERE id = ?').run(id);

    // 签发 12 小时有效的受保护媒体访问凭证
    const mediaToken = signToken('media', id, 12 * 60 * 60 * 1000);
    const safeCfg = {
        title: cfg.title,
        subtitle: cfg.subtitle,
        signature: cfg.signature,
        gifts: (cfg.gifts || []).slice(0, 3).map((g) => ({
            giftType: g.giftType === 'video' ? 'video' : 'photo',
            message: g.message || '',
            photoUrl: buildProtectedMediaUrl(id, g.photoFile || g.photoUrl, mediaToken),
            videoUrl: buildProtectedMediaUrl(id, g.videoFile || g.videoUrl, mediaToken)
        })),
        memories: (cfg.memories || []).slice(0, 9).map((m) => ({
            message: m.message || '',
            photoUrl: buildProtectedMediaUrl(id, m.photoFile || m.photoUrl, mediaToken)
        }))
    };

    return res.json({
        id: row.id,
        locked: false,
        views: row.views + 1,
        expiresAt: row.expires_at,
        config: safeCfg
    });
});

// 受保护的媒体文件读取（校验签名 token，支持视频 Range 分段播放）
app.get('/api/cards/:id/media/:filename', (req, res) => {
    const id = String(req.params.id || '').trim();
    const filename = extractFilename(req.params.filename);
    if (!/^[a-z0-9]{6,20}$/.test(id) || !filename) {
        return res.status(404).end();
    }
    const token = req.query.token;
    if (!verifyToken('media', id, token)) {
        return res.status(403).json({ error: '访问凭证无效或已过期，请刷新并重新输入暗号' });
    }
    const filePath = path.join(UPLOADS_DIR, id, filename);
    if (!fs.existsSync(filePath)) {
        return res.status(404).end();
    }

    const ext = path.extname(filename).slice(1).toLowerCase();
    const contentType = EXT_TO_CONTENT_TYPE[ext] || 'application/octet-stream';
    const stat = fs.statSync(filePath);
    const total = stat.size;

    res.setHeader('Content-Type', contentType);
    res.setHeader('Accept-Ranges', 'bytes');
    res.setHeader('Cache-Control', 'private, max-age=3600');

    const range = req.headers.range;
    if (range) {
        const parts = range.replace(/bytes=/, '').split('-');
        const start = Math.max(0, parseInt(parts[0], 10) || 0);
        const end = parts[1] ? Math.min(total - 1, parseInt(parts[1], 10)) : total - 1;
        if (start >= total || start > end) {
            res.status(416).setHeader('Content-Range', `bytes */${total}`);
            return res.end();
        }
        res.status(206);
        res.setHeader('Content-Range', `bytes ${start}-${end}/${total}`);
        res.setHeader('Content-Length', String(end - start + 1));
        if (req.method === 'HEAD') return res.end();
        const stream = fs.createReadStream(filePath, { start, end });
        stream.on('error', () => { if (!res.headersSent) res.status(500).end(); else res.end(); });
        res.on('close', () => stream.destroy());
        stream.pipe(res);
    } else {
        res.setHeader('Content-Length', String(total));
        if (req.method === 'HEAD') return res.end();
        const stream = fs.createReadStream(filePath);
        stream.on('error', () => { if (!res.headersSent) res.status(500).end(); else res.end(); });
        res.on('close', () => stream.destroy());
        stream.pipe(res);
    }
});

/* =========================================================================
   6. 管理员 API（查看统计、管理与删除不合规卡片）
   ========================================================================= */
app.get('/api/admin/stats', requireAdmin, (_req, res) => {
    const totalCodes = db.prepare('SELECT COUNT(*) AS c FROM codes').get().c;
    const usedCodes = db.prepare('SELECT COUNT(*) AS c FROM codes WHERE used_count >= max_uses').get().c;
    const totalCards = db.prepare('SELECT COUNT(*) AS c FROM cards').get().c;
    const totalViews = db.prepare('SELECT COALESCE(SUM(views), 0) AS s FROM cards').get().s;
    res.json({ totalCodes, usedCodes, totalCards, totalViews });
});

app.get('/api/admin/codes', requireAdmin, (_req, res) => {
    res.json({ codes: [] });
});

app.get('/api/admin/cards', requireAdmin, (req, res) => {
    const baseUrl = getBaseUrl(req);
    const rows = db.prepare('SELECT id, code_used, tier, passcode_hash, config_json, views, expires_at, created_at FROM cards ORDER BY created_at DESC LIMIT 200').all();
    const cards = rows.map((r) => {
        let title = '';
        let photoCount = 0;
        let hasVideo = false;
        try {
            const cfg = JSON.parse(r.config_json);
            title = cfg.title || '';
            photoCount = (cfg.memories || []).filter((m) => m.photoFile || m.photoUrl).length
                + (cfg.gifts || []).filter((g) => g.photoFile || g.photoUrl).length;
            hasVideo = (cfg.gifts || []).some((g) => Boolean(g.videoFile || g.videoUrl));
        } catch (e) {}
        return {
            id: r.id,
            shareUrl: `${baseUrl}/c/${r.id}`,
            codeUsed: r.code_used,
            tier: r.tier,
            hasPasscode: Boolean(r.passcode_hash),
            hasVideo,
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
    res.json({ ok: true, mode: 'social-free', time: new Date().toISOString() });
});

app.listen(PORT, '0.0.0.0', () => {
    console.log(`🎄 Christmas Card Social Server running at http://0.0.0.0:${PORT}`);
    console.log(`🔑 Admin dashboard: http://localhost:${PORT}/admin`);
    console.log(`💾 SQLite DB: ${dbPath}`);
});
