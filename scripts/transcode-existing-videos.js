'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { execFileSync } = require('node:child_process');
const { DatabaseSync } = require('node:sqlite');

const ROOT = path.resolve(__dirname, '..');
const DATA_DIR = path.resolve(ROOT, process.env.DATA_DIR || './data');
const UPLOADS_DIR = path.join(DATA_DIR, 'uploads');
const dbPath = path.join(DATA_DIR, 'cards.db');

if (!fs.existsSync(dbPath)) {
    console.log('No cards.db found at', dbPath);
    process.exit(0);
}

const db = new DatabaseSync(dbPath);
const rows = db.prepare('SELECT id, config_json FROM cards').all();

let converted = 0;
for (const row of rows) {
    const dir = path.join(UPLOADS_DIR, row.id);
    if (!fs.existsSync(dir)) continue;
    const files = fs.readdirSync(dir).filter((f) => /^gift_video\.(mp4|mov|webm)$/i.test(f));
    if (files.length === 0) continue;

    const srcFile = files[0];
    const srcPath = path.join(dir, srcFile);
    const tmpPath = path.join(dir, 'gift_video_fast.mp4');
    const finalPath = path.join(dir, 'gift_video.mp4');
    const beforeSize = fs.statSync(srcPath).size;

    console.log(`[${row.id}] Transcoding ${srcFile} (${(beforeSize / 1048576).toFixed(1)} MB)...`);
    try {
        execFileSync('ffmpeg', [
            '-y',
            '-i', srcPath,
            '-t', '30',
            '-vf', "scale='min(720,iw)':'min(1280,ih)':force_original_aspect_ratio=decrease,scale=trunc(iw/2)*2:trunc(ih/2)*2",
            '-c:v', 'libx264',
            '-preset', 'veryfast',
            '-crf', '28',
            '-pix_fmt', 'yuv420p',
            '-profile:v', 'main',
            '-level', '3.1',
            '-movflags', '+faststart',
            '-c:a', 'aac',
            '-b:a', '96k',
            '-ac', '2',
            tmpPath
        ], { stdio: 'ignore', timeout: 120000 });

        if (srcPath !== finalPath) {
            fs.rmSync(srcPath, { force: true });
        }
        fs.renameSync(tmpPath, finalPath);
        const afterSize = fs.statSync(finalPath).size;
        console.log(`  -> OK: gift_video.mp4 (${(afterSize / 1048576).toFixed(1)} MB)`);

        const cfg = JSON.parse(row.config_json);
        let changed = false;
        if (Array.isArray(cfg.gifts)) {
            cfg.gifts.forEach((g) => {
                if (g.giftType === 'video' && g.videoFile && g.videoFile !== 'gift_video.mp4') {
                    g.videoFile = 'gift_video.mp4';
                    changed = true;
                }
            });
        }
        if (changed) {
            db.prepare('UPDATE cards SET config_json = ? WHERE id = ?').run(JSON.stringify(cfg), row.id);
        }
        converted++;
    } catch (err) {
        fs.rmSync(tmpPath, { force: true });
        console.error(`  -> Failed for ${row.id}:`, err.message);
    }
}

console.log(`Done! Converted ${converted} video(s).`);
