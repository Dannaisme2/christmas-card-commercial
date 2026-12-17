# 星河圣诞粒子贺卡 · 商业变现部署版（轻量服务器 Node.js + SQLite）

支持 **免费试玩定制 → 卡密核销生成独立私密短链（`/c/:id`）→ 可选开启密码 → 基础版裂变引流 / 尊享版去水印 + 15 张自定义合照**，适用于腾讯云/阿里云轻量应用服务器一键部署。

## 核心页面
- `/`：贺卡首页（所有人免费试玩 + 定制预览 + 输入卡密生成专属私密链接）
- `/c/<卡片ID>`：发给朋友的独立私密贺卡页（每条链接完全隔离，朋友可点「制作同款」再生成自己的新链接）
- `/admin`：管理员后台（批量生成卡密、导出复制到闲鱼/淘宝/小红书自动发货、查看访问量、停用卡密、删除过期卡片）

## 快速部署到腾讯云 / 阿里云轻量服务器（Ubuntu 22/24）

### 1. 安装 Node.js 22 与 PM2
```bash
curl -fsSL https://deb.nodesource.com/setup_22.x | sudo -E bash -
sudo apt-get install -y nodejs
sudo npm install -g pm2
```

### 2. 上传代码并配置 `.env`
```bash
cd christmas-card-commercial
npm install --omit=dev
cp .env.example .env
# 编辑 .env，务必修改 ADMIN_TOKEN（后台密码）和 PUBLIC_BASE_URL（你的 HTTPS 域名）
nano .env
```

### 3. （强烈推荐）一键自托管 MediaPipe 手势模型
让国内手机买家 1~2 秒秒开手势控制，不依赖外网 CDN：
```bash
chmod +x scripts/download-mediapipe.sh
./scripts/download-mediapipe.sh
```

### 4. 启动服务（PM2 守护进程）
```bash
pm2 start server.js --name christmas-card
pm2 save
pm2 startup
```

### 5. 配置 Nginx + HTTPS（手机调用摄像头必须 HTTPS）
```nginx
server {
    listen 80;
    server_name card.yourdomain.com;
    return 301 https://$host$request_uri;
}

server {
    listen 443 ssl http2;
    server_name card.yourdomain.com;

    ssl_certificate     /etc/letsencrypt/live/card.yourdomain.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/card.yourdomain.com/privkey.pem;

    client_max_body_size 20M;

    location / {
        proxy_pass http://127.0.0.1:3000;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
```
可以用 `sudo apt install certbot python3-certbot-nginx && sudo certbot --nginx -d card.yourdomain.com` 一键申请免费 SSL 证书。
