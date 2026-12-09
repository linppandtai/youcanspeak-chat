# YouCanSpeak · 一个进程就能跑的聊天室

零第三方依赖的轻量聊天室：只用 Python 标准库，一条 `python server.py` 就把服务跑起来，消息、图片、文件都存在本地。前端是单页 HTML，没有构建步骤，改完刷新即可。

![登录页：左边站内公告，中间名称与进房密码，右边共享图集](https://raw.githubusercontent.com/linppandtai/youcanspeak-chat/main/docs/login.png)

![聊天室：左侧共享文件带字母索引，右侧消息流与输入区](https://raw.githubusercontent.com/linppandtai/youcanspeak-chat/main/docs/room.png)

> 截图是跑起来之后的实际界面，房间里的文件、消息是示例数据。左侧公告和右侧图集在 `/admin` 里填，AI 助手要配置 `YCS_AI_ENDPOINT` / `YCS_AI_KEY` 后才会出现入口（见下文）。

## 特性

- **零依赖**：只用到 `http.server` + `sqlite3`，`pip install` 都不用
- **密码进房**：服务端校验密码，通过后下发 HMAC 签名的 HttpOnly Cookie，重启不掉线
- **多房间**：一个密码对应一个房间，数据互相隔离
- **共享文件**：拖拽上传，大文件落盘不进数据库，支持文件夹、搜索、列表/宫格切换
- **图片与语音**：消息里直接发图、发语音，点开大图
- **主题**：浅色 / 深色两套，跟随本地记忆
- **管理后台**：`/admin` 可删消息、管文件、配置登录页公告与图片墙
- **动态细节**：顶栏和登录卡片上有会走路的小人，双击它能在那条线上玩一局跑酷（12 种随机动作）
- **响应式**：手机竖屏、平板、宽屏各有对应布局，无横向滚动

手机端：

<img src="https://raw.githubusercontent.com/linppandtai/youcanspeak-chat/main/docs/mobile.png" width="320" alt="手机布局：文件区在上，消息区和输入区在下">

## 快速开始

要求 Python 3.9 及以上（只用标准库）。

```bash
git clone <this-repo>
cd <this-repo>
python server.py
```

打开 <http://127.0.0.1:3000/>，输入任意名字和密码 **`letmein`** 即可进房。

Windows 也可以直接双击 `start-local.bat`；macOS / Linux 用：

```bash
./start-local.sh
```

管理后台在 <http://127.0.0.1:3000/admin>，账号 `admin`，密码在首次启动时随机生成并写入项目根目录的 `.admin-password`（可以用环境变量覆盖，见下）。

## 配置

所有配置都走环境变量，不配也能跑。

| 变量 | 默认值 | 说明 |
| --- | --- | --- |
| `PORT` | `3000` | 监听端口，绑定 `0.0.0.0` |
| `CHAT_ROOM_PASSWORD` | `letmein` | 单房间的进房密码 |
| `CHAT_ROOM_NAME` | `会话一` | 单房间的显示名 |
| `CHAT_ROOMS` | 空 | 多房间，JSON 数组：`[{"id":"main","name":"会话一","password":"..."}]`，配了它就忽略上面两项 |
| `YCS_ADMIN_NAME` | `admin` | 后台账号 |
| `YCS_ADMIN_PASSWORD` | 自动生成 | 后台密码；不设则首次启动写进 `.admin-password` |
| `CHAT_ROOM_SECRET` | 自动生成 | 会话签名密钥；不设则写进 `.session-secret` |
| `AI_DAILY_LIMIT` | `300` | 每个房间每天 AI 提问上限 |
| `YCS_AI_ENDPOINT` / `YCS_AI_KEY` | 空 | 接入 AI 助手用，见下文；空着就不显示入口 |
| `OPEN_BROWSER` | 空 | 设为 `1` 时启动后自动开浏览器 |

例子：

```bash
CHAT_ROOM_PASSWORD='换个强一点的密码' PORT=8080 python server.py
```

多房间：

```bash
CHAT_ROOMS='[{"id":"design","name":"设计组","password":"a1"},{"id":"dev","name":"开发组","password":"b2"}]' python server.py
```

## AI 助手（可选）

聊天里以 `@AI` 开头提问，助手会带着当前房间的文件清单和最近聊天记录回答。

这一块走外部大模型服务，**默认关闭**：仓库里不含任何真实域名和密钥，未配置时输入框、提示文案和「问 AI」按钮都会自动收起。

要启用：

1. 把对应的浏览器 SDK（`workbuddy-cloud.global.js`）放到 `vendor/` 目录
2. 设置环境变量 `YCS_AI_ENDPOINT` 与 `YCS_AI_KEY`
3. 重启服务

页面里的占位符由服务端在返回 HTML 时替换，所以密钥不会出现在仓库或静态文件里。

## 数据放在哪

| 路径 | 内容 |
| --- | --- |
| `chat.db` | SQLite：消息、文件索引、文件夹、设置 |
| `files_store/` | 上传的原始文件 |
| `login_store/` | 登录页图片墙的图片 |
| `.admin-password` / `.session-secret` | 首次启动生成的密码与密钥 |

以上都已写进 `.gitignore`。备份就是定期拷贝 `chat.db` 加两个目录；迁移整站把这几项一起带走即可。

## 部署建议

- **前面挂一层 HTTPS 反向代理**（Nginx / Caddy），别把明文 HTTP 直接暴露到公网
- 用 `systemd`、`supervisord` 或容器托管，保证进程退出后自动拉起
- 进房密码和后台密码都换成强密码，通过环境变量注入，不要写进代码或提交到仓库
- 只跑单进程：数据在 SQLite 和本地磁盘，多实例需要自己拆存储

## 目录结构

```text
server.py            HTTP 服务、路由、鉴权、SQLite 读写
index.html           聊天页（内联样式与脚本，无构建）
admin.html           管理后台
start-local.bat      Windows 一键启动
start-local.sh       macOS / Linux 一键启动
vendor/              可选：AI 助手的浏览器 SDK（不随仓库分发）
```

## 安全说明

- 仓库里不含数据库、上传文件、登录页图片，也不含任何真实密码、域名或密钥
- 会话 token 用 HMAC-SHA256 签名，带过期时间和随机数，服务端不存会话状态
- 密码比较使用常量时间比较，避免时序侧信道
- 上传文件名会重命名后再落盘，路径拼接处过滤了 `..`
- 这是自托管小工具，没有做多租户、审计日志、细粒度权限；公开部署前请按上面「部署建议」处理

## 许可

MIT，见 [LICENSE](LICENSE)。
