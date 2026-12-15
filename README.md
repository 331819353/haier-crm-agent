# 海尔政企 CRM 战略商机智能分析飞书机器人（DeerFlow + MCP）

基于 **ByteDance DeerFlow (v2.3)** 与 **飞书官方 `lark-oapi` 长连接** 构建的政企战略客户商机研判智能体平台，原生集成海尔 AI 大模型网关（**`https://modelapi.haier.net/model/v1` · `DeepSeek-V4-Flash`**）、海尔集团统一身份认证（**IAMA: `https://iama.haier.net`**）、海尔政企 CRM **`strategic-opportunity-analysis` (v1.3.0)** 技能包与唯一内部事实源 **Opportunity MCP**（`https://pregecrm.haier.net/crm-mcp-server/mcp`）。

- 📘 **飞书机器人零基础创建与权限申请全流程说明书**：[docs/feishu-bot-setup-guide.md](docs/feishu-bot-setup-guide.md)（含完整操作顺序、一键批量导入权限 JSON 与常见报错排障）
- 🏗️ **详细系统架构与安全合规设计文档**：[docs/architecture.md](docs/architecture.md)

---

## 一、核心特性与安全合规机制

1. **海尔 IAMA 统一身份认证 + 群聊「仅本人可见」专属认证与零持久化个人凭证**
   - **原生对接海尔集团统一身份认证（`https://iama.haier.net`）**：支持通过 `HAIER_IAM_HOST`、`HAIER_IAM_CLIENT_ID`、`HAIER_IAM_CLIENT_SECRET` 一键启用企业单点登录（`HAIER_AUTH_MODE=sso`）。用户点击飞书卡片中的 **`[🔐 点击进行海尔认证]`** 按钮后，通过 5 分钟有效、单次销毁的内存 HMAC 签名票据（`/api/haier-auth/login?ticket=...`）跳转至海尔 IAMA 登录页（`/#/login`），授权回调 `/api/haier-auth/callback` 自动调用 `/api/oauth/token/code` 换取该员工个人 `access_token` 存入进程内存，并自动唤醒续跑其刚才挂起的商机查询。
   - **零落盘内存保险箱与全量密钥脱敏**：每位飞书用户的海尔单点登录 `Bearer <token>` 仅封装在不可序列化的 [`SecretToken`](deer-flow/backend/app/haier_crm/secret.py) 中，存放于进程运行内存 [`InMemoryTokenVault`](deer-flow/backend/app/haier_crm/vault.py)（自动绑定 JWT `exp` 与最大存活上限，支持 `/logout` 瞬时物理擦除及 HTTP `401` 自动吊销重认证），**严禁且绝不写入**任何配置文件、磁盘、数据库、LangGraph Checkpoint、日志堆栈或大模型上下文；全局日志过滤器同时自动脱敏个人 Bearer/JWT 凭证、运行期 `HAIER_IAM_CLIENT_SECRET` 以及模型网关密钥 `AI_API_KEY`。
   - **群聊 100% 个人隐私保护（仅本人可见）**：
     - **群内临时专属卡片（首选）**：通过飞书 `/open-apis/ephemeral/v1/send` 在群聊内直接向触发者 `open_id` 推送**「仅对你可见」**认证卡片（内含 **`[🔐 点击进行海尔认证]`** 单点登录跳转按钮与加密掩码密码输入框双通道），群内其他成员完全不可见；提交或完成单点登录后立即调用 `/open-apis/ephemeral/v1/delete` 销毁群内临时卡片。
     - **群聊按钮私密唤起（`open_haier_auth`）**：支持 **`[🔐 点击进行海尔认证（仅本人可见）]`** 交互按钮（在话题群不支持临时卡片时自动启用，亦可随时点击）：群内任意成员点击后，系统读取点击者本人的 `operator.open_id`，返回仅点击者可见的提示（`已为您开启专属认证卡片，仅您本人可见`），并仅向该点击者推送专属认证卡（优先群内临时卡，不支持时自动私信发至该成员 1 对 1 单聊），凭证严格写入该点击者自己的内存槽位并自动恢复其待办分析。
   - **聊天框明文防呆拦截（`PlaintextTokenGuard`）**：若用户误在单聊或群聊输入框直接粘贴明文 JWT 或 `Bearer` 凭证，接入层在写日志与入队前立即丢弃并提示撤回消息，同时弹出安全认证卡片。

2. **纯「一话题一会话」多人协同模型 + 按发言人严格凭证隔离**
   - **一话题一会话（创建话题即开启新会话）**：每一个飞书话题唯一对应一个独立的商机分析会话（DeerFlow `thread_id`）。无论是在飞书话题群直接创建新话题并 `@机器人`，还是发送新的顶层消息由机器人自动开启独立话题（`reply_in_thread=True`），系统都会自动分配全新会话上下文，不同商机之间天然物理隔离、绝不串台。
   - **人人可建话题、同话题 `@机器人` 同会话多轮追问**：任何用户均可随时创建新话题（群聊 `@机器人` 开启）发起新的战略商机研判；在**同一个话题内继续 `@机器人` 提问**，即严格归入**同一个商机分析会话**进行上下文连续追问（支持决策领导、销售负责人与客户经理多人协同研讨）。
   - **禁用指令新建会话（防误重置）**：系统不再支持 `/new`（或 `新建会话`、`/reset`）指令及新建会话按钮；若用户输入旧版新建指令，机器人不会重置当前话题上下文，而是引导用户直接**创建新话题**发起新会话，彻底杜绝多人协同场景下误清空他人会话记录。
   - **共享话题上下文、隔离个人凭证（仅本人可见）**：同一话题下多用户共享商机研讨上下文，但每次调用 `opportunity` MCP 均严格按**当前发言人** `sender_open_id` 取用其本人内存凭证，认证过程与 Token 100% 仅本人可见、绝不跨用户共用。

3. **中国大陆境内权威公开情报直连检索 + 四重本地上传文件物理屏蔽**
   - **100% 中国大陆境内公开信源（零海外网站依赖）**：[`cn_web_tools.py`](deer-flow/backend/app/haier_crm/cn_web_tools.py) 默认直连中国大陆网络（`trust_env=False`），并发聚合国内搜索引擎（360搜索、必应中国国内版、百度搜索及可选博查国内搜索），硬性拦截海外网站及非大陆顶级域名，对政府官网 `.gov.cn`、中国政府采购网、中国招标投标公共服务平台、巨潮资讯网、新华网、人民网等权威渠道优先排序并自动标注中文渠道名与高/中可信度；正文提取器原生支持 `UTF-8` 与 `GB18030`/`GBK`/`GB2312` 智能解码与每一跳防 SSRF 校验。
   - **四重本地上传文件屏蔽（`SKILL.md` 数据规则第 5 条）**：飞书接入层直接拦截 `file` / `image` / `media` / `audio` / `sticker` / `folder` 消息（绝不下载落盘）并剥离富文本内嵌附件；DeerFlow 运行时通过 [`HaierComplianceMiddleware`](deer-flow/backend/app/haier_crm/compliance_middleware.py) 与安全护栏禁用 `list_uploaded_files` / `view_image` 并封锁 `/mnt/user-data/uploads`，确保研判依据仅来自 **政企CRM-MCP 内部台账** 与 **中国大陆五维公开权威情报**。

4. **飞书 Card 2.0 原生可视化报告引擎 + 业务友好型实时核验进度看板 + 全流程稳定收敛保障**
   - **飞书 Card Schema 2.0 原生可视化渲染（彻底告别裸露 Markdown 源码）**：内置 GFM Markdown -> 飞书 Card 2.0 可视化编译器（`compile_markdown_to_feishu_v2_elements`），自动将报告中的 GFM 表格（`|...|`）编译为飞书原生表头加粗灰底 `table` 数据表组件，将 `> **口径说明：**` 数据溯源块、高危预警块与引用段落编译为原生灰/红/蓝分色带边框 `interactive_container` 高亮标注面板，将章节分隔与多级标题转换为原生 `hr` 分割线与结构化标题，并在卡片头部自动提取展示商机定级与风险彩色标签（`text_tag_list`）（内置单卡表格数量上限自动降级、元素级原子分页与 `230099` 安全回退，确保流式与终版报告在桌面端与移动端 100% 精美可视呈现）。
   - **100% 真实事件驱动的业务可读核验进度流（零假心跳、可切换技术排障视图）**：通过按 `thread_id` 严格隔离的 [`ThreadExecutionLogBus`](deer-flow/backend/app/haier_crm/live_log.py) 与业务语义聚合器 [`BusinessProgressTracker`](deer-flow/backend/app/haier_crm/business_log.py)，将底层 CRM-MCP 查询、五维公开情报检索与权威网页精读实时转化为业务人员一眼能懂的核验步骤（如调取商机条数、五维情报分类、中国政府采购网/巨潮资讯网等权威渠道名与原文标题），并在终版报告底部自动生成「本次研判数据核验摘要」（亦支持配置 `HAIER_LIVE_LOG_STYLE=technical` 切换技术终端日志排障）。
   - **标准四模块、强制「口径说明」与全流程必达收敛 + 六层自动上下文压缩自愈**：内置技能规范零读盘预注入、`recursion_limit: 600`、单轮工具预算硬收敛锁（`tools=[]`）与空响应自愈机制，并集成 **政企CRM-MCP超大台账全量无损统计聚合 + 中文/JSON精准Token计量 + 四级渐进式请求自动压缩 + 模型网关真实窗口动态自学习与 3 轮应急压缩重试**（[`context_guard.py`](deer-flow/backend/app/haier_crm/context_guard.py)），彻底杜绝单轮重度检索与多轮话题追问下的大模型上下文超限报错，确保复杂战略客户研判 100% 稳定一次性完整产出「1. 战略客户基本面画像 -> 2. 海尔联动分析 -> 3. 综合风险评估 -> 4. 综合定级与决策建议」四大模块及每模块下方的 `> **口径说明：**`（高危信号自动触发红色警示卡片头与置顶高亮预警；超长报告按元素边界安全分片）。

---

## 二、目录结构

```text
haier-crm-agent/
├── .gitignore                                    # 忽略 .env 本地密钥文件与运行期缓存目录
├── .env.example                                  # 环境变量脱敏配置模板（仅含占位符，零真实密钥）
├── start.sh                                      # 一键启动脚本（配置 PYTHONPATH 并以单进程启动网关）
├── README.md                                     # 项目说明与部署运维指南
├── docs/
│   ├── feishu-bot-setup-guide.md                 # 飞书机器人零基础创建、权限一键导入与长连接配置说明书
│   └── architecture.md                           # 系统架构与安全合规详细设计文档
├── skills/
│   └── strategic-opportunity-analysis/           # 海尔政企 CRM 战略商机分析原始技能包 (v1.3.0)
└── deer-flow/                                    # DeerFlow v2.3 智能体运行底座
    ├── config.yaml                               # 海尔 DeepSeek-V4-Flash 模型、MCP 工具、护栏与飞书通道配置
    ├── extensions_config.json                    # 合规中间件、MCP 鉴权拦截器与公共技能启用配置
    ├── skills/public/
    │   └── strategic-opportunity-analysis/       # 已挂载的全局公共技能（支持五维检索参考词库读取）
    └── backend/
        ├── app/haier_crm/                        # 零持久化内存金库、海尔 IAMA 认证路由、MCP 桥接与合规包
        │   ├── __init__.py
        │   ├── secret.py                         # SecretToken 不可序列化封装 + 明文检测 + 凭证/应用/模型密钥日志脱敏
        │   ├── vault.py                          # InMemoryTokenVault + PendingQueryStore + 发言人上下文解析
        │   ├── provider.py                       # 双模凭证提供器（原生支持海尔 IAMA 单点登录与飞书密码卡）
        │   ├── auth_router.py                    # 短期内存签名票据与 /api/haier-auth/login & callback 路由
        │   ├── live_log.py                       # 按 thread_id 隔离的进程内实时真实运行日志发布/订阅总线
        │   ├── cn_web_tools.py                   # 中国大陆境内公开情报直连检索与 GB18030 自适应网页提取工具
        │   ├── mcp_bridge.py                     # 按发言人实时鉴权的 Streamable-HTTP MCP 工具与拦截器
        │   ├── compliance_middleware.py          # 本地上传文件物理封锁与报告口径合规中间件
        │   └── llm.py                            # 海尔 AI 模型网关（AI_BASE_URL / AI_API_KEY / AI_BUSINESS_MODEL）封装
        ├── app/channels/                         # 飞书长连接通道、仅本人可见认证卡片与「一话题一会话」路由
        └── tests/haier_crm/                      # 安全红线、并发隔离、IAMA 认证路由与飞书交互自动化测试套件
```

---

## 三、飞书开放平台、海尔 AI 模型网关与海尔 IAMA 配置说明

1. **飞书自建应用与最小权限集配置（免公网固定地址接收飞书消息）**：
   - 👉 **完整手把手申请指南（含飞书后台一键批量导入权限 JSON）请直接查阅**：[docs/feishu-bot-setup-guide.md](docs/feishu-bot-setup-guide.md)。
   - 登录 [飞书开放平台](https://open.feishu.cn/app) 创建企业自建应用，添加 **机器人** 应用能力，并将「凭证与基础信息」中的 `App ID` 与 `App Secret` 填入本地 `.env`。
   - 在 **权限管理** 中开通以下经源码审计的 **6 项最小应用身份权限（Tenant Scopes）**（无全量群聊监听权限、无任何文件下载权限以落实最小权限与本地文件屏蔽红线）：
     - `im:message`（获取与发送单聊、群组消息）
     - `im:message:send_as_bot`（以应用的身份发消息，含群内“仅对你可见”临时认证卡片发送与销毁）
     - `im:message:update`（更新应用发送的消息卡片，用于流式进度卡片与私聊认证卡原地脱敏替换）
     - `im:message.p2p_msg:readonly`（接收用户发给机器人的单聊消息）
     - `im:message.group_at_msg:readonly`（接收群聊与群话题中 `@机器人` 的消息事件）
     - `im:message.reactions:write_only`（创建与删除消息表情回复，用于收到提问 `OK` 与完成研判 `DONE` 状态反馈）
   - **关键先后顺序**：先在本地执行 `./start.sh` 建立长连接在线心跳后，再回到飞书后台 **事件与回调** 将订阅方式均设为 **使用长连接接收事件/回调**，添加事件 `im.message.receive_v1`（接收消息 v2.0）与回调 `card.action.trigger`（卡片回传交互），最后创建版本并发布生效。
2. **海尔 AI 大模型网关配置**：
   - 在 `.env` 中配置 `AI_BASE_URL=https://modelapi.haier.net/model/v1`、`AI_BUSINESS_MODEL=DeepSeek-V4-Flash` 与 `AI_API_KEY=<YOUR_AI_API_KEY>`（同时向下兼容 `LLM_*` 与 `OPENAI_*` 变量）。
3. **海尔集团统一身份认证（IAMA）与部署服务器 IP 自适应配置**：
   - 在 `.env` 中配置 `HAIER_IAM_HOST=https://iama.haier.net`、`HAIER_IAM_CLIENT_ID=<YOUR_HAIER_IAM_CLIENT_ID>` 与 `HAIER_IAM_CLIENT_SECRET=<YOUR_HAIER_IAM_CLIENT_SECRET>`（请勿提交至版本库）。
   - `GATEWAY_HOST` 默认监听 `0.0.0.0`，`HAIER_AUTH_PUBLIC_BASE_URL` 默认设为 `auto`：服务启动时自动探测部署服务器真实网卡 IP（自动过滤 `127.0.0.1` 回环地址与代理虚拟网卡，并对历史 `.env` 中残留的 `http://127.0.0.1:8001` 自动升级为真实部署 IP）；若使用域名反向代理或多网卡指定 IP，亦可设置 `HAIER_AUTH_PUBLIC_BASE_URL=https://你的域名` 或 `HAIER_SERVER_IP=<服务器IP>`，并在海尔 IAMA 应用后台登记对应的回调白名单 `http(s)://<部署服务IP或域名>/api/haier-auth/callback`。

---

## 四、快速启动与交互说明

### 1. 配置环境变量

```bash
# 进入项目根目录
cp .env.example .env
chmod 600 .env
# 编辑 .env 填入 FEISHU_APP_ID、FEISHU_APP_SECRET、AI_API_KEY 以及 HAIER_IAM_CLIENT_ID / HAIER_IAM_CLIENT_SECRET
```

### 2. 一键启动、状态检查与停止服务

```bash
./start.sh
# 开发热重载模式：
# ./start.sh --dev
# 查看本机是否有正在运行的实例：
# ./start.sh --status
# 停止本机所有网关与飞书长连接进程：
# ./start.sh --stop
```

> **说明**：`start.sh` 固定使用 `--workers 1` 单进程异步协程并发模式启动，确保飞书卡片交互回调、`/api/haier-auth/*` 海尔 IAMA 回调与 MCP 工具调用共享同一进程内存内的零落盘 `InMemoryTokenVault`。
>
> ⚠️ **关键部署提示（严禁同一 `FEISHU_APP_ID` 多机同时在线）**：飞书 WebSocket 长连接集群（`wss://msg-frontier.feishu.cn`）会对共用同一个 `FEISHU_APP_ID` 的所有在线客户端实例执行**随机/轮询负载均衡分流**。若远程服务器与本地开发机使用同一 `FEISHU_APP_ID` 同时运行 `./start.sh`，约一半飞书消息与卡片点击会被分发至本地开发机（导致弹出的认证链接指向本地局域网 IP 而使远程用户跳转失败）。**远程部署运行时，请务必在本地开发机执行 `./start.sh --stop` 关闭本地实例（或为本地联调单独创建测试飞书应用 `FEISHU_APP_ID`），并在远程服务器 `.env` 中显式配置 `HAIER_AUTH_PUBLIC_BASE_URL=http(s)://<远程域名或服务器可达IP:端口>`。**

### 3. 飞书交互指令与按钮一览

| 指令 / 交互按钮 | 功能说明 |
| :--- | :--- |
| **创建新话题**（或发送新的顶层消息，群聊需 `@机器人`） | **每一个话题即为一个全新商机分析会话**；任意用户均可创建话题开启新商机研判（已不再支持通过 `/new` 等指令新建会话） |
| **在同一话题内 `@机器人` 继续追问**（单聊话题内直接回复） | 在同一话题下 `@机器人` 即属于在**同一个会话**中进行多轮追问，支持多用户围绕同一商机协同研讨；对话上下文在话题内共享，而海尔 CRM 凭证严格按当前发言人隔离（IAM 凭证默认保存 20 小时） |
| 点击专属认证卡中的 **`[🔐 点击进行海尔认证]`** | 按点击者本人 `open_id` 跳转海尔 IAMA 单点登录授权（有效期 20 小时），群内其他成员不可见 |
| `/auth`（或 `绑定凭证`、`更新Token`） | 主动唤起仅本人可见的海尔政企 CRM 安全认证卡片 |
| `/logout`（或 `退出登录`、`注销凭证`） | 立即从进程内存中物理擦除当前用户的海尔单点登录凭证 |
| `/status`（或 `状态`） | 查看当前账号内存态认证状态与剩余有效分钟数（绝不回显凭证） |
| `/compact`（或 `压缩上下文`、`压缩会话`） | 主动将当前话题早期历史对话归档压缩为结构化摘要（系统运行时亦已全程开启全自动四级上下文压缩与超限自愈） |
| `/help`（或 `帮助`） | 查看「一话题一会话」战略商机分析操作指南与数据合规规则 |

---

## 五、运行自动化安全与集成测试

```bash
cd deer-flow/backend
uv run pytest tests/haier_crm -v
```
