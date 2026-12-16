# 海尔政企 CRM 战略商机智能分析飞书机器人（DeerFlow + MCP）

基于 **ByteDance DeerFlow (v2.3)** 与 **飞书官方 `lark-oapi` 长连接** 构建的政企战略客户商机研判智能体平台，原生集成海尔 AI 大模型网关（**`https://modelapi.haier.net/model/v1` · `DeepSeek-V4-Flash`**）、海尔集团统一身份认证（**IAMA: `https://iama.haier.net`**）、海尔政企 CRM [`strategic-opportunity-analysis`](deer-flow/skills/public/strategic-opportunity-analysis/SKILL.md) 技能包与唯一内部事实源 **Opportunity MCP**（`https://pregecrm.haier.net/crm-mcp-server/mcp`）。

- 📘 **飞书机器人零基础创建与权限申请全流程说明书**：[docs/feishu-bot-setup-guide.md](docs/feishu-bot-setup-guide.md)（含完整操作顺序、一键批量导入权限 JSON 与常见报错排障）
- 🏗️ **详细系统架构与安全合规设计文档**：[docs/architecture.md](docs/architecture.md)
- **飞书咨询监控**　[打开本机监控页](http://127.0.0.1:8001/api/feishu-monitor) · [管理员设置、统计口径与数据范围](deer-flow/backend/docs/IM_CHANNEL_CONNECTIONS.md#飞书咨询监控)

---

## 一、核心特性与安全合规机制

1. **海尔 IAMA 单点登录与原会话提醒**
   - 飞书机器人的 `FEISHU_APP_ID`、`FEISHU_APP_SECRET` 和 `FEISHU_DOMAIN` 由项目根目录 `.env` 提供。员工点击「海尔认证」后通过海尔 IAMA 登录，网关用一次性授权码换票。聊天、卡片、网页和回调均不接受手动提供的 Token。
   - 每次提问、追问、澄清和请求 CRM 前均校验当前发言人的登录状态。有效期取 JWT `exp`、IAMA 返回的有效期和本地时限中的最早值。网关每秒检查到期状态，收到 HTTP 401 或明确的 MCP 登录失效响应也会触发登录卡。主动注销和权限不足（403）不会触发。
   - 普通群内仅提问人可见临时卡。话题群或临时卡不可用时，机器人在原问题下回复「继续处理」，仅提问人点击后可见海尔认证链接。群内请求不会跳转机器人私聊。单聊请求直接回复原消息。
   - 登录链接有效 5 分钟，挂起的问题在内存保留 10 分钟。认证成功后继续原问题。空闲到期时沿最近会话发卡，不重跑已完成的问题。个人凭证只驻留进程内存，按飞书 `open_id` 隔离。
   - **聊天框明文防呆拦截（`PlaintextTokenGuard`）**：若用户误在单聊或群聊输入框直接粘贴明文 JWT 或 `Bearer` 凭证，接入层在写日志与入队前立即丢弃并提示撤回消息，同时弹出安全认证卡片。

2. **群组共享会话记忆 + 新会话跨会话主体物理隔离 + 意图模糊主动澄清（候选选项 + 自定义输入）**
   - **群内 `@` 询问直答（不再采用飞书子话题）**：机器人统一直接在群聊窗口内回复（`reply_in_thread=False`），不再拆分独立飞书话题。同一个群组（`chat_id`）维护一个当前活跃的探讨会话（DeerFlow `thread_id`）：当群组中有 `@机器人` 询问时，机器人自动结合当前询问与该群组的历史会话记忆连续作答。
   - **底部「开启新的探讨」一键开启新会话与零跨会话主体串味**：每次返回消息卡片底部均附带 **`[开启新的探讨]`** 按钮（亦支持发送 `@机器人 /new` 或 `@机器人 开启新的探讨` 指令），点击即可一键隔离重置当前群组的历史记忆、开启全新的探讨会话；系统默认关闭跨会话全局记忆（`memory.enabled: false`、`injection_enabled: false`）并在请求边界物理剥离跨会话 `<memory>` 残留，彻底杜绝上一会话问过的客户主体（如“山东高速”）污染新会话。
   - **意图模糊或缺少主体时主动发起 Card 2.0 交互澄清（提供选项 + 自定义输入）**：当单一客户研判缺少明确主体或命中多个无法区分的法人时，智能体主动调用 `ask_clarification` 推送飞书 Card Schema 2.0 澄清卡片，同时提供**候选选项一键点选按钮**与**自定义文本输入框**（亦支持直接在会话中文字回复并自动收起旧澄清卡）。
   - **共享会话记忆、隔离个人凭证（仅本人可见）**：同一群组内多用户连续 `@机器人` 提问共享当前探讨会话上下文记忆，但每次调用 `opportunity` MCP 均严格按**当前发言人** `sender_open_id` 取用其本人内存凭证，认证过程与 Token 100% 仅本人可见、绝不跨用户共用。

3. **中国大陆境内权威公开情报直连检索 + 四重本地上传文件物理屏蔽**
   - **100% 中国大陆境内公开信源（零海外网站依赖）**：[`cn_web_tools.py`](deer-flow/backend/app/haier_crm/cn_web_tools.py) 默认直连中国大陆网络（`trust_env=False`），并发聚合国内搜索引擎（360搜索、必应中国国内版、百度搜索及可选博查国内搜索），硬性拦截海外网站及非大陆顶级域名，对政府官网 `.gov.cn`、中国政府采购网、中国招标投标公共服务平台、巨潮资讯网、新华网、人民网等权威渠道优先排序并自动标注中文渠道名与高/中可信度；正文提取器原生支持 `UTF-8` 与 `GB18030`/`GBK`/`GB2312` 智能解码与每一跳防 SSRF 校验。
   - **按问题查询 CRM**。问客户类型、签约状态、合作情况或商机总数时，使用 `query_strategic_customer_details`。按阶段、金额、产业或发布日期查明细与汇总时，使用 `query_opportunity_details`。按条件列名单可直接提问，例如“科技通讯行业中，哪些战略客户有至少 5 个跟进中商机？”完整参数见 [MCP 查询参考](deer-flow/skills/public/strategic-opportunity-analysis/references/opportunity-mcp.md)。
   - **四重本地上传文件屏蔽（`SKILL.md` 数据规则第 5 条）**：飞书接入层直接拦截 `file` / `image` / `media` / `audio` / `sticker` / `folder` 消息（绝不下载落盘）并剥离富文本内嵌附件；DeerFlow 运行时通过 [`HaierComplianceMiddleware`](deer-flow/backend/app/haier_crm/compliance_middleware.py) 与安全护栏禁用 `list_uploaded_files` / `view_image` 并封锁 `/mnt/user-data/uploads`，确保研判依据仅来自 **政企CRM-MCP 内部台账** 与 **中国大陆五维公开权威情报**。

4. **飞书 Card 2.0 原生可视化报告引擎 + 业务友好型实时核验进度看板 + 全流程稳定收敛保障**
   - **飞书 Card Schema 2.0 原生可视化渲染（彻底告别裸露 Markdown 源码）**：内置 GFM Markdown -> 飞书 Card 2.0 可视化编译器（`compile_markdown_to_feishu_v2_elements`），自动将报告中的 GFM 表格（`|...|`）编译为飞书原生表头加粗灰底 `table` 数据表组件，将 `> **口径说明：**` 数据溯源块、高危预警块与引用段落编译为原生灰/红/蓝分色带边框 `interactive_container` 高亮标注面板，将章节分隔与多级标题转换为原生 `hr` 分割线与结构化标题，并在卡片头部自动提取展示商机定级与风险彩色标签（`text_tag_list`）（内置单卡表格数量上限自动降级、元素级原子分页与 `230099` 安全回退，确保流式与终版报告在桌面端与移动端 100% 精美可视呈现）。
   - **100% 真实事件驱动的业务可读核验进度流（零假心跳、可切换技术排障视图）**：通过按 `thread_id` 严格隔离的 [`ThreadExecutionLogBus`](deer-flow/backend/app/haier_crm/live_log.py) 与业务语义聚合器 [`BusinessProgressTracker`](deer-flow/backend/app/haier_crm/business_log.py)，将底层 CRM-MCP 查询、五维公开情报检索与权威网页精读实时转化为业务人员一眼能懂的核验步骤（如分别调取的客户档案和商机条数、五维情报分类、中国政府采购网/巨潮资讯网等权威渠道名与原文标题），并在终版报告底部自动生成「本次研判数据核验摘要」（亦支持配置 `HAIER_LIVE_LOG_STYLE=technical` 切换技术终端日志排障）。
   - **标准四模块、强制「口径说明」与全流程必达收敛 + 六层自动上下文压缩自愈**：内置技能规范零读盘预注入、`recursion_limit: 600`、单轮工具预算硬收敛锁（`tools=[]`）与空响应自愈机制，并集成 **政企CRM-MCP超大台账全量无损统计聚合 + 中文/JSON精准Token计量 + 四级渐进式请求自动压缩 + 模型网关真实窗口动态自学习与 3 轮应急压缩重试**（[`context_guard.py`](deer-flow/backend/app/haier_crm/context_guard.py)），彻底杜绝单轮重度检索与多轮话题追问下的大模型上下文超限报错，确保复杂战略客户研判 100% 稳定一次性完整产出「1. 战略客户基本面画像 -> 2. 海尔联动分析 -> 3. 综合风险评估 -> 4. 综合定级与决策建议」四大模块及每模块下方的 `> **口径说明：**`（高危信号自动触发红色警示卡片头与置顶高亮预警；超长报告按元素边界安全分片）。

5. **10+ 人瞬时高并发全链路异步隔离与连接池架构（零排队阻塞、零凭证串号、防飞书频控）**
   - **通道高并发分发与非阻塞认证**：`channels.max_concurrency` 默认扩容至 `24`（入站有界队列 `1000`），网关主事件循环默认挂载 `64+` 线程异步 I/O 池，海尔 IAMA OAuth2 授权码换票全量卸载至工作线程并复用无状态 HTTP 连接池，杜绝多用户同时登录或提问时出现排队饥饿或事件循环阻塞。
   - **全栈长连接池复用与按协程 `ContextVar` 严格隔离鉴权**：
     - **政企 CRM-MCP 连接池**：复用事件循环级 `httpx.AsyncClient` 长连接池（64 并发连接 / 24 Keep-Alive）与 300s 远端工具 Schema 缓存，通过 `_ContextScopedBearerAuth` 按当前协程 `ContextVar` 逐请求动态注入发言人个人 `Bearer Token` 并禁用响应 Cookie 驻留，确保 10+ 用户同时查询 MCP 时 **100% 零串票** 且省去重复 TLS 握手与冗余 `tools/list` 往返。
     - **国内公开情报双层无死锁专用线程池 + Singleflight 同词合并**：`cn_web_tools.py` 独立划分外层工具池（36 线程）与内层多搜索引擎扇出池（108 线程），复用无状态 `httpx.Client` 长连接池（160 连接），并对瞬时同词并发检索启用 **Singleflight 在途合并 + 30s 短时缓存**，显著降低外部搜索引擎反爬触发率。
     - **模型连接池和 PostgreSQL 持久化**。`EnvAwareChatOpenAI` 跨会话共享 128 个连接。应用数据、LangGraph Checkpointer、Store 和飞书事件去重使用同一个 PostgreSQL 数据库。
   - **飞书 OpenAPI 专用线程池、长连接池与 `429`/`99991400` 频控退避自愈**：为 `lark-oapi` 挂载无状态 `HTTPAdapter(pool_maxsize=64)` 长连接池、冷启动租户 Token 刷新互斥锁与 32 线程飞书专用执行器；关键卡片（首帧进度卡、认证卡、澄清卡、终版报告卡）遇飞书 `429` / `99991400` 瞬时限流自动指数退避带抖动重试，流式中间进度帧在多会话高并发下自动错峰平滑降频并优雅合并限流帧。

---

## 二、目录结构

```text
haier-crm-agent/
├── .gitignore                                    # 忽略 .env 本地密钥文件与运行期缓存目录
├── .env.example                                  # 环境变量脱敏配置模板（仅含占位符，零真实密钥）
├── start.sh                                      # Podman 启动、检查、日志和停止命令
├── Containerfile                                 # 使用 uv.lock 构建带 PostgreSQL 驱动的 Python 网关镜像
├── compose.yaml                                  # 单进程网关，网络由 .env 配置
├── compose.override.yaml                         # 桥接和命名网络的端口映射
├── compose.dev.yaml                              # 开发热重载配置
├── deploy/gateway.py                             # 容器内读取配置和密码，启动网关
├── README.md                                     # 项目说明与部署运维指南
├── docs/
│   ├── feishu-bot-setup-guide.md                 # 飞书机器人零基础创建、权限一键导入与长连接配置说明书
│   └── architecture.md                           # 系统架构与安全合规详细设计文档
└── deer-flow/                                    # DeerFlow v2.3 智能体运行底座
    ├── config.yaml                               # 海尔 DeepSeek-V4-Flash 模型、MCP 工具、护栏与飞书通道配置
    ├── extensions_config.json                    # 合规中间件、MCP 鉴权拦截器与公共技能启用配置
    ├── skills/public/
    │   └── strategic-opportunity-analysis/       # 已挂载的公共技能，含客户与商机查询参考、五维检索词库
    └── backend/
        ├── app/haier_crm/                        # 零持久化内存金库、海尔 IAMA 认证路由、MCP 桥接与合规包
        │   ├── __init__.py
        │   ├── secret.py                         # SecretToken 不可序列化封装 + 明文检测 + 凭证/应用/模型密钥日志脱敏
        │   ├── vault.py                          # InMemoryTokenVault + PendingQueryStore + 发言人上下文解析
        │   ├── provider.py                       # 海尔 IAMA 授权码换票和有效期解析
        │   ├── auth_router.py                    # 短期内存签名票据与 /api/haier-auth/login & callback 路由
        │   ├── live_log.py                       # 按 thread_id 隔离的进程内实时真实运行日志发布/订阅总线
        │   ├── cn_web_tools.py                   # 中国大陆境内公开情报直连检索与 GB18030 自适应网页提取工具
        │   ├── mcp_bridge.py                     # 按发言人实时鉴权的 Streamable-HTTP MCP 工具与拦截器
        │   ├── compliance_middleware.py          # 本地上传文件物理封锁与报告口径合规中间件
        │   └── llm.py                            # 海尔 AI 模型网关（AI_BASE_URL / AI_API_KEY / AI_BUSINESS_MODEL）封装
        ├── app/channels/                         # 飞书长连接通道、仅本人可见认证卡片、群组共享会话记忆与「开启新的探讨」按钮交互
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
     - `im:message:update`（更新应用发送的消息卡片，用于流式进度和业务澄清卡片更新）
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

## 四、使用 Podman 启动

### 1. 准备环境

在项目根目录执行以下命令。主机需要 Podman 和支持 `up --wait` 的 Compose 提供程序。macOS 上先挂载 `/Volumes/SBHui`，脚本会检查挂载点并在需要时启动已有的默认虚拟机。

```bash
podman compose version
cp -n .env.example .env
chmod 600 .env
```

在项目根目录 `.env` 填写飞书、模型、海尔 IAM 和外部数据库连接配置。网关只读挂载这份文件。实际凭证保留在权限为 `600` 的本机 `.env`，请勿提交到 Git。

| 变量 | 用途 |
| --- | --- |
| `DATABASE_HOST` | 网关容器能访问的 PostgreSQL 主机名或 IP，省略协议和端口。 |
| `DATABASE_PORT` | PostgreSQL 端口，模板预填 `5432`。 |
| `DATABASE_NAME` | 已有数据库的名称。 |
| `DATABASE_USER` | 应用连接数据库使用的账号。 |
| `DATABASE_PASSWORD` | 原始密码，网关自动编码。含空格或 `#` 时用单引号包裹。 |
| `POSTGRES_SCHEMA` | 项目专用的单个小写 Schema 名称，例如 `feishurobot`。驱动会自动在搜索路径末尾追加 `public`，用于访问向量扩展。 |
| `PODMAN_NETWORK` | 留空使用桥接网络。通过容器名访问时填已有网络名。Linux 宿主数据库仅监听回环地址时可填 `host`。 |

网关通过上述字段在进程内生成 [DeerFlow 配置](deer-flow/config.yaml) 所需的连接串。升级旧部署时，将原连接串拆分为上述五个字段，用户名和密码填写解码后的原值。网关需要创建项目 Schema 以及维护其中表和索引的权限。连接失败时不会另建数据库。切换 Schema 不会自动搬迁原有数据。

**在不同主机部署**　每台主机保留自己的 `.env`。macOS 通过容器名访问共用服务时，将 `DATABASE_HOST` 设为该服务名，并填写已有的 `PODMAN_NETWORK`。Rocky Linux 通过内网访问 PostgreSQL 时，`PODMAN_NETWORK` 留空即可。

Linux 宿主机的 PostgreSQL 只监听回环地址时，可设置 `DATABASE_HOST=127.0.0.1`、`PODMAN_NETWORK=host` 和空闲的 `GATEWAY_PORT`（如 `8358`）。通过 `./start.sh` 启动时，脚本会省略端口映射，网关直接绑定宿主机的 `GATEWAY_HOST`。仅本机访问时用 `127.0.0.1`，员工浏览器需要直连时请指定可访问的网卡地址，并同步更新 IAMA 回调白名单。无需扩大 PostgreSQL 监听范围或更改 `pg_hba.conf`。macOS 的 Podman 运行在虚拟机内，请沿用已有容器网络。

Linux 下脚本优先保留已有的 `DOCKER_HOST` 或 Podman 远程连接。未指定时，脚本在当前进程内查找 `$XDG_RUNTIME_DIR/podman/podman.sock` 和 `/run/user/$(id -u)/podman/podman.sock`。若 rootless Compose 报 Docker API 连接失败，用同一用户检查 `systemctl --user status podman.socket`。需要时执行 `systemctl --user enable --now podman.socket`。无需修改 shell 启动文件。

### 2. 启动和检查

```bash
./start.sh --check
./start.sh
./start.sh --status
curl -fsS http://127.0.0.1:8001/health/ready
./start.sh --logs
```

`--check` 仅检查 Compose 解析和本地基础镜像，不启动网关或连接数据库。普通启动只构建网关，使用 `podman compose up --no-deps` 启动 `gateway`。工作文件和内部密钥保存在 `feishurobot_runtime` 卷。

部署统一使用 `./start.sh`。从旧版部署切换前，请确认旧的 Uvicorn 进程已停止，避免同一飞书应用重复消费消息。

**旧会话**　网关只使用项目 PostgreSQL Schema，不挂载或导入旧 SQLite 数据。移除旧库及同名 WAL、SHM 文件后，仅存在于旧库的飞书会话不会续接。项目已关闭跨会话记忆和本地 FTS5 索引，旧索引不参与会话恢复。启动脚本不会自动清理其他主机的文件。

**镜像仓库不可用时**　脚本优先使用本地的 Python 和 uv 基础镜像，仅在缺失时尝试拉取。项目不改写用户的镜像加速配置。

- `./start.sh --offline` 禁止拉取和构建联网，需要本地基础镜像以及匹配的构建层或完整的 uv 缓存。启动后网关仍需要访问 PostgreSQL 和业务接口。
- `./start.sh --no-build` 直接运行本地成品镜像，适合依赖缓存不全的机器。确认镜像与当前代码版本和目标架构一致。在有镜像的主机上执行 `podman save -o gateway.tar localhost/feishurobot-gateway:local`，在目标主机执行 `podman load -i gateway.tar`。配置和凭证由目标主机单独提供。

- **项目表和索引**　首次启动时，网关在已有数据库中创建配置指定的 Schema 和所需的表、索引、约束及版本记录。后续启动复用已有数据，按版本执行 DeerFlow 和 LangGraph 迁移。开发和普通模式共用项目 Schema。
- **数据访问**　应用、飞书事件去重、LangGraph Checkpointer 和 Store 共用同一连接配置和项目 Schema。单进程网关在进程内分发实时事件，无需 Redis。
- **检查服务**　`/health/ready` 应返回 `status=ready`、`database=ok` 和 `checkpointer=ok`。如修改了 `GATEWAY_PORT`，请使用相应端口。飞书长连接需另查网关日志中的 `connected to wss://`。按 `Ctrl+C` 可退出日志查看，容器继续运行。
- **开发调试**　`./start.sh --dev` 在同一项目中挂载 `deer-flow/backend/app` 并开启热重载。运行 `./start.sh` 切回普通模式。
- **停止和更新配置**　`./start.sh --stop` 只停止并移除网关，保留工作卷、共用网络和数据服务。修改 `.env` 或配置文件后执行 `./start.sh --stop && ./start.sh`，让容器重新挂载最新文件。重启会清空内存中的个人登录凭证。
- **单实例**　同一个 `FEISHU_APP_ID` 只运行一个网关。旧版主机进程或其他机器上的同一应用需要先停用，避免分流飞书消息和认证回调。
- **同机多个不同应用**　每个应用使用独立目录、`.env`、端口和项目 Schema。在第二个应用的目录中用 `FEISHU_INSTANCE=second ./start.sh` 启动。检查、停止等操作也要带相同前缀，如 `FEISHU_INSTANCE=second ./start.sh --status`。项目、镜像和运行卷名称都会带上实例后缀。

### 3. 飞书交互指令与按钮一览

| 指令 / 交互按钮 | 功能说明 |
| :--- | :--- |
| **群组内 `@机器人` 提问**（单聊直接输入） | 不再拆分子话题，直接在当前群聊内基于您的询问与**群组历史会话记忆**协同回答；海尔 CRM 个人凭证严格按当前发言人隔离（按实际有效期校验） |
| 点击返回消息底部的 **`[开启新的探讨]`**（或发送 `/new`、`开启新的探讨`） | 一键隔离重置当前群组/私聊的历史会话记忆，开启全新的探讨会话 |
| 点击专属认证卡中的 **`[🔐 点击进行海尔认证]`** | 在[飞书聊天侧栏或手机端内网页](docs/feishu-bot-setup-guide.md#83-端到端-6-步验收测试清单)完成海尔 IAMA 登录。个人链接 5 分钟内有效，更新网关后请用 `/auth` 获取新卡。 |
| `/auth`（或 `绑定凭证`、`更新Token`） | 主动唤起仅本人可见的海尔政企 CRM 安全认证卡片 |
| `/logout`（或 `退出登录`、`注销凭证`） | 立即从进程内存中物理擦除当前用户的海尔单点登录凭证 |
| `/status`（或 `状态`） | 查看当前账号内存态认证状态与当前活跃会话信息（绝不回显凭证） |
| `/compact`（或 `压缩上下文`、`压缩会话`） | 主动将当前会话早期历史对话归档压缩为结构化摘要（系统运行时亦已全程开启存量历史自动压缩、LLM 调用前 Token 预检压缩与单次 Run 25 轮硬收敛） |
| `/help`（或 `帮助`） | 查看群组共享会话记忆、「开启新的探讨」按钮与数据合规操作指南 |

---

## 五、运行自动化安全与集成测试

```bash
cd deer-flow/backend
# 使用已有的后端开发环境，覆盖飞书、CRM、智能体装配和部署回归，列出耗时最长的 10 项。
make test-feishu
# 使用已配置的共用 PostgreSQL，验证飞书连接、卡片、任务回执和智能体持久化。
make test-feishu-pg
```

日常验证用 `test-feishu`，不调用真实搜索或模型，不启动 MCP 测试服务。两个在线用例标记为 `live`，需要在非 CI 环境显式设置 `DEER_FLOW_RUN_LIVE_TESTS=1`。仅提供密钥不会触发在线测试。

`test-feishu-pg` 使用锁定的 `postgres` 依赖，显式开启 `FEISHU_TEST_PG=1`。凭据只从 `~/.config/local-mock-db/connections.env`（权限 600）的 `MOCK_PGVECTOR_*` 读取。测试校验已有的 `127.0.0.1:5432/mock_data`、`mock_app`、PostgreSQL 17、pgvector 0.8.2 及 `feishurobot` 表结构。每个用例在事务内使用独立的 `feishurobot_test_*` Schema，结束时回滚并检查清理结果。配置不符或连接失败会报错，测试不会启动数据库、导入旧数据或向真实飞书发送消息。

DeerFlow 的完整后端套件包含其他产品模块和使用临时数据库的测试。受数据源限制的环境只做全量收集，不直接执行全部用例。可在 `deer-flow/backend` 运行 `uv run --no-sync pytest tests --collect-only -q` 查看规模。默认八个分组按历史耗时分配文件，各自仅加载负责的模块。可用 `PYTEST_ADDOPTS=--collect-only UV_NO_SYNC=1 make test TEST_JOBS=2` 检查八组收集情况并限制同时运行的进程数。按单个用例分组的原策略通过 `TEST_SPLIT=cases` 保留。
