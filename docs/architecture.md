# 海尔政企 CRM 战略商机智能分析飞书机器人（DeerFlow + MCP）系统架构设计

> **文档版本**：v1.0  
> **适用技能** [`strategic-opportunity-analysis`](../deer-flow/skills/public/strategic-opportunity-analysis/SKILL.md)<br>
> **核心底座**：ByteDance DeerFlow + 飞书官方 Python SDK (`lark-oapi`) + 海尔政企 CRM Opportunity MCP (`https://pregecrm.haier.net/crm-mcp-server/mcp`)

---

## 1. 架构目标与核心合规红线

本平台面向**决策领导层（综合视角）**与**授权战略客户经理**，在飞书（单聊与项目/领导群聊）中提供战略客户档案、商机明细与统计查询，支持综合研判与定级。系统在架构层面强制落实 `strategic-opportunity-analysis/SKILL.md` 的全部安全与数据口径红线：

1. **零持久化单点登录凭证（Zero-Persistence SSO Token）**：
   - 海尔政企 CRM MCP 服务认证头 `Authorization: Bearer <海尔单点登录token>` 必须在运行时按**当前触发用户（`sender_open_id`）**动态注入。
   - **绝对禁止**将真实 Token 写入任何磁盘文件（`conf.yaml`、`.env`、`mcp-config.json`）、数据库/Checkpointer、日志/Traceback、LLM 上下文（Prompt / Tool Arguments / State）或机器人回复文本。
2. **本地上传文件严格屏蔽（数据源屏蔽，Rule 5 & Step 0）**：
   - 事实依据严格限定为两类：**海尔政企 CRM `opportunity` MCP 内部台账**（唯一内部事实源，分别查询战略客户视图和商机明细表）+ **五维外部网络公开情报**（政策、业务、人事、标讯、竞争）。
   - 飞书接入层、DeerFlow 网关层、Agent 提示词层三道防线联动，**一律拦截、剥离并忽略用户在飞书会话中发送或引用的任何本地文件、图片、音视频及富文本内嵌附件**。
3. **群组共享会话记忆 + 新会话跨会话主体物理隔离 + 意图模糊 Card 2.0 主动澄清（候选选项 + 自定义输入）+ 个人凭证严隔离**：
   - 全渠道（飞书群组与单聊）不再采用飞书子话题拆分（`reply_in_thread=False`），统一采用 **群组共享会话记忆（Chat-Scoped Active Session）** 模型：**同一个群组内当有 `@机器人` 询问时，直接基于当前询问和历史会话记忆在群内回答，并在返回消息底部附带「开启新的探讨」按钮（及 `/new`、`开启新的探讨` 指令）用于一键开启全新会话**。
   - **跨会话主体零残留（防跨会话串味）**：`config.yaml` 默认关闭 `DeerMem` 跨会话全局记忆提取与注入（`memory.enabled: false`、`injection_enabled: false`），且 `HaierComplianceMiddleware` 在模型请求边界物理剥离任何历史 `<memory>` 动态提醒块，确保开启新会话后绝不残留或默认套用上一会话的客户主体（如“山东高速”）。
   - **意图模糊或缺少主体主动澄清**：仅在需要锁定单一客户且主体不明时，强制触发 `ask_clarification` 并渲染飞书 **Card Schema 2.0 主动澄清卡片**，同时提供**候选选项按钮**与**自定义文本输入表单**（支持点选、表单自定义提交及群聊/单聊文字直接回复三种闭环方式，均严格校验发起人身份与明文凭证拦截）。
   - 同一群组内领导与客户经理多轮 `@机器人` 协同追问共享当前活跃会话的 DeerFlow 分析记忆，但每次底层调用海尔 CRM MCP 时，**严格使用当前发言人自己的内存态 Token（认证卡片仅点击者本人可见）**，绝不跨用户借用凭证。
4. **免公网 IP 开箱即用 + 企业级网关可扩展**：
   - 默认采用 `lark-oapi` **WebSocket 长连接（`lark.ws.Client`）** 同时接收消息事件（`im.message.receive_v1`）与交互卡片回调（`card.action.trigger`），无需公网域名、反向代理或内网穿透；同时保留可选的 **FastAPI Webhook 适配器** 供生产 DMZ 部署切换。
5. **10+ 人瞬时高并发单进程异步隔离保障（`--workers 1` 零落盘前提下的高吞吐设计）**：
   - 为严守个人凭证「零落盘、仅驻留单进程内存 `InMemoryTokenVault`」红线，系统在单进程异步架构下消除全部串行与线程池瓶颈：`ChannelManager` 并发工作协程池扩容至 `24`（`config.yaml -> channels.max_concurrency: 24`），网关事件循环默认配备 `64+` 线程通用 I/O 池；
   - **三组物理隔离专用线程池与四套长连接池**：公开检索外层工具池（36 线程）+ 内层搜索引擎扇出池（108 线程，消除嵌套池饥饿死锁）+ 飞书 OpenAPI 专用线程池（32 线程，杜绝检索阻塞卡片收发）；同时为政企 CRM-MCP（`_ContextScopedBearerAuth` 协程 `ContextVar` 级个人凭证隔离 + 300s 工具 Schema 缓存）、海尔大模型网关（`EnvAwareChatOpenAI` 128 连接共享池）、国内公开检索（160 连接无状态池 + Singleflight 瞬时同词合并 + 30s 缓存）以及 `lark-oapi`（`HTTPAdapter` 64 连接池 + 租户凭证刷新锁 + `429`/`99991400` 指数退避重试 + 多流错峰平滑节流）提供全链路连接复用，应用 ORM 与 LangGraph Checkpointer、Store 使用同一 PostgreSQL 数据库，各自维护连接池。

---

## 2. 总体拓扑与数据流架构

```mermaid
flowchart TB
    subgraph Feishu["飞书客户端 (单聊 P2P / 普通群 / 话题群)"]
        U1["授权战略客户经理 (User A)"]
        U2["决策领导层 (User B)"]
        CardAuth["海尔 IAMA 登录卡 (仅本人可见)"]
        CardRolling["真实运行日志终端卡片 (ThreadExecutionLogBus + text 滚动窗口 + <=1 QPS 刷新)"]
        CardReport["四模块商机研判终版报告卡片 (高危红头 + 口径说明 + 底部开启新的探讨按钮)"]
    end

    subgraph Ingress["飞书接入与安全网关层 (channels)"]
        WS["lark.ws.Client 长连接 (im.message.receive_v1 + card.action.trigger)"]
        Dedup["FeishuEventDeduplicator (event_id 内存幂等去重 & <3s 快速响应)"]
        TokenGuard["PlaintextTokenGuard (正则拦截聊天框误发 JWT/Bearer 明文)"]
        FileShield["LocalFileShield (拦截本地附件消息 & 剥离富文本内嵌媒体)"]
        Router["ChatSessionRouter (群组共享活跃会话记忆: topic_id=None + 开启新的探讨重置)"]
        WorkLog["HaierRollingWorkLog (消费 ThreadExecutionLogBus 真实日志与 SSE 帧)"]
    end

    subgraph AuthVault["零持久化认证中心 (haier_crm)"]
        Provider["HaierTokenProvider (海尔 IAMA 授权码换票)"]
        Vault["InMemoryTokenVault (纯内存 SecretToken, 绑定 JWT exp / TTL / /logout 擦除)"]
        Pending["PendingQueryStore (未认证挂起请求队列, 认证完成自动续跑)"]
        Redactor["SensitiveTokenRedactionFilter (全局日志与工作日志参数脱敏过滤器)"]
    end

    subgraph Engine["DeerFlow 智能体运行时与国内数据源适配层"]
        Agent["DeerFlow LeadAgent (DeepSeek-V4-Flash + strategic-opportunity-analysis 技能)"]
        Compliance["HaierComplianceMiddleware (本地上传文件封锁 + 中国大陆公开信源强制约束)"]
        MCPBridge["Haier CRM MCP Bridge (按发言人 open_id 实时从内存取票注入 Bearer)"]
        CNWeb["cn_web_tools (直连中国大陆搜索引擎与网页正文提取, 硬过滤海外站点)"]
    end

    subgraph External["中国大陆内外部权威数据源"]
        HaierMCP["海尔政企 CRM MCP 服务 (https://pregecrm.haier.net/crm-mcp-server/mcp)"]
        CNInternet["中国大陆公开权威网站 (.gov.cn / 政采网 / 招投标平台 / 巨潮资讯 / 主流财经媒体)"]
    end

    U1 & U2 -->|"创建话题 / @机器人 / 卡片交互"| WS
    WS --> Dedup --> TokenGuard --> FileShield --> Router
    WS -->|"独享卡按钮回调"| CardAuth
    Provider <--> CardAuth
    Provider --> Vault
    Router -->|"无有效个人凭证时挂起并推送仅本人可见认证卡"| Pending
    Pending -->|"认证成功自动唤醒"| Agent
    Router -->|"已认证: 按话题绑定 thread_id + 按发言人绑定 open_id"| Agent
    Agent --> Compliance
    Agent --> MCPBridge
    MCPBridge -.->|"按当前发言人 open_id 实时内存取票"| Vault
    MCPBridge -->|"Authorization: Bearer <token>"| HaierMCP
    Agent --> CNWeb --> CNInternet
    Agent -->|"tool_calls / ToolMessage / 流式文本"| WorkLog
    WorkLog -->|"is_final=False (PATCH <=1 QPS)"| CardRolling
    WorkLog -->|"is_final=True (四模块报告 + 核验步数摘要)"| CardReport
    Redactor -.->|"全链路抹除 Bearer / JWT / 应用密钥"| Ingress & Engine
```

### 2.1 中国大陆境内公开情报直连检索与正文提取架构（`cn_web_tools.py`）

针对政企战略客户研判场景与中国大陆服务器直连网络环境，系统彻底弃用 `duckduckgo.com` 与 `r.jina.ai` 等海外检索/代理抓取服务，内置原生的中国大陆公开情报工具链（[`cn_web_tools.py`](file:///Users/susan/Documents/FeiShuRobot/deer-flow/backend/app/haier_crm/cn_web_tools.py)）：

1. **绕过海外代理直连大陆网络（默认 `trust_env=False`）**：检索与网页抓取默认直连中国大陆网络出口，确保搜索引擎始终返回中国大陆境内中文索引，在无海外代理的内网/云服务器环境下稳定低延迟运行。
2. **多引擎并发检索与海外站点硬过滤（`cn_web_search_tool` / `web_search`）**：
   - 组合 **必应中国国内版（`cn.bing.com`）**、**360 搜索（`www.so.com`）**、**百度搜索（`www.baidu.com`，自动解包真实落地链接，遇反爬验证页自动静默跳过、绝不绕过验证码）** 及可选 **博查国内搜索（`BOCHA_API_KEY`）**。
   - **海外域名与非大陆后缀硬拦截**：严格剔除 `wikipedia.org`、`reddit.com`、`bloomberg.com`、`reuters.com`、`nytimes.com`、`google.*`、`duckduckgo.com`、`jina.ai`、`youtube.com`、`x.com` 等海外站点及 `.tw`、`.hk`、`.mo`、`.jp`、`.kr`、`.sg`、`.uk`、`.us` 等非中国大陆顶级域名。
   - **大陆权威渠道加权排序与口径元数据**：优先置顶 `*.gov.cn`（中国政府网及各级政府官网）、`ccgp.gov.cn`（中国政府采购网）、`cebpubservice.com`（中国招标投标公共服务平台）、`cninfo.com.cn`（巨潮资讯网）、沪深北交易所、`xinhuanet.com`（新华网）、`people.com.cn`（人民网）等高权威信源，并在返回 JSON 中自动标注 `source_name`（具体中文渠道名）与 `credibility_hint`（`高` / `中`），支撑大模型精确生成 `> **口径说明：**`。
3. **中国大陆网页正文直连提取与中文编码自适应（`cn_web_fetch_tool` / `web_fetch`）**：
   - 内置 **SSRF 内网防护与海外访问阻断**：在每次连接及重定向跳转前解析 DNS，严格拦截回环地址（`127.0.0.0/8`）、私网地址（`10.0.0.0/8`、`172.16.0.0/12`、`192.168.0.0/16`、`100.64.0.0/10`）、链路本地与透明代理段（`169.254.0.0/16`、`198.18.0.0/15`）、海尔内部域名（`*.haier.net`）以及全部海外黑名单域名。
   - **中文编码智能识别**：结合响应头与 HTML `<meta charset=...>` 标签自动识别并无损解码 `UTF-8` 与 `GB18030` / `GBK` / `GB2312`，彻底消除国内政务网与传统企事业单位门户乱码问题。

---

## 3. 飞书 `lark-oapi` 接入层设计（长连接优先 + Webhook 可选）

### 3.1 WebSocket 长连接主模式（`FEISHU_TRANSPORT_MODE=ws`，默认）

使用官方 `lark-oapi` SDK 的 `lark.ws.Client` 建立出向加密长连接，单进程即可同时处理消息接收与卡片交互回调：

- **事件分发器构造**：长连接模式下传输层已由飞书服务端完成鉴权与通道加密，`EventDispatcherHandler.builder("", "")` 的 `encrypt_key` 与 `verification_token` 均传空字符串 `""`：
  - `.register_p2_im_message_receive_v1(on_im_message_receive)`：处理单聊消息与群聊消息。
  - `.register_p2_card_action_trigger(on_card_action_trigger)`：处理 Card Schema 2.0 表单提交（`form_action_type: "submit"`）及功能按钮点击。
- **3 秒回调超时防线与异步解耦**：
  - 飞书要求长连接事件与 `card.action.trigger` 回调必须在 **3 秒内**返回响应（卡片回调需返回 `P2CardActionTriggerResponse`），否则客户端会提示「操作失败」或触发服务端重推。
  - **幂等去重（`EventDeduplicator`）**：在内存中维护基于 `TTLCache(maxsize=4096, ttl=600)` 的 `header.event_id` 集合，重复投递直接快速返回空成功响应。
  - 长连接回调校验操作人和卡片归属，授权码换票在工作线程执行，避免阻塞消息处理。
- **启动期机器人身份自发现**：
  - 服务启动时调用一次 `GET /open-apis/bot/v3/info`（使用 `lark.Client` 的 `BaseRequest`），缓存当前机器人的 `bot_open_id`（`ou_xxx`）。
  - 在群聊多用户同时被 `@` 的场景下，精确通过 `any(m.id and m.id.open_id == bot_open_id for m in (msg.mentions or []))` 判断是否 `@` 了本机器人，避免误判 `@_user_1` 占位符顺序。

### 3.2 FastAPI Webhook 备选模式（`FEISHU_TRANSPORT_MODE=webhook`）

当生产环境部署在企业 DMZ 网关后且需要多副本水平扩展（注：长连接仅支持单机或官方集群分片限制）时，可通过环境变量一键切换至 FastAPI Webhook 适配器：

- 复用同一个 `EventDispatcherHandler`（此时注入 `FEISHU_ENCRYPT_KEY` 与 `FEISHU_VERIFICATION_TOKEN`），暴露 `POST /feishu/webhook` 路由，将 FastAPI `Request` 的 `headers`、`body` 封装为 `lark_oapi` 请求对象交由 `handler.do(...)` 完成签名校验、AES 解密、`challenge` 握手与回调路由。
- 注意：切换为多副本模式时，需开启企业负载均衡器的按用户/会话粘性路由，或启用 Mode A 无状态实时换票以维持零落盘约束。

### 3.3 飞书开放平台应用最小权限集（Scopes & Events）

| 类别 | 配置项标识 | 用途说明 |
| :--- | :--- | :--- |
| **应用能力** | 机器人（Bot） | 允许入群、单聊收发消息、发送仅特定人可见临时卡片 |
| **API 权限** | `im:message` / `im:message:send_as_bot` | 发送回复消息、话题回复（`reply_in_thread`）、发送临时卡片（`/ephemeral/v1/send`）与销毁临时卡片（`/ephemeral/v1/delete`） |
| **API 权限** | `im:message.p2p_msg:readonly` | 接收用户私聊指令与商机查询 |
| **API 权限** | `im:message.group_at_msg:readonly` | 接收群聊中 `@机器人` 的消息（最小权限原则：不订阅群内非 `@` 闲聊消息） |
| **API 权限** | `im:message:update` | 通过 `PATCH /open-apis/im/v1/messages/:message_id` 流式刷新共享报告卡片进度 |
| **事件订阅** | `im.message.receive_v1` | 选择「使用长连接接收事件」 |
| **回调订阅** | `card.action.trigger`（卡片回传交互） | 选择「使用长连接接收回调」 |

---

## 4. 海尔单点登录 Token 获取与零持久化安全架构

### 4.1 零持久化四大安全不变量（Security Invariants）

1. **存储零落盘**：Token 仅封装于自定义不可序列化值对象 `SecretToken` 中（重写 `__repr__`、`__str__`、`__reduce__`、`__getstate__`：任何打印统一输出 `"SecretToken(***REDACTED***)"`，任何 `pickle` / `json` 序列化直接抛出 `TypeError("SecretToken serialization is forbidden")`），保存在进程私有内存字典 `InMemoryTokenVault` 中。进程退出或容器重启后内存自动清零。
2. **大模型上下文零可见（LLM-Blind Injection）**：
   - LLM **永远不需要也不允许**知晓 Token 的存在。MCP 工具函数签名仅暴露业务查询入参（如 `tool_name`、`arguments`、`customer_name`、`credit_code`），不包含任何 `token` 或 `authorization` 参数。
   - `opportunity_mcp_query` 通过 `tool_name` 选择只读工具，按远端 Schema 映射筛选条件。客户档案与客户汇总指标用 `query_strategic_customer_details`，商机明细与商机维度统计用 `query_opportunity_details`。跨维度查询先用档案核对主体，再按公司全称查商机。两个结果的匹配行数与档案中的商机数分别报告。详见 [MCP 查询参考](../deer-flow/skills/public/strategic-opportunity-analysis/references/opportunity-mcp.md)。
   - Token 注入点下沉至 **DeerFlow -> Opportunity MCP 的最底层 HTTP 客户端（`httpx.AsyncClient` 自定义 `httpx.Auth` 中间件）**：每次发起 `https://pregecrm.haier.net/crm-mcp-server/mcp` 请求时，直接通过 Python `contextvars.ContextVar` 读取当前协程绑定的 `feishu_open_id`，从 `InMemoryTokenVault` 取出明文构造请求头 `Authorization: Bearer <token>`，请求完毕后局部变量随栈帧销毁。
3. **日志与追踪全链路脱敏（`SensitiveTokenRedactionFilter`）**：
   - 在 Python 根 Logger（`logging.getLogger()`）、`lark-oapi` Logger、`httpx`/`httpcore` Logger 上统一挂载脱敏过滤器，将所有匹配 `Bearer\s+[A-Za-z0-9._\-+/=]+` 及 JWT 三段式 `eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+` 的字符串实时替换为 `[REDACTED_HAIER_TOKEN]`；强制将 `httpx` / `httpcore` 日志级别钳制在 `WARNING` 以上以杜绝 Header Dump。
4. **聊天框明文防呆拦截（`PlaintextTokenGuard`）**：
   - 若用户误在飞书单聊或群聊文本框中直接粘贴了形如 `eyJhbGci...`（JWT）或 `Bearer xxx` 的长串凭证，`PlaintextTokenGuard` 在消息进入任何日志、会话状态或 DeerFlow 之前**第一时间在内存中截断丢弃原消息内容**，绝不送入大模型，也绝不借此入库（惩罚不安全习惯），并立即回复高优安全告警提示用户**「请立即长按撤回刚才包含敏感凭证的消息！」**，同时在原会话提示用户通过海尔 IAMA 登录。

### 4.2 海尔 IAMA 登录与问题恢复

1. 飞书应用凭证和海尔 IAM 应用配置从项目根目录 `.env` 读取。每次提问、追问和卡片澄清入队前，按实际发言人的 `open_id` 查询内存中的登录态。缺失或过期时暂存原请求，暂停进入模型及 CRM。
2. 在原会话发出登录卡。普通群使用[仅特定人可见的消息卡片](https://open.feishu.cn/document/server-docs/im-v1/message-card/send-message-cards-that-are-only-visible-to-certain-people)，按 `chat_id` 和 `open_id` 投递给在线用户。飞书该接口不接受父消息编号，无法指定回复位置。
3. 话题群或临时卡不可用时，在原问题下回复[独享卡片](https://open.feishu.cn/document/common-capabilities/message-card/add-card-interaction/interactive-components/button?lang=zh-CN)。首次回复只有通用按钮，不包含用户标识、问题、票据或链接。服务端校验消息、会话和操作人后，以 `update_multi=false` 仅向提问人更新登录按钮。单聊仅回复用户主动发来的消息。
4. 网关签发有效期 5 分钟的一次性票据，将用户、请求编号和回调地址绑定。海尔 IAMA 登录后，`GET /api/haier-auth/callback` 校验 `state` 并用 `code` 向 IAMA 换票。禁止直接提交 Token。只有原用户可恢复对应的挂起请求，默认保留 10 分钟。
5. 凭证过期时间取 IAMA 返回的 `expires_in` 或 `expiresIn`、JWT `exp`、`HAIER_TOKEN_DEFAULT_TTL_SECONDS` 和 `HAIER_TOKEN_MAX_TTL_SECONDS` 的最早值。两个本地时限默认均为 72000 秒。请求 CRM 时传输层再次检查会话身份和有效期。
6. 网关每秒检查一次失效记录。HTTP 401 和 MCP 明确的凭证失效响应只吊销实际被拒绝的那次登录。通过本轮 `channel_message_id` 优先匹配当前问题，空闲到期时沿最近会话提醒本人，不重放已完成的问题。每次失效只认领一次提醒。用户重新登录或主动注销时清除旧提醒。403 权限不足保留登录态。

---

## 5. 群组共享会话记忆架构、「开启新的探讨」按钮与多用户协同凭证隔离

### 5.1 核心设计原则

围绕政企大客户战区群组直观协作习惯，系统全面采用 **群组共享会话记忆（无子话题平铺对话）+ 底部「开启新的探讨」按钮重置 + 发送者级严格凭证隔离（Token-per-Sender）** 模型：

1. **不再采用飞书子话题（`reply_in_thread=False`）**：所有回复卡片直接在群聊主消息流（或单聊窗口）中平铺展示，无需点进右侧话题侧边栏查看。
2. **群内 `@` 询问自动结合历史会话记忆回答**：同一个飞书群组（`chat_id`）默认绑定一个当前活跃的 DeerFlow `thread_id`（`topic_id=None`）。当群内任意授权成员 `@机器人` 询问时，机器人自动基于当前询问与该群组活跃会话的历史记忆连续作答（未 `@机器人` 的群内日常讨论一律静默忽略，严守 6 项最小飞书权限）。
3. **返回消息底部附带「开启新的探讨」按钮**：每条最终返回卡片（多页报告挂载于末页卡片底部）均渲染 **`开启新的探讨`** 按钮（`action="new_opportunity_session"`），同时兼容 `@机器人 /new`、`@机器人 开启新的探讨` 指令；点击后立即解绑旧会话映射并下发「✅ 已开启新的探讨」确认卡片，下一次 `@机器人` 提问即自动分配全新的 DeerFlow `thread_id`。

| 维度 | 作用域主键（Key） | 生命周期与隔离语义 |
| :--- | :--- | :--- |
| **分析对话上下文** (`deerflow_thread_id`) | **按群组 / 私聊绑定活跃会话**：`feishu:{chat_id}`（`topic_id=None`） | **群组共享活跃会话记忆**。群内成员 `@机器人` 连续追问自动共享当前活跃会话记忆；点击返回消息底部的 **「开启新的探讨」** 按钮（或发送 `/new`）即一键重置映射并开启全新会话。 |
| **海尔 CRM 认证凭证** (`haier_token_key`) | **永远固定为当前发言人**：`sender_open_id` (`data.event.sender.sender_id.open_id`) | **一人一票，仅本人可见，绝不混用**。领导 B 在群组内继续 `@机器人` 追问时，若触发新的 `opportunity` MCP 工具调用，底层通过 `runtime.context["channel_user_id"]` 提取的是**领导 B 自己的 `open_id`** 去查 `InMemoryTokenVault`（若领导 B 未认证，仅向领导 B 本人弹出专属认证卡），严格遵守海尔政企 CRM 行级数据权限。 |

### 5.2 群组共享会话记忆与「开启新的探讨」时序

```mermaid
sequenceDiagram
    autonumber
    actor AM as 客户经理 A (ou_aaa)
    actor VP as 决策领导 B (ou_bbb)
    participant FS as 飞书群组 (oc_group)
    participant Bot as FeishuChannel (群组共享会话路由)
    participant Vault as InMemoryTokenVault
    participant DF as DeerFlow + Haier MCP

    AM->>FS: 群内提问 (msg_id=om_100): "@机器人 分析商机 SJ2026001"
    FS->>Bot: im.message.receive_v1 (sender=ou_aaa, topic_id=None)
    Bot->>Vault: get_secret("ou_aaa") -> SecretToken
    Bot->>FS: ReplyMessage(message_id=om_100, reply_in_thread=False) 群内推送进度卡
    Bot->>DF: channel_user_id="ou_aaa", run(df_sess_01, "分析商机 SJ2026001")
    DF->>Vault: 按 ou_aaa 读取个人凭证调用海尔 CRM MCP + 五维外部检索
    DF-->>Bot: 返回四模块标准研判报告 (含口径说明)
    Bot->>FS: PatchMessage 渲染终版报告卡 (底部附带 [开启新的探讨] 按钮)

    VP->>FS: 群内继续 @机器人 追问: "@机器人 细化一下高层拜访资源建议"
    FS->>Bot: im.message.receive_v1 (sender=ou_bbb, topic_id=None)
    Bot->>Bot: 命中当前群组活跃会话 -> 共享历史记忆 df_sess_01
    Bot->>DF: channel_user_id="ou_bbb", run(df_sess_01, "细化一下高层拜访资源建议")
    Note over DF,Vault: 严格校验并使用 Vault["ou_bbb"]，绝不借用 ou_aaa 的凭证！
    DF-->>Bot: 基于历史会话记忆返回针对性建议
    Bot->>FS: 群内直接回复卡片 (reply_in_thread=False, 底部附带 [开启新的探讨] 按钮)

    VP->>FS: 点击卡片底部 [开启新的探讨] 按钮
    FS->>Bot: card.action.trigger (action="new_opportunity_session", chat_id="oc_group")
    Bot->>Bot: 清理 feishu:oc_group 旧会话绑定，隔离历史记忆
    Bot->>FS: Toast 提示 + 发送「✅ 已开启新的探讨」确认卡片
```

### 5.3 辅助指令与卡片快捷按钮

| 指令 / 卡片按钮 | 适用场景 | 行为定义 |
| :--- | :--- | :--- |
| 点击返回消息底部的 **`[开启新的探讨]`** 或发送 `/new`、`开启新的探讨`、`/reset`、`新建会话` | 群聊 / 单聊 | 立即隔离重置当前群组（或单聊）绑定的历史会话映射并发送「✅ 已开启新的探讨」确认卡片；下一次 `@机器人` 询问将在全新 DeerFlow 会话中执行。 |
| `/auth`、`绑定凭证`、`更新Token` | 群聊 / 单聊 | 在当前会话获取个人海尔 IAMA 登录链接。 |
| `/logout`、`退出登录`、`注销凭证` 或点击 **`[🔒 注销凭证]`** | 群聊 / 单聊 | 立即从 `InMemoryTokenVault` 中彻底擦除当前操作人（`sender_open_id`）的内存凭证，返回脱敏确认提示（不影响群内其他成员的登录态）。 |
| `/status`、`状态` | 群聊 / 单聊 | 返回当前用户的认证状态（仅展示：`已认证 / 未认证` 及剩余有效分钟数，**绝不回显任何凭证字符**）及当前群组/单聊活跃会话 ID。 |
| `/compact`、`压缩上下文`、`压缩会话` | 群聊 / 单聊 | 主动将当前活跃会话早期历史消息压缩为结构化摘要（超大存量会话自动走零阻塞确定性 Checkpoint 压缩落盘）。 |
| `/help`、`帮助` | 群聊 / 单聊 | 发送使用指南卡片（说明群组 `@` 历史会话记忆机制、「开启新的探讨」按钮用法及数据口径红线）。 |

---

## 6. 本地上传文件严格屏蔽机制（`LocalFileShield` 四层纵深防线）

严格执行 `SKILL.md` 第二章数据规则第 5 条（**数据源屏蔽（本地上传文件）**）与第三章执行流程第 0 步：

1. **第一层：飞书原生通道入站拦截与富文本 AST 净化（`deer-flow/backend/app/channels/feishu_haier.py` & `feishu.py`）**
   - **纯媒体/文件消息直接拦截**：当 `event.message.message_type` 为 `"file"`、`"image"`、`"media"`、`"audio"`、`"sticker"`、`"folder"` 或负载仅含媒体键值时，**绝不调用** `receive_file` 或 `client.im.v1.message_resource.get` 下载任何字节流落盘，直接在当前会话/话题内回复合规提示卡片。
   - **富文本消息（`post`）图文剥离**：仅保留 `"text"`、`"a"`、`"at"`、`"code_block"` 节点，**强制剥离所有 `"img"`、`"file"`、`"media"` 节点及顶层 `"files"` 数组**；纯附图富文本按纯附件拦截，图文混排消息仅将净化后的纯文本送入 DeerFlow 并标注已自动屏蔽附件。
   - **引用父消息（`parent_id`）隔断**：绝不跨消息拉取被引用消息中的历史上传文件或图片资源。
2. **第二层：中间件入站状态清洗（`app/haier_crm/compliance_middleware.py` -> `HaierComplianceMiddleware`）**
   - 在智能体执行前自动清空 `HumanMessage.additional_kwargs["files"]`、`uploaded_files` 状态字段以及 `<current_uploads>` 注入块。
3. **第三层：工具集与沙箱路径硬拦截（`HaierComplianceMiddleware` & `config.yaml` Guardrails）**
   - 硬性禁用 `list_uploaded_files`、`view_image` 工具；拦截任何针对 `/mnt/user-data/uploads` 目录（含 `..` 路径穿越）的 `read_file` / `grep` / `glob` / `ls` / `bash` 调用，同时放行只读技能目录 `/mnt/skills/public/strategic-opportunity-analysis/...`（如读取 `references/search-keywords.md`）。
4. **第四层：技能提示词与强制口径说明约束（`SKILL.md` 原生注入）**
   - 即使用户在纯文本中要求「参考我上传的方案」，模型亦明确拒绝，并强制在四大研判模块下方逐一附上 `> **口径说明：**`（内部标明政企CRM-MCP快照日期与台账口径；外部同时标明具体渠道名/链接与高/中/低可信度评级；缺失字段标注 `内部无该数据，建议线下核实`）。

---

## 7. 飞书真实运行日志实时流式终端（`ThreadExecutionLogBus`）、Card Schema 2.0 可视化 AST 渲染引擎与无损分片

战略商机综合研判需要串联「模型推理 -> 技能规范预注入 -> 海尔政企 CRM-MCP 内部台账请求 -> 多引擎中国大陆公开情报并发检索 -> 国内权威网页正文抓取 -> 四模块报告输出」。为彻底解决传统飞书 Card Schema 1.0 下标题井号（`###`/`####`）、GFM 管道表格（`|---|---|`）、水平线（`---`）与引用块（`> **口径说明：**`）直接暴露 Markdown 源码的痛点，系统在 `feishu_haier.py` 与 `feishu.py` 中实现了**全链路统一 Card Schema 2.0（`"schema": "2.0"`）实时终端日志流与可视化 AST 编译引擎**：

1. **进程内按会话隔离的真实运行日志流（`ThreadExecutionLogBus` + Card 2.0 `text` 终端滚动块）**：
   - **真实技术日志采集源（全链路 `redact_sensitive_text` 强制脱敏，零预设模板话术）**：
     - `[llm]`（`compliance_middleware.py`）：输出真实调用模型名称、上下文消息条数、真实推理耗时（`ms`）以及实际产出的 `tool_calls` 列表或正文字符数。
     - `[tool]`（`compliance_middleware.py` & SSE 帧幂等融合）：输出真实工具名与紧凑脱敏 JSON 入参 `调用 <tool_name>(<json_args>)`，以及真实返回字符数与耗时 `返回 <tool_name> -> <N>字符 (<ms>ms)`（或真实异常信息）。
     - `[mcp]`（`mcp_bridge.py`）：在工具执行过程中实时输出 `POST https://pregecrm.haier.net/crm-mcp-server/mcp` 连接握手、发现的远端工具与映射后 JSON 参数、以及真实响应状态、字节数、命中记录数与毫秒级延迟。
     - `[cn_search]` / `[cn_fetch]`（`cn_web_tools.py`）：在单次检索工具内部各国内搜索引擎并发返回时，逐条实时输出 `请求 <引擎名> GET <url> -> HTTP <status> 原始命中=<N>条 (<ms>ms)`、境内外过滤统计与保留域名列表，以及网页抓取的真实 HTTP 状态码、识别出的字符编码（`UTF-8`/`GB18030`/`GBK`）、原始字节数、提取正文字符数与耗时。
   - **全程统一 Card Schema 2.0 流式刷新（防 `200830` 跨版本冲突）与 `<= 1 QPS` 节流防抖**：
     - 飞书 `im.v1.message.patch` 严格要求首次创建的进度卡片与后续更新卡片保持相同 Schema 版本。系统在运行期（`is_final=False`）统一通过 `build_haier_streaming_card_v2` 构建 `"schema": "2.0"` 卡片（头部 `⏳ 海尔政企战略商机智能研判 · 实时执行中` + `实时流式` 胶囊标签，`config.update_multi=True`）。
     - **工具执行期实时滚动（最新 12 行窗口）**：`ChannelManager._handle_streaming_chat` 订阅 `get_live_log_bus().subscribe(thread_id)`，按 `>= 1.0s` 最小间隔（`<= 1 QPS`）原地刷新 `text` 代码块中的最新 **12** 条真实日志（流式未闭合代码围栏自动补齐闭合）。
     - **报告流式生成过渡（顶部紧凑 5 行窗口）**：当模型开始流式输出报告正文时，顶部保留最新 **5** 条真实日志代码块，下方实时编译已完成的标题、表格与标注面板，并对流式末尾尚未敲完的 `| ---` 半截表头平滑过渡展示表头预览，绝不闪烁裸 `|---|---|` 源码。
     - **终版报告定格（`is_final=True`）**：原地平滑切换为完整的四模块 Card Schema 2.0 可视化研判报告卡片，底部仅附业务可读的「本次研判数据核验摘要」标注面板（已移除无意义的认证与注销按钮），同时点亮原消息 `DONE` 表情。
2. **GFM Markdown -> 飞书 Card Schema 2.0 可视化 AST 编译器（`compile_markdown_to_feishu_v2_elements`）**：
   - **顶部冗余总标题剥离、主体副标题与彩色定级胶囊（`header.subtitle` & `header.text_tag_list`）**：自动识别并剥离与卡片头部重复的首行 `# <客户名> 战略商机智能研判报告` 标题，提取客户主体填入 `header.subtitle`；自动识别四档官方商机定级（`战略深耕` 蓝、`重点跟进` 青、`长期培育` 浅蓝、`审慎控制投入` 橙）及风险状态（`高危风险预警` 红 / `风险可控` 绿），渲染为直观的卡片头部彩色胶囊标签；命中非否定高危信号（`竞品已锁单`、`关键决策人离职/被查`、`预算取消`）时自动将 `header.template` 切换为醒目的 `"red"`。
   - **多级标题与分隔线视觉归一化**：一至三级章节标题前自动插入原生 `{"tag": "hr"}` 分隔线（首元素除外），统一编译为飞书 Card 2.0 原生 `## 📌 ...` / `## 🔹 ...` 视觉标题；飞书卡片不支持的四至六级深层子标题（`####`～`######`）自动编译为 `**▍ 子标题**` 视觉重点行，独立 `---` / `***` / `___` 编译为原生 `{"tag": "hr"}`，彻底杜绝裸井号与裸横线。
   - **GFM 管道表格转原生 `table` 组件与 5 表上限安全降级**：解析任意 GFM 表格（保护转义竖线 `\|` 与行内代码竖线，清洗表头外层 `**`，转换单元格 `<br>` 为换行），编译为飞书 Card 2.0 原生 `{"tag": "table"}`（灰底加粗表头、`data_type="lark_md"`、`page_size<=10`）；严格遵守飞书单卡最多 5 个表格组件的硬限制，单卡上限设为 **4** 个原生 `table`，第 5 个及以上超额表格自动渲染为无裸管道符的结构化键值列表面板。
   - **`> **口径说明：**`、高危告警与引用块转语义配色标注面板（`interactive_container`）**：飞书卡片 JSON 2.0 编译器不支持云文档 `callout` 标签（会报错 `230099 / 200621`），编译器在彻底剥离全部前导 `>` 符号后，采用带圆角边框与语义浅色底纹的 Card 2.0 原生 `interactive_container` 承载标注块——「口径说明」采用灰底灰框面板（`📏 **口径说明：** ...`），高危预警采用红底红框面板（`background_style="red-50"`, `border_color="red"`），常规引用采用浅蓝面板（`background_style="blue-50"`）。
   - **业务友好型实时核验进度与数据核验摘要（`BusinessProgressTracker`）**：默认（`HAIER_LIVE_LOG_STYLE=business`）将底层技术探针事件实时折叠转换为业务可读的核验步骤清单（识别五维情报分类、调取商机条数、中国政府采购网/巨潮资讯网等权威渠道名与文章标题），正文流式输出期顶部自动折叠为单行状态条，终版报告底部仅展示「本次研判数据核验摘要」灰色标注面板（已彻底移除卡片底部无意义的认证与注销按钮）；运维联调时亦可通过 `HAIER_LIVE_LOG_STYLE=technical` 一键切回技术终端视图。
3. **组件级原子无损分片（`split_haier_final_cards_v2`）与 `230099` 自动安全降级自愈（防 `230025` / `230099`）**：
   - **组件级原子分片**：按 **24KB** 双重 JSON 转义安全预算（低于飞书 30KB `230025` 上限）及单卡 **4** 个原生 `table` 上限，在章节与 AST 组件边界拆分超长报告；强制将章节标题与其首段内容、以及每个 `table` 与紧随其后的「口径说明」标注面板绑定为同一原子单元不拆散，多卡头部自动展示 `第 k/N 页` 标签。
   - **`230099` 自动降级重试**：在 `FeishuChannel._reply_card` / `_create_card` / `_update_card` 中内置单次自愈机制——若飞书服务端因极端嵌套或客户端兼容问题返回 `code=230099`，通道自动记录告警并调用 `downgrade_card_v2_to_safe_markdown_card` 将表格与容器展平为基础 Card 2.0 键值列表卡片立即重试一次，确保研判报告 100% 稳定投递。

---

## 8. DeerFlow v2.3.0 原生集成代码拓扑与模块职责边界

系统直接深度集成于上游 **ByteDance DeerFlow v2.3.0 (`deer-flow/backend`)** 原生 `Gateway + ChannelService` 架构中（复用 `lark-oapi` 独立事件循环长连接、LangGraph 线程持久化映射以及 `runtime.context["channel_user_id"]` 运行时非落盘身份传递），无需额外部署割裂的旁路进程。

根目录的 Podman Compose 项目只管理 `gateway`。数据库实例、账号、扩展和网络均由外部维护。网关从只读挂载的项目 `.env` 读取 `DATABASE_HOST`、`DATABASE_PORT`、`DATABASE_NAME`、`DATABASE_USER`、`DATABASE_PASSWORD` 和 `POSTGRES_SCHEMA`，在进程内组装驱动连接串。桥接和命名网络通过 `compose.override.yaml` 发布端口。Linux 的 `PODMAN_NETWORK=host` 直接使用宿主网络，网关、通道和就绪探针共用监听配置，允许宿主 PostgreSQL 继续只监听回环地址。

项目已停用旧 SQLite 存储，网关不读取、不回退也不迁移旧库。历史会话仅在已存在于 PostgreSQL 时才能续接。LangGraph 在 PostgreSQL 中分别保存检查点、通道数据和待处理写入，直接拷贝检查点行无法恢复完整会话。

飞书和智能体的 PostgreSQL 集成测试使用 `make test-feishu-pg`。在已有的 `mock_data` 中先只读校验实例及项目表，再在未提交的事务中建立独立测试 Schema。ORM 会话使用保存点，后台任务按会话依次使用同一连接。LangGraph 使用另一条同样隔离的连接，只复制所需表结构。结束时回滚外层事务并核验 Schema 已消失，全程不复制生产行。

`deer-flow/config.yaml` 将同一组连接参数传给应用 ORM、飞书事件去重、LangGraph Checkpointer 和 Store。首次启动时，网关在已有数据库中初始化指定的项目 Schema、表、索引、约束和版本记录，后续按版本迁移。搜索路径先匹配项目 Schema，再访问 `public` 中的向量类型。单个网关进程在内存中分发实时事件，关闭本地全文索引和历史归档。个人单点登录凭证仅在该进程内有效。

自定义智能体使用 `agent_storage.backend: db`。装配时按同一份运行配置读取定义和 SOUL，结束后恢复外层配置。连接失败时会终止本次操作并提示检查数据库连接和连接池，避免改读节点上的同名文件。同步 PostgreSQL 连接默认超时 5 秒，优先保留连接串中的 `connect_timeout` 或环境变量 `PGCONNECT_TIMEOUT`。排查时先确认既有数据库、容器网络和项目 Schema，恢复连接后重试。不要把含密码的连接串复制到日志。

### 8.1 最终代码目录结构

```text
/Users/susan/Documents/FeiShuRobot/
├── README.md                                  # 项目快速启动、环境变量与飞书机器人配置说明（全简体中文）
├── .env.example                               # 环境变量模板（零真实凭证）
├── start.sh                                   # Podman 启停和健康检查
├── Containerfile                              # 基于 Python 3.12 构建单进程网关
├── compose.yaml                               # 单进程 Gateway，支持选择容器网络
├── compose.override.yaml                      # 仅在桥接和命名网络模式下发布网关端口
├── deploy/gateway.py                          # 加载密钥、校验数据库配置并启动网关
├── docs/
│   ├── feishu-bot-setup-guide.md              # 飞书机器人零基础创建、6项最小权限一键导入与长连接配置说明书
│   └── architecture.md                        # 系统架构、零持久化认证、国内公开情报与实时滚动工作日志设计文档（本文档）
└── deer-flow/                                 # DeerFlow v2.3.0 核心工程
    ├── config.yaml                            # 海尔 DeepSeek-V4-Flash 模型、国内公开情报工具、飞书通道、MCP 与护栏配置
    ├── extensions_config.json                 # 注册 HaierComplianceMiddleware 与 build_haier_crm_interceptor
    ├── skills/
    │   └── public/
    │       └── strategic-opportunity-analysis/# 对全员可见的战略用户商机智能分析公共技能包
    │           ├── SKILL.md                   # 客户与商机查询分工、研判框架与口径说明
    │           ├── assets/mcp-config.json     # 仅保留占位符，严禁落盘真实 Token
    │           ├── references/opportunity-mcp.md # 两个只读工具的筛选字段、分页规则与调用示例
    │           └── references/search-keywords.md # 五维外部公开情报关键词族与高/中/低可信度规则
    └── backend/
        ├── app/
        │   ├── haier_crm/                     # 【模块组 A：零持久化凭证中心、真实运行日志总线、MCP 桥接、国内情报与合规】
        │   │   ├── __init__.py                # 统一导出共享安全、认证、真实日志总线与国内联网检索契约
        │   │   ├── secret.py                  # SecretToken 禁序列化封装 + SensitiveTokenRedactionFilter 全局日志脱敏
        │   │   ├── vault.py                   # InMemoryTokenVault (绑定 feishu_open_id 与 JWT exp/TTL) + PendingQueryStore
        │   │   ├── live_log.py                # ThreadExecutionLogBus (按 thread_id 隔离的跨线程安全真实运行日志事件队列)
        │   │   ├── provider.py                # HaierTokenProvider (海尔 IAMA 单点登录 + 部署网卡 IP 自适应)
        │   │   ├── auth_router.py             # 内存签名票据与请求 Host 自适应认证路由 (/api/haier-auth/login & /callback)
        │   │   ├── mcp_bridge.py              # 按调用者实时注入 Bearer 头连接海尔 Streamable-HTTP MCP 并推送 [mcp] 真实日志
        │   │   ├── cn_web_tools.py            # 中国大陆境内公开情报直连检索/正文提取并推送 [cn_search]/[cn_fetch] 真实日志
        │   │   ├── compliance_middleware.py   # HaierComplianceMiddleware (本地上传文件封锁、绑定 thread_id 并推送 [llm]/[tool] 日志)
        │   │   └── llm.py                     # 海尔 AI 模型网关 (DeepSeek-V4-Flash) 环境变量感知封装
        │   └── channels/                      # 【模块组 B：飞书原生长连接通道、真实运行日志终端渲染与 Card 2.0 交互层】
        │       ├── commands.py                # 支持 /new 与「开启新的探讨」重置会话，以及 /auth、/logout、/status、/compact、/help
        │       ├── manager.py                 # ChannelManager 流式运行编排：订阅 ThreadExecutionLogBus 队列与 <=1 QPS 实时推送
        │       ├── feishu_haier.py            # HaierRollingWorkLog、LocalFileShield、Card 2.0 认证卡、高危红头分片与底部「开启新的探讨」按钮
        │       └── feishu.py                  # FeishuChannel 核心：bot/v3/info 自发现、群组无子话题共享会话记忆路由与新会话重置编排
        └── tests/
            └── haier_crm/                     # 【模块组 C：安全红线、国内情报过滤、真实运行日志流与飞书全链路测试套件】
                └── test_*.py                  # 覆盖零落盘脱敏、MCP 多人凭证隔离、海外站点拦截、真实日志按线程隔离滚动与全栈简中校验
```

### 8.2 模块边界职责矩阵

| 模块分组 | 代码路径边界 | 核心职责与安全合规验收项 |
| :--- | :--- | :--- |
| **海尔认证、真实日志总线、MCP 与国内情报层** | `deer-flow/backend/app/haier_crm/**`<br>`deer-flow/config.yaml`<br>`deer-flow/extensions_config.json`<br>`deer-flow/skills/public/**` | 1. 维护纯内存态 `InMemoryTokenVault`、`SecretToken` 反序列化锁死与全量密钥日志脱敏。<br>2. 维护按 `thread_id` 隔离的 `ThreadExecutionLogBus`（`live_log.py`），在 `[llm]`、`[tool]`、`[mcp]`、`[cn_search]`、`[cn_fetch]` 各子步骤实时发射带真实参数、状态码、字节数与毫秒耗时的脱敏执行日志。<br>3. 按 `runtime.context["channel_user_id"]` 动态取票调用海尔政企 CRM MCP；通过 `cn_web_tools.py` 直连检索与抓取中国大陆境内公开权威网站（硬过滤海外站点、防 SSRF、兼容 `UTF-8`/`GB18030` 解码）。 |
| **飞书原生接入、真实终端日志与 Card 2.0 可视化渲染层** | `deer-flow/backend/app/channels/manager.py`<br>`deer-flow/backend/app/channels/feishu_haier.py`<br>`deer-flow/backend/app/channels/feishu.py`<br>`deer-flow/backend/app/channels/commands.py`<br>`docs/architecture.md`<br>`docs/feishu-bot-setup-guide.md` | 1. 启动期安装日志脱敏并自发现 `bot_open_id`，强制群聊 `@机器人` 过滤与群组无子话题（`reply_in_thread=False`）共享历史会话记忆路由。<br>2. 执行 `PlaintextTokenGuard` 与 `LocalFileShield`（拒绝下载附件、剥离富文本内嵌图片）。<br>3. 独享登录卡使用 1.0，其他卡片使用 2.0，包括群内“仅对你可见”认证卡、`<= 1 QPS` 实时运行日志滚动终端、GFM Markdown -> 原生 `table` / `interactive_container` / `header.text_tag_list` / 底部 **`开启新的探讨`** 按钮可视化 AST 编译、组件级 24KB/4 表无损分片及 `230099` 自动安全降级重试。 |
| **安全与端到端质量验证层** | `deer-flow/backend/tests/haier_crm/**` | 通过自动化测试严格验证：全盘零明文凭证残留、同话题多用户并发调用 MCP 零串票、四层本地文件屏蔽、中国大陆公开情报检索与海外站点硬拦截、真实运行日志流零预设话术及按会话隔离、以及 100% 简体中文规范。 |
