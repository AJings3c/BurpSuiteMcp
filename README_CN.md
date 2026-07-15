<div align="center">
  <h1>BurpSuiteMcp</h1>
  <p><a href="README.md">English</a>&nbsp;|&nbsp;<strong>简体中文</strong></p>
  <p>
    <a href="https://github.com/AJings3c/BurpSuiteMcp/releases"><img alt="GitHub release" src="https://img.shields.io/github/v/release/AJings3c/BurpSuiteMcp"></a>
    <a href="LICENSE"><img alt="License: MIT" src="https://img.shields.io/badge/license-MIT-blue.svg"></a>
    <a href="pom.xml"><img alt="Java 17+" src="https://img.shields.io/badge/Java-17%2B-orange.svg"></a>
  </p>
</div>

一个本地优先的 Burp Suite MCP 扩展：通过带 Bearer 认证的 Stateful Streamable HTTP，把 HTTP、WebSocket、Scanner 和 Collaborator/OAST 能力安全地提供给 AI 客户端，并在 Burp 内完整展示 AI 调用了什么、发送了什么、收到了什么。

> Local-first Burp Suite MCP extension with authenticated Streamable HTTP, operator-controlled capabilities, and complete in-Burp AI activity auditing.

## 为什么使用 BurpSuiteMcp

很多 Burp MCP 实现只解决“让 AI 调用工具”，却没有让操作员清楚看到 AI 实际做了什么。BurpSuiteMcp 把可观测性和权限边界作为核心能力：

- **原生 Streamable HTTP**：使用官方 MCP Java SDK 2.0.0，不依赖旧式 HTTP+SSE 或 Burp 进程内 stdio。
- **Burp 内完整审计**：记录每次 tool/resource 调用的输入、实际输出、状态、耗时、关联 artifact、主动请求和异步事件。
- **操作员控制权限**：主动 HTTP、Active WebSocket、Collaborator/OAST 和 Active Scanner 默认关闭，只能在本地 Burp UI 中开启。
- **证据按需读取**：原始报文通过统一 artifact/resource 分块读取，避免一次把完整历史塞进 AI 上下文。
- **安全默认值**：只监听 `127.0.0.1`，所有请求验证 Bearer Token，默认仅访问 suite scope 并对敏感数据脱敏。

## 快速安装

### 方式一：下载 Release

1. 从 [GitHub Releases](https://github.com/AJings3c/BurpSuiteMcp/releases) 下载 `burp-suite-mcp.jar`。
2. 在 Burp Suite 中打开 `Extensions` → `Installed` → `Add`。
3. `Extension type` 选择 `Java`，加载下载的 JAR。
4. 打开 Burp 的 `MCP` 页签，确认服务状态为“运行中”。
5. 复制页面中的 `MCP 地址` 和 `Bearer 令牌`。

### 方式二：从源码构建

要求 JDK 17 或更高版本。仓库包含 Maven Wrapper，不需要单独安装 Maven。

Windows PowerShell：

```powershell
.\mvnw.cmd clean verify
```

Linux/macOS：

```bash
chmod +x mvnw
./mvnw clean verify
```

构建产物位于：

```text
target/burp-suite-mcp.jar
```

## 配置 MCP 客户端

连接参数固定为：

| 字段 | 值 |
|---|---|
| Transport | `Streamable HTTP` |
| URL | `http://127.0.0.1:9876/mcp` |
| Header | `Authorization: Bearer <Burp MCP 页签中的令牌>` |

支持远程/HTTP MCP 的客户端通常可以使用下面的等价配置：

```json
{
  "mcpServers": {
    "burp-suite-mcp": {
      "url": "http://127.0.0.1:9876/mcp",
      "headers": {
        "Authorization": "Bearer REPLACE_WITH_TOKEN_FROM_BURP"
      }
    }
  }
}
```

不同客户端可能使用 `servers`、`mcpServers` 或图形表单，但必须保持相同的 URL、Streamable HTTP transport 和 Authorization Header。不要选择 `SSE` 或 `stdio`。

连接后建议先调用：

```text
server_status
```

成功时会返回 `RUNNING`、endpoint、版本和当前并发状态。

> 不要把真实 Bearer Token 提交到 Git、公开 Issue、截图或共享配置中。Token 由扩展随机生成，并保存在 Burp 用户级 preferences 中。

### 常见连接问题

- `401 Unauthorized`：检查 Header 是否缺失、是否包含 `Bearer ` 前缀，以及是否误用了旧 Token。
- `403 Forbidden`：客户端请求携带了浏览器 Origin，或 Host 不在本地 allowlist；不要从普通网页 JavaScript 直接连接。
- 连接被拒绝：确认 Burp 正在运行、扩展已加载、服务没有被手动停止，并检查本机 `9876` 端口是否被占用。
- 工具列表缺少主动能力：在 Burp `MCP` 页签开启对应操作员开关，并确认当前 Burp Edition 支持该能力。
- 只能读取脱敏数据：将 data profile 切换到 `FULL_FIDELITY`，同时确认目标位于当前 suite scope。

## 默认权限模型

首次加载使用以下安全默认值：

| 设置 | 默认值 | 作用 |
|---|---|---|
| 数据级别 | `REDACTED` | 返回可用证据，但遮罩常见密码、Token、Cookie 等敏感内容 |
| 数据范围 | `SUITE_SCOPE_ONLY` | 只允许访问当前 Burp suite scope 内的目标 |
| 主动 HTTP | 关闭 | 禁止 AI 主动发送 HTTP 请求 |
| Active WebSocket | 关闭 | 禁止 AI 创建和发送 WebSocket 会话 |
| Collaborator/OAST | 关闭 | 禁止 AI 创建或轮询 Collaborator client |
| Active Scanner | 关闭 | 禁止 AI 启动 Burp Scanner audit |
| 跨重启审计 | 关闭 | 审计默认只保存在当前 Burp 进程内 |

需要完整原始字节时，可由本地操作员切换到 `FULL_FIDELITY`。需要主动行为时，应先把目标加入 Burp suite scope，再单独开启相应能力。AI 输入中的 `force`、`unsafe` 等字段不能绕过这些本地策略。

## 能力概览

### HTTP 与证据

- `proxy_history_list`：搜索和分页读取 Proxy history。
- `site_map_list` / `site_map_get`：搜索 Site map 并取得完整 HTTP evidence。
- `operator_selection_list` / `operator_selection_get`：读取操作员通过 Burp 右键菜单显式暴露的 HTTP 消息。
- `http_exchange_get` / `http_exchange_search`：读取或搜索 request、response、headers、body 和 timing。
- `artifact_read`：为不支持 MCP resources 的客户端读取 artifact 或原始字节分块。
- `http_send`：发送原始 HTTP 请求并保留完整主动请求审计。
- `http_timing_compare`：对 baseline/probe 交错采样，比较 TTFB 或完整响应耗时。

### WebSocket

- `websocket_history_list` / `websocket_message_get`：读取 Proxy WebSocket history。
- `websocket_connect` / `websocket_send`：创建主动会话并发送文本或二进制帧。
- `websocket_receive` / `websocket_session_status` / `websocket_close`：增量接收、查询和关闭会话。

### Scanner

- `scanner_issue_list` / `scanner_issue_get`：读取 Scanner issue、marker、HTTP evidence 和关联 OAST。
- `scanner_audit_list` / `scanner_audit_start` / `scanner_audit_status` / `scanner_audit_cancel`：管理 Professional active audit task。

### Collaborator/OAST

- `collaborator_create` / `collaborator_generate_payload`：创建临时 client handle 和关联 payload，不暴露 secret key。
- `collaborator_poll` / `collaborator_wait`：增量取得 DNS、HTTP 和 SMTP interaction。

### MCP Resources

结构化证据和原始字节使用统一的 `burp://` resource：

```text
burp://artifact/{artifactId}
burp://artifact/{artifactId}/{side}/raw/{offset}/{length}
burp://artifact/{artifactId}/body/{side}/{offset}/{length}
```

EvidenceStore 默认使用 30 分钟 TTL、最多 500 项和 256 MiB 总预算；artifact ID 使用不可枚举随机值并绑定当前 Bearer principal。

## AI 操作审计

Burp 的 `MCP` 页签包含三个工作区：

- **服务概览**：服务状态、endpoint、Token、数据 profile、scope 和主动能力开关。
- **MCP 调用记录**：每次调用从“执行中”更新到“成功/失败”，可查看完整输入、实际输出、关联活动和异步事件。
- **AI 发包记录**：单独展示 AI 主动 HTTP 的请求、响应、状态、耗时和来源调用，并支持发送到 Repeater 或加入 Site map。

敏感值默认只在显示层遮罩，本地操作员可以显式查看完整内容。可选的跨重启审计使用当前 Bearer Token 派生的 AES-256-GCM 密钥，加密保存到：

```text
~/.burpsuitemcp/audit-v1.enc
```

MCP 服务只能审计客户端实际通过协议发送的 tool/resource 调用，无法看到 AI 客户端内部未传输的对话、推理或计划。

## Burp Edition 支持

| 能力 | Community | Professional |
|---|:---:|:---:|
| Proxy/Site map HTTP evidence | ✅ | ✅ |
| Operator selection | ✅ | ✅ |
| 主动 HTTP 与 timing compare | ✅ | ✅ |
| WebSocket history / Active WebSocket | ✅ | ✅ |
| Scanner issue / Active Scanner | — | ✅ |
| Collaborator/OAST | — | ✅ |

不受当前 Edition 支持的工具不会注册，而不是在每次调用时返回模糊错误。

## 安全边界

- listener 固定绑定 `127.0.0.1`，不支持 `0.0.0.0`、远程监听或内置 TLS。
- GET、POST 和 DELETE 请求都必须携带相同的 Bearer Token。
- Host 仅允许本地地址，并拒绝普通浏览器 Origin；不设置 wildcard CORS。
- 主动 HTTP、WebSocket 和 Scanner 在执行时重新检查 suite scope，并阻止把扩展自身 MCP listener 当作目标。
- 完整输入、输出和原始流量可能包含敏感数据；请谨慎启用 `FULL_FIDELITY` 和持久化审计。

发现安全问题时，请不要提交公开 Issue，请使用 GitHub Private Vulnerability Reporting。

## 当前边界

- 不提供旧式 HTTP+SSE 或内置 stdio transport。
- Montoya Repeater API 不能读取当前 tab；需要在 Repeater、Proxy、Site map 或消息编辑器中右键选择 `Expose selected HTTP message(s) to MCP`。
- Scanner 状态事件只在创建、查询、取消、过期或淘汰时记录，不会为了审计在后台持续轮询 Burp Scanner。
- 尚未提供逐次 approval、审计文件导入/导出，以及 MCP progress/cancellation 的完整集成。

## 技术栈与开发验证

- Java 17+
- Burp Montoya API `2025.10`，`provided` scope
- MCP Java SDK `2.0.0`
- Embedded Tomcat `11.0.24`
- Maven Wrapper `3.9.11`
- JUnit + ArchUnit

提交代码前执行完整验证：

```powershell
.\mvnw.cmd clean verify
```

测试覆盖 MCP initialize、tools/resources、Bearer/Host/Origin 安全检查、EvidenceStore、主动 HTTP/WebSocket、Scanner、OAST、完整调用审计和架构依赖边界。

## License

BurpSuiteMcp 使用 [MIT License](LICENSE)。
