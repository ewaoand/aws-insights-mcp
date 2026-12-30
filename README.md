# AWS Insights MCP

[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

一个只读的 [Model Context Protocol](https://modelcontextprotocol.io) 服务，让 AI 助手能够查询 AWS 的成本、监控、审计和安全状况：计费与成本管理、CloudWatch（指标、日志、告警）、CloudTrail Lake、安全检查，以及任意 AWS 服务的只读接口。

它为多用户环境设计：每个用户通过 AWS IAM Identity Center 登录，工具以该用户本人在指定账号下的权限运行，用户之间互不可见。

## 功能特性

- **多用户隔离**：每个请求都对应一个已登录的用户，工具使用该用户自己的权限，不共用任何凭证。
- **只读**：默认只使用 IAM Identity Center 中的 `ReadOnly` 角色；通用接口工具只允许执行 AWS 归类为只读的操作。
- **按次指定账号**：每次调用都带 `account_id`，可以在同一段对话里查询不同的 AWS 账号。
- **一次登录，长期使用**：登录状态保存在服务端并自动续期，用户不必每次重新登录。
- **登录信息安全保存**：令牌在写入数据库前用 AWS KMS 加密。
- **开箱即用的分析工具**：除了直接查询 AWS 接口，还提供跨服务汇总、统计分析和建议类工具，一次调用完成多步操作。
- **可部署到 AWS Bedrock AgentCore**：附带健康检查端点、打包脚本和部署脚本。

## 架构

```text
┌──────────────┐    MCP (HTTP)    ┌─────────────────────────────────────────────┐
│  MCP 客户端   │ ───────────────> │             AWS Insights MCP               │
│ (AI 助手等)   │                  │                                             │
└──────────────┘                  │  ┌───────────────────────────────────────┐  │
        │                         │  │ 凭证中间件                            │  │
        │ 登录（浏览器确认一次）    │  │  识别用户 · 读取 account_id / role_name │  │
        ▼                         │  │  换取该账号的临时密钥                  │  │
┌──────────────┐    设备码登录     │  └───────────────────────────────────────┘  │
│ IAM Identity │ <──────────────> │                                             │
│   Center     │                  │  ┌──────────────┐  ┌────────────┐  ┌──────┐ │
└──────────────┘                  │  │ 成本与计费    │  │ CloudWatch │  │ 安全 │ │
                                  │  │ CloudTrail   │  │            │  │ 检查 │ │
                                  │  └──────────────┘  └────────────┘  └──────┘ │
                                  │  ┌───────────────────────────────────────┐  │
                                  │  │ 通用只读接口工具 (aws_sso_exec_command) │  │
                                  │  └───────────────────────────────────────┘  │
                                  └───────────────────┬─────────────────────────┘
                                                      │ 临时密钥
                                   ┌──────────────────┴──────────────────┐
                                   │        AWS 账号（用户指定的账号）     │
                                   └─────────────────────────────────────┘

登录状态按用户保存在 DynamoDB（加密）中；服务运行时读取和更新它。
```

### 组成部分

下表中的路径都在 `aws-insights-mcp/` 目录下。

| 部分 | 位置 | 作用 |
|---|---|---|
| 服务入口 | `src/aws_insights_mcp/server.py` | 创建 MCP 服务、加入各组工具、提供 `/ping` 健康检查 |
| 凭证 | `src/aws_insights_mcp/credentials_context.py`、`credentials_middleware.py` | 从请求中识别用户，按 `account_id` 和 `role_name` 取得临时密钥，交给被调用的工具 |
| 调用参数 | `src/aws_insights_mcp/parameters.py` | 给每个需要凭证的工具加上 `account_id` 和 `role_name` 两个参数 |
| 登录 | `src/aws_insights_mcp/sign_in/` | IAM Identity Center 设备码登录、令牌续期与加密、按用户保存登录状态 |
| 通用只读接口工具 | `src/aws_insights_mcp/api.py` | 按服务名和操作名执行任意只读的 AWS 接口 |
| 工具定义 | `src/aws_insights_mcp/tools/` | 全部工具，按类别一个文件 |
| 各类工具的实现 | `src/aws_insights_mcp/billing/`、`cloudwatch/`、`cloudtrail/`、`security/` | 各类工具调用的 AWS 接口封装、数据处理和分析代码 |
| 部署文件 | `aws-insights-mcp/Deploy/` | AgentCore Runtime 的入口文件、打包脚本、部署脚本 |

### 登录流程

工具本身不等待用户完成登录。登录分为“发起”和“完成”两步，由用户之后的第一次调用完成：

```text
1. 调用 aws_sso_login      服务向 IAM Identity Center 发起设备码登录，返回一个确认链接
2. 用户打开链接并确认       浏览器中完成，服务端不参与
3. 用户之后的任意一次调用   服务用设备码向 IAM Identity Center 换取令牌并保存，登录生效
```

保存下来的访问令牌过期前，服务会自动续期。登录状态在用户最后一次使用 30 天后清除（可配置）。

### 凭证如何交给工具

```text
工具调用 { account_id: "111122223333", role_name?: "ReadOnly" }
  1. 从请求的登录令牌中识别用户
  2. 确认该用户在这个账号下拥有被允许的角色
  3. 向 IAM Identity Center 换取该角色的临时密钥（约 1 小时有效，服务内会短暂缓存）
  4. 把临时密钥交给工具；工具用它调用 AWS 接口
```

## 工具

启用登录后，服务一共提供 29 个工具。

### 登录与账号（4 个）

| 工具 | 作用 |
|---|---|
| `aws_sso_login` | 发起登录，返回确认链接和验证码 |
| `aws_sso_status` | 查看是否已登录、令牌到期时间 |
| `aws_sso_ls_accounts` | 列出可以使用的账号，以及在每个账号下可以使用的角色 |
| `aws_sso_logout` | 删除服务端保存的登录状态 |

### 通用只读接口（2 个）

| 工具 | 作用 |
|---|---|
| `aws_sso_exec_command` | 在指定账号里执行一个只读的 AWS 接口操作，覆盖 boto3 支持的所有服务 |
| `aws_readonly_api_operations` | 查看某个服务允许执行哪些操作、某个操作需要哪些参数 |

专用工具没有覆盖的查询，可以用 `aws_sso_exec_command`。它不接收命令行文本，而是分别给出服务名、操作名和 JSON 参数：

```json
{
  "account_id": "111122223333",
  "service": "ec2",
  "operation": "describe-instances",
  "parameters": {
    "filters": [{"name": "instance-state-name", "values": ["running"]}]
  }
}
```

服务名、操作名和参数名，AWS 文档的写法、boto3 的写法和下划线写法都可以。

**哪些操作允许执行**由一份清单决定。清单根据 AWS 发布的服务授权参考生成：一个操作涉及的所有 IAM 操作都必须是只读的，并且不读取数据内容（列出类的操作除外）。不在清单里的操作一律拒绝。清单覆盖 411 个服务、约 8400 个操作，保存在 `src/aws_insights_mcp/data/read_only_operations.json`，可以重新生成：

```bash
python scripts/build_readonly_operations.py
```

另有一份固定的拒绝清单，针对 AWS 归为只读、但会返回密钥或密码、会改变状态的操作，例如读取 EC2 的 Windows 密码、读取 SSM 参数值、接收 SQS 消息。可以用环境变量 `READONLY_API_DENIED` 追加，格式为 `服务.操作`，多个用逗号分隔。

### 成本与计费（7 个）

| 工具 | 作用 |
|---|---|
| `cost-explorer` | 从 Cost Explorer 查询历史成本和用量，带默认值和自动分页 |
| `aws-pricing` | 查询 AWS 服务的价格 |
| `free-tier-usage` | 免费额度的使用情况 |
| `rec-details` | 汇总多个服务的成本优化建议 |
| `session-sql` | 用 SQL 查询 `cost-explorer` 保存的结果 |
| `budgets` | 预算的执行情况 |
| `storage-lens` | 通过 Athena 查询 S3 Storage Lens 指标（会在 Athena 中创建它要查询的数据库和表） |

### CloudWatch 日志（5 个）

| 工具 | 作用 |
|---|---|
| `execute_log_insights_query` | 执行一条 Logs Insights 查询并等待结果 |
| `execute_cwl_insights_batch` | 跨多个日志组、账号和区域执行查询 |
| `analyze_log_group` | 分析日志组中的异常和常见消息模式 |
| `recommend_indexes_loggroup` | 为某个日志组推荐字段索引 |
| `recommend_indexes_account` | 找出整个账号里值得建立索引的日志组 |

### CloudWatch 指标与告警（5 个）

| 工具 | 作用 |
|---|---|
| `get_metric_data` | 查询指标数据，自动选择时间粒度 |
| `get_metric_metadata` | 查看指标的说明、单位和推荐的统计方式 |
| `analyze_metric` | 对指标做统计分析（趋势、季节性、数据密度） |
| `get_alarm_history` | 告警的历史记录和调查时间范围建议 |
| `get_recommended_metric_alarms` | 为指标推荐告警配置 |

### CloudTrail（1 个）

| 工具 | 作用 |
|---|---|
| `lake_query` | 在 CloudTrail Lake 上执行 SQL 查询并返回结果 |

### 安全检查（5 个）

| 工具 | 作用 |
|---|---|
| `CheckSecurityServices` | 检查各安全服务是否启用 |
| `GetSecurityFindings` | 汇总多个安全服务的发现项 |
| `CheckStorageEncryption` | 检查存储资源是否加密，并给出每个资源的结论 |
| `CheckNetworkSecurity` | 检查网络资源是否使用加密传输 |
| `ListServicesInRegion` | 列出某个区域正在使用的 AWS 服务 |

## 快速开始

### 环境要求

- Python 3.12
- 未启用登录时：一组可以访问 AWS 的凭证
- 启用登录时：IAM Identity Center 的起始地址和区域，以及保存登录状态的 DynamoDB 表和 KMS 密钥（本地运行可以用本地文件代替）

### 安装

```bash
cd aws-insights-mcp
python3.12 -m venv .venv
.venv/bin/pip install -r requirements.txt
```

### 接入 MCP 客户端（stdio）

在 MCP 客户端的配置里加入：

```json
{
  "mcpServers": {
    "aws-insights": {
      "command": "/path/to/aws-insights-mcp/.venv/bin/python",
      "args": ["/path/to/aws-insights-mcp/run.py"],
      "env": { "MCP_TRANSPORT": "stdio" }
    }
  }
}
```

### 以 HTTP 方式运行

```bash
.venv/bin/python run.py
```

服务默认监听 `0.0.0.0:8000`，MCP 地址为 `http://localhost:8000/mcp`（无状态的 streamable HTTP），健康检查地址为 `http://localhost:8000/ping`。

### 本地启用登录

在本地运行时，登录状态可以保存在本地文件中：

```bash
MCP_TRANSPORT=stdio \
AWS_SSO_START_URL=https://<你的 IAM Identity Center 起始地址> \
AWS_SSO_REGION=<区域> \
SSO_TOKEN_STORE=file \
.venv/bin/python run.py
```

启动后，在客户端里调用 `aws_sso_login`，打开返回的链接并确认，然后再次调用任意工具即可。

## 配置

### 登录

| 变量 | 说明 |
|---|---|
| `AWS_SSO_START_URL` | IAM Identity Center 的起始地址。与 `AWS_SSO_REGION` 都设置后启用登录 |
| `AWS_SSO_REGION` | IAM Identity Center 实例所在的区域 |
| `SSO_ALLOWED_ROLES` | 允许使用的角色，多个用逗号分隔。不设置时只允许 `ReadOnly`；设为 `*` 时允许用户拥有的所有角色 |
| `SSO_TOKEN_IDLE_HOURS` | 登录状态在最后一次使用后保留多少小时，默认 720（30 天） |

### 登录状态的保存位置

| 变量 | 说明 |
|---|---|
| `SSO_TOKEN_STORE` | `dynamodb` 或 `file`。以 HTTP 方式运行并启用登录时必须指定 |
| `SSO_TOKEN_STORE_TABLE` | DynamoDB 表名（主键 `user_id`） |
| `SSO_TOKEN_STORE_REGION` | 表所在的区域，默认取 `AWS_DEFAULT_REGION` 或 `AWS_REGION` |
| `SSO_TOKEN_KMS_KEY_ID` | 加密登录状态的 KMS 密钥，使用 DynamoDB 时必须指定 |
| `SSO_TOKEN_STORE_FILE` | 使用本地文件时的文件路径，默认 `~/.aws/mcp/aws-insights-sso-cache.json` |

### 服务

| 变量 | 说明 |
|---|---|
| `MCP_TRANSPORT` | `streamable-http`（默认）或 `stdio` |
| `MCP_HOST` / `MCP_PORT` | HTTP 监听地址，默认 `0.0.0.0:8000` |
| `LOG_LEVEL` | 日志级别，默认 `INFO` |
| `READONLY_API_DENIED` | 额外拒绝的操作，格式为 `服务.操作`，多个用逗号分隔 |

### 工具的两个参数

启用登录后，除了登录类工具，每个工具都接受以下参数：

| 参数 | 必填 | 说明 |
|---|---|---|
| `account_id` | 是 | 要操作的 AWS 账号的 12 位 ID |
| `role_name` | 否 | 在该账号下使用的角色。不传时使用配置顺序里第一个该用户拥有的被允许角色 |

## 安全说明

- **用户之间隔离**：每次调用都从请求的登录令牌中识别用户；登录状态、临时密钥都按用户区分。
- **只读**：默认只允许 `ReadOnly` 角色。通用接口工具只能执行只读清单里的操作。专用工具调用各自的只读接口，例外是 `storage-lens` 会在 Athena 中创建数据库和表。
- **令牌加密**：保存到 DynamoDB 的登录信息（OIDC 客户端密钥、访问令牌、刷新令牌、设备码）在写入前用 KMS 数据密钥加密，数据库里只有密文。
- **令牌不离开服务端**：工具的返回结果里不包含任何令牌或密钥。
- **访问有日志**：每次读取、写入和删除登录状态都会记录日志，日志里不记录令牌内容。
- **启用登录后，请求头里的 AWS 密钥会被忽略**，调用者不能用它绕过角色限制。
- **没有可信身份的请求会被拒绝**，工具不会使用服务自身的凭证运行。

### 关于用户身份的验证

以 HTTP 方式运行并启用登录时，服务从请求的 `Authorization` 头里读取用户的登录令牌。这个令牌需要已被验证，有两种方式：

| 方式 | 配置 |
|---|---|
| 由部署平台验证（例如 AgentCore Runtime 的 JWT 鉴权器） | `MCP_TRUST_RUNTIME_JWT=true` |
| 由本服务验证 | `MCP_JWT_JWKS_URL`（密钥地址）和 `MCP_JWT_AUDIENCE`（受众） |

两者都没有配置时，登录类工具会拒绝执行。

## 部署到 AWS Bedrock AgentCore Runtime

`Deploy/` 目录提供了打包和部署脚本：

```bash
# 构建安装包（linux/arm64）
bash Deploy/build-agentcore-zip.sh

# 查看部署计划，不调用 AWS
bash Deploy/deploy-insights.sh --env dev --dry-run
```

部署步骤、需要事先准备的配置和脚本的行为见 [部署说明](aws-insights-mcp/Deploy/README.md)。

## 开发

```bash
cd aws-insights-mcp
python3.12 -m venv .venv
.venv/bin/pip install -r requirements.txt pytest pytest-asyncio
.venv/bin/python -m pytest tests -q
```

## 目录结构

```text
.
├── README.md
├── LICENSE
└── aws-insights-mcp/            服务本体，也是部署时打包的目录
    ├── src/aws_insights_mcp/     服务代码，整个服务只有这一个 Python 包
    │   ├── server.py            服务入口
    │   ├── credentials_*.py     识别用户、按账号取得临时密钥
    │   ├── parameters.py        每个工具都带的 account_id 和 role_name 参数
    │   ├── sign_in/             登录、令牌加密和保存
    │   ├── api.py               通用只读接口工具
    │   ├── tools/               工具定义，按类别一个文件
    │   ├── billing/             成本与计费工具的实现
    │   ├── cloudwatch/          CloudWatch 工具的实现
    │   ├── cloudtrail/          CloudTrail 工具的实现
    │   ├── security/            安全检查工具的实现
    │   └── data/                允许执行的只读操作清单
    ├── Deploy/                  AgentCore Runtime 的入口文件、打包脚本、部署脚本
    ├── scripts/                 生成“允许执行的只读操作”清单的脚本
    ├── tests/                   测试
    ├── requirements.txt
    └── run.py                   本地启动入口
```

## 许可证

本项目基于 [Apache License 2.0](LICENSE) 发布。
