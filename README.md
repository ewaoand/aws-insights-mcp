# AWS Insights MCP

[![License](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

一个只读的 [Model Context Protocol](https://modelcontextprotocol.io)（MCP）服务。把它接入 AI 助手后，可以让助手替你查询 AWS 的费用、监控、审计和安全信息，整个过程不会修改任何 AWS 资源。

能查询的内容：

- **成本与计费**：历史费用和用量、服务价格、免费额度、预算、成本优化建议
- **CloudWatch**：日志查询与分析、指标数据与统计、告警历史与告警建议
- **CloudTrail**：在 CloudTrail Lake 上执行 SQL 查询
- **安全检查**：安全服务是否启用、安全发现项、存储加密、网络传输加密
- **其他 AWS 服务**：通过一个通用工具，执行任意只读的 AWS 接口查询，例如列出 EC2 实例或 IAM 角色

## 它是怎么工作的

这个服务可以同时为多个用户服务，每个用户只能看到和操作自己有权限的内容。

```text
① 用户登录一次            用户在本服务的对话里确认一次登录（浏览器里打开链接并确认）
                              │
② 调用工具并指定账号       AI 助手调用工具时带上要查询的 AWS 账号 ID
                              │
③ 用用户自己的权限查询     本服务用该用户在这个账号下的只读权限去查询 AWS，把结果返回
```

两个关键点：

- **用户用自己的权限查询。** 服务不会使用某个公共的高权限账号。用户在某个 AWS 账号下没有相应权限，就查不到那个账号的数据。
- **默认只读。** 服务默认只使用 IAM Identity Center 中名为 `ReadOnly` 的角色。通用工具只允许执行 AWS 归类为只读的操作。

本文后面会用到两个容易混淆的概念，先说明一下：

| 名称 | 是什么 | 谁签发 |
|---|---|---|
| 用户令牌 | 证明“是谁在调用本服务”，放在请求的 `Authorization` 头里 | 你的身份提供方（例如 Entra ID） |
| IAM Identity Center 登录凭证 | 证明“该用户已登录 IAM Identity Center”，服务用它换取 AWS 的临时密钥 | AWS IAM Identity Center |

用户令牌只用于识别用户。登录凭证由服务保存，不会返回给调用方。

## 三种运行方式

同一个启动脚本 `run.py`，通过环境变量 `MCP_TRANSPORT` 选择运行方式。

| 运行方式 | 适合什么情况 | 怎么启动 | 服务怎么知道用户是谁 | 登录凭证保存在哪里 |
|---|---|---|---|---|
| 本地运行（`stdio`） | 个人在自己的电脑上使用，配合 Claude Desktop、Claude Code 等 MCP 客户端 | 由 MCP 客户端启动 | 视为本地用户，不需要用户令牌 | 本地文件 |
| HTTP 服务（`streamable-http`，默认） | 服务独立运行，通过网络访问 | 命令行直接启动 | 需要请求带用户令牌 | DynamoDB |
| AWS Bedrock AgentCore Runtime | 在 AWS 上部署，供多人使用 | 用 `Deploy/` 目录里的脚本部署 | 由 AgentCore Gateway 把用户令牌传给服务 | DynamoDB（加密） |

如果既没有配置用户令牌的验证方式，也没有启用 IAM Identity Center 登录，服务仍然可以运行，但工具会使用请求头里带的 AWS 密钥，这种方式只适合在可信网络里临时使用。

## 快速开始（本地运行）

### 前提

- Python 3.12
- IAM Identity Center 的起始地址和所在区域。启用登录时需要，用于用户登录
- 如果不启用登录，需要一组可以访问 AWS 的密钥

### 安装

在 `aws-insights-mcp` 目录下执行：

```bash
cd aws-insights-mcp
python3.12 -m venv .venv
.venv/bin/pip install -r requirements.txt
```

### 配置 MCP 客户端

以 stdio 方式运行时，服务由 MCP 客户端启动，不需要手动启动。把下面这段加入 MCP 客户端的配置，并把路径、起始地址和区域换成你自己的：

```json
{
  "mcpServers": {
    "aws-insights": {
      "command": "/path/to/aws-insights-mcp/.venv/bin/python",
      "args": ["/path/to/aws-insights-mcp/run.py"],
      "env": {
        "MCP_TRANSPORT": "stdio",
        "AWS_SSO_START_URL": "https://<IAM Identity Center 起始地址>",
        "AWS_SSO_REGION": "<区域>",
        "SSO_TOKEN_STORE": "file"
      }
    }
  }
}
```

配置项的含义见后面的[配置](#配置)一节。

### 第一次使用

配置完成后重启 MCP 客户端，然后按下面的顺序操作：

1. **登录。** 让 AI 助手调用 `aws_sso_login`。它会返回一个链接和一个验证码。
2. **确认登录。** 在浏览器里打开这个链接，确认授权。
3. **查看可用账号。** 让 AI 助手调用 `aws_sso_ls_accounts`，它会列出你可以在其中使用 `ReadOnly` 角色的账号。
4. **开始查询。** 告诉 AI 助手要查询哪个账号，例如“查询账号 A 这个月的费用”。AI 助手调用工具时会带上账号 ID。

登录只需要做一次。之后登录状态会自动续期，直到连续 30 天没有使用（可以配置）。

## 以 HTTP 服务运行

不设置 `MCP_TRANSPORT` 时，服务以 HTTP 方式启动：

```bash
cd aws-insights-mcp
.venv/bin/python run.py
```

服务默认监听 `0.0.0.0:8000`：

| 地址 | 用途 |
|---|---|
| `http://localhost:8000/mcp` | MCP 接口 |
| `http://localhost:8000/ping` | 健康检查，不需要令牌 |

### 服务需要知道用户是谁

以 HTTP 方式运行并启用了登录时，每个请求都必须带上用户令牌，服务才能知道是哪个用户在调用。用户令牌必须经过验证，有两种方式：

| 方式 | 配置 | 适用情况 |
|---|---|---|
| 由前置的可信平台验证，服务直接信任传来的令牌 | `MCP_TRUST_RUNTIME_JWT=true` | 服务部署在 AgentCore Runtime 上，前面有 AgentCore Gateway 验证令牌 |
| 由本服务验证 | 设置 `MCP_JWT_JWKS_URL`（签名密钥的地址）和 `MCP_JWT_AUDIENCE`（令牌的受众）；建议同时设置 `MCP_JWT_ISSUER`（签发方），只接受该签发方签发的令牌 | 服务自己对接身份提供方 |

两种方式都没有配置时，登录类工具会拒绝执行。

第二种方式会信任所有传进来的令牌，所以不要把服务直接暴露在不可信的网络里。

## 工具

启用 IAM Identity Center 登录后，服务一共提供 29 个工具。不启用登录时，提供下表中除“登录与账号”“通用只读接口”之外的 23 个工具。

每次调用工具时，除了“登录与账号”这一组，都需要带上两个参数：

| 参数 | 是否必填 | 说明 |
|---|---|---|
| `account_id` | 必填 | 要查询的 AWS 账号的 12 位 ID |
| `role_name` | 可选 | 在该账号下使用的角色。不填时使用默认的 `ReadOnly` 角色 |

### 登录与账号（4 个）

| 工具 | 作用 |
|---|---|
| `aws_sso_login` | 发起登录，返回确认链接和验证码 |
| `aws_sso_status` | 查看是否已登录、登录凭证的到期时间 |
| `aws_sso_ls_accounts` | 列出可以使用的账号，以及在每个账号下可以使用的角色 |
| `aws_sso_logout` | 删除服务端保存的登录凭证 |

### 通用只读接口（2 个）

| 工具 | 作用 |
|---|---|
| `aws_sso_exec_command` | 在指定账号里执行一个只读的 AWS 接口操作 |
| `aws_readonly_api_operations` | 查看某个服务允许执行哪些操作、某个操作需要哪些参数 |

其他工具没有覆盖的查询，可以用 `aws_sso_exec_command`。它不接收命令行文本，而是分别给出服务名、操作名和 JSON 参数：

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
| `storage-lens` | 通过 Athena 查询 S3 Storage Lens 指标。它会在 Athena 中创建查询用的数据库和表 |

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

## 配置

所有配置都通过环境变量设置。

### 登录

| 变量 | 说明 |
|---|---|
| `AWS_SSO_START_URL` | IAM Identity Center 的起始地址。与 `AWS_SSO_REGION` 都设置后启用登录 |
| `AWS_SSO_REGION` | IAM Identity Center 所在的区域 |
| `SSO_ALLOWED_ROLES` | 允许使用的角色，多个用逗号分隔。不设置时只允许 `ReadOnly`；设为 `*` 时允许用户拥有的所有角色 |
| `SSO_TOKEN_IDLE_HOURS` | 登录凭证在最后一次使用后保留多少小时，默认 720（30 天） |

### 登录凭证的保存位置

| 变量 | 说明 |
|---|---|
| `SSO_TOKEN_STORE` | 保存方式：`file`（本地文件）或 `dynamodb`。以 HTTP 方式运行并启用登录时必须指定为 `dynamodb` |
| `SSO_TOKEN_STORE_FILE` | 使用本地文件时的路径，默认 `~/.aws/mcp/aws-insights-sso-cache.json` |
| `SSO_TOKEN_STORE_TABLE` | 使用 DynamoDB 时的表名。表的主键是 `user_id` |
| `SSO_TOKEN_STORE_REGION` | 表所在的区域，默认取 `AWS_DEFAULT_REGION` 或 `AWS_REGION` |
| `SSO_TOKEN_KMS_KEY_ID` | 加密登录凭证的 KMS 密钥。使用 DynamoDB 时必须指定 |

本地文件只靠文件权限保护，只有当前系统用户可以读取；DynamoDB 中的登录凭证经过 KMS 加密。

### 服务

| 变量 | 说明 |
|---|---|
| `MCP_TRANSPORT` | 运行方式：`streamable-http`（默认）或 `stdio` |
| `MCP_HOST`、`MCP_PORT` | HTTP 监听的地址和端口，默认 `0.0.0.0:8000` |
| `MCP_TRUST_RUNTIME_JWT` | 信任前置平台已验证的用户令牌，见“服务需要知道用户是谁”一节 |
| `MCP_JWT_JWKS_URL`、`MCP_JWT_AUDIENCE`、`MCP_JWT_ISSUER` | 见“服务需要知道用户是谁”一节 |
| `READONLY_API_DENIED` | 额外拒绝的操作，格式为 `服务.操作`，多个用逗号分隔 |
| `LOG_LEVEL` | 日志级别，默认 `INFO` |

## 安全说明

- **用户之间隔离**：登录凭证和 AWS 临时密钥都按用户分开保存，一个用户无法使用另一个用户的凭证。
- **只读**：默认只允许 `ReadOnly` 角色。通用工具只能执行只读清单里的操作。例外是 `storage-lens`，它会在 Athena 中创建数据库和表。
- **登录凭证加密**：保存到 DynamoDB 的内容在写入前用 KMS 加密，数据库里只有密文。
- **凭证不会返回给调用方**：工具的返回结果里不包含任何登录凭证或 AWS 密钥。
- **有访问日志**：每次读取、写入和删除登录凭证都会记录日志，日志里不记录凭证内容。
- **启用登录后，请求头里的 AWS 密钥会被忽略**，调用者不能用它绕过角色限制。
- **无法识别用户的请求会被拒绝**，工具不会改用服务自身的凭证运行。

## 部署到 AWS Bedrock AgentCore Runtime

`Deploy/` 目录提供了打包和部署脚本：

```bash
cd aws-insights-mcp

# 构建安装包（linux/arm64）
bash Deploy/build-agentcore-zip.sh

# 查看部署计划，不调用 AWS
bash Deploy/deploy-insights.sh --env <环境名> --dry-run
```

部署前需要准备的环境配置、脚本的行为，以及部署后的客户端地址，见[部署说明](aws-insights-mcp/Deploy/README.md)。

## 开发

在 `aws-insights-mcp` 目录下执行：

```bash
python3.12 -m venv .venv
.venv/bin/pip install -r requirements.txt pytest pytest-asyncio
.venv/bin/python -m pytest tests -q
```

## 目录结构

```text
.
├── README.md
├── LICENSE
└── aws-insights-mcp/            服务本体
    ├── src/aws_insights_mcp/     服务代码，整个服务只有这一个 Python 包
    │   ├── server.py            服务入口
    │   ├── credentials_*.py     识别用户、取得 AWS 临时密钥
    │   ├── parameters.py        工具的 account_id 和 role_name 参数
    │   ├── sign_in/             IAM Identity Center 登录、登录凭证的加密和保存
    │   ├── api.py               通用只读接口工具
    │   ├── tools/               各类工具的定义，一类一个文件
    │   ├── billing/             成本与计费工具的实现
    │   ├── cloudwatch/          CloudWatch 工具的实现
    │   ├── cloudtrail/          CloudTrail 工具的实现
    │   ├── security/            安全检查工具的实现
    │   └── data/                允许执行的只读操作清单
    ├── Deploy/                  AgentCore Runtime 的入口文件、打包脚本、部署脚本
    ├── scripts/                 生成“允许执行的只读操作”清单的脚本
    ├── tests/                   测试
    ├── requirements.txt
    └── run.py                   启动脚本
```

## 许可证

本项目基于 [Apache License 2.0](LICENSE) 发布。
