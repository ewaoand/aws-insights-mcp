# 部署到 AWS Bedrock AgentCore Runtime

部署方式：把代码和依赖打成 ZIP，上传到 S3，由托管的 Python 3.12 运行时在 ARM64 上执行。

| 文件 | 作用 |
|---|---|
| `agentcore_entry.py` | Runtime 内的入口。在 `0.0.0.0:8000` 启动服务（路径 `/mcp`），并响应 `GET /ping` |
| `build-agentcore-zip.sh` | 把 linux/arm64 依赖和代码打到 ZIP 根目录 |
| `common.sh` | 共用的部署步骤：执行角色、令牌表、上传、创建或更新 Runtime、等待 READY |
| `deploy-insights.sh` | 部署脚本 |

## 部署前需要确认

- **部署所需的设置**：每个环境都要提供下列设置。可以把 `Deploy/env/example.sh` 复制为 `Deploy/env/<环境名>.sh`
  并填入实际的值，这个文件不会被提交；也可以用同名的环境变量提供，环境变量的优先级更高。
  `Deploy/env/example.sh` 里有每一项的说明。

  | 设置 | 含义 |
  |---|---|
  | `AGENTCORE_ACCOUNT` | 要部署到的 AWS 账号 ID |
  | `AGENTCORE_GATEWAY_ID` | Runtime 所经由的 AgentCore Gateway 的名称 |
  | `AGENTCORE_GATEWAY_URL` | 该网关对外的地址 |
  | `AGENTCORE_OBO_PROVIDER` | 网关用来代表用户换取令牌的凭据提供方 |
  | `AGENTCORE_ENTRA_DISCOVERY_URL` | 签发网关所转发令牌的身份提供方的发现文档地址 |
  | `INSIGHTS_ENTRA_APP_ID` | 本 MCP 服务在该身份提供方注册的应用 ID |
  | `AWS_SSO_START_URL` | IAM Identity Center 的起始地址 |
  | `AWS_SSO_REGION` | IAM Identity Center 实例所在的区域 |

- **Runtime 的入站认证**：脚本默认为 Runtime 配置 JWT 鉴权器，只接受本 MCP 的应用签发的令牌，
  并且请求必须经由 AgentCore Gateway 进来；`Authorization` 头加入白名单。
  用 `--no-authorizer` 可以改为 AWS IAM 认证，但那时服务收不到用户身份，`aws_sso_*` 工具会拒绝执行，
  只有请求头传密钥的方式可用。
- **凭证**：凭证来自环境（例如已扮演的部署角色），脚本不读取本地的 AWS profile。

## 经由网关访问（OBO）

用户身份由 AgentCore Gateway 带给 Runtime：网关用 OBO（代表用户换取令牌）取得本 MCP 的 Entra 应用令牌，
放进 `Authorization` 头；服务从令牌里读出用户。Runtime 本身不需要任何 Workload Identity 配置。

```
客户端 ──Bearer（网关应用的令牌）──> AgentCore Gateway
  ──OBO：换取本 MCP 的 Entra 应用令牌──> Runtime aws_insights_mcp
  ──Authorization: Bearer <该令牌>──> 服务从令牌里读出用户，按用户保存 IAM Identity Center 的令牌
```

- IAM Identity Center 的 access token 和 refresh token 存在 DynamoDB 表里（由执行角色读写），
  不放在 AgentCore Identity 的令牌库中。
- 本 MCP 的 Entra 应用需要在 Entra ID 里暴露 API，scope 为 `access_as_user`，
  并把网关的应用登记为该 scope 的已授权客户端应用。
- 客户端地址：`<网关对外地址>/mcp-aws-insights/invocations`，这是 AgentCore Runtime 类型 target 的固定调用路径。

## 使用

```bash
# 只打印计划和将要发送的 JSON，不调用 AWS
bash Deploy/deploy-insights.sh --env <环境名> --dry-run

# 只构建安装包
bash Deploy/build-agentcore-zip.sh

# 部署，并在网关上创建本 Runtime 的 target（已存在则不改动）
bash Deploy/deploy-insights.sh --env <环境名> --gateway-target
```

再次运行同一条命令即可部署新版本：Runtime 已存在时更新它。

## 脚本做了什么

1. 创建执行角色 `MCP-AwsInsights_agentcore_execution`（已存在则不改动；`--refresh-role-policies` 重新应用内联策略）。
   内联策略只允许写 AgentCore 的 CloudWatch 日志和读写令牌表。调用 IAM Identity Center 本身不需要 AWS 权限。
2. 创建 KMS 密钥 `alias/aws-insights-mcp-sso-tokens`（不存在时）。令牌在写入数据库之前用这个密钥加密；密钥策略允许本账号通过 IAM 策略授权使用，执行角色的内联策略只包含解密、生成数据密钥和查看密钥这三项权限。密钥按月收费，金额以中国区定价为准。
3. 创建令牌表 `aws-insights-mcp-sso-tokens-<env>`（按需计费，主键 `user_id`，`expires_at` 为 TTL，过期的用户记录自动清除）。
4. 上传 ZIP 到 `s3://agentcore-code-<账号>-cn-northwest-1/aws-insights-mcp/`。
5. 创建 Runtime `aws_insights_mcp`（不存在时），或更新它（已存在时），然后等待状态变为 `READY`。
6. 加了 `--gateway-target` 时，在网关上创建 target `mcp-aws-insights`：类型为 AgentCore Runtime，
   出站认证为 OBO（`TOKEN_EXCHANGE`），使用设置 `AGENTCORE_OBO_PROVIDER` 指定的凭据提供方，
   scope 为 `api://<本服务的应用 ID>/access_as_user`。

## 脚本不做的事

- **修改已有的网关 target**：target 已存在时保持原样。
- **Entra 应用的配置**（暴露 API、授权网关应用）。

## /ping

AgentCore 在 Runtime 变为 `READY` 之前会轮询 `GET /ping`，探针不带令牌，所以这个端点不校验身份。
返回内容固定为 `{"status":"Healthy","time_of_last_update":<进程启动的秒数>}`，其中时间在进程生命周期内不变，
服务本身只提供无状态的 streamable HTTP，不保持会话。
