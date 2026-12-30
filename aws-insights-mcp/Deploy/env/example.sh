# Settings of one deployment environment, for bash Deploy/deploy-insights.sh --env <name>.
#
# Copy this file to Deploy/env/<name>.sh and fill in your values; files in this
# directory other than the example are not committed. Each value can also be
# given as an environment variable named <NAME> or <NAME>_<NAME OF THE ENVIRONMENT
# IN UPPER CASE, - REPLACED BY _>; an environment variable wins over this file.

# ---- AWS -----------------------------------------------------------------------------------------------
# The ID of the AWS account the runtime is deployed to.
: "${AGENTCORE_ACCOUNT:=111122223333}"
# The AgentCore Gateway the runtime is reached through (its name).
: "${AGENTCORE_GATEWAY_ID:=my-gateway}"
# The public address of that gateway; the client address is <address>/mcp-aws-insights/invocations.
: "${AGENTCORE_GATEWAY_URL:=https://gateway.example.com}"
# The OAuth credential provider of the gateway that obtains tokens on behalf of the user.
: "${AGENTCORE_OBO_PROVIDER:=my-gateway-provider}"
# Optional: the region and the partition of the account (defaults: cn-northwest-1, aws-cn).
# : "${AGENTCORE_REGION:=us-east-1}"
# : "${AGENTCORE_PARTITION:=aws}"

# ---- Sign-in to the MCP server (the token the gateway obtains on behalf of the user) --------------------
# The OpenID Connect discovery document of the identity provider that signs those tokens.
: "${AGENTCORE_ENTRA_DISCOVERY_URL:=https://login.example.com/<tenant>/v2.0/.well-known/openid-configuration}"
# The ID of this MCP server's application at that identity provider. The application
# must expose the scope access_as_user and authorize the gateway's application for it.
: "${INSIGHTS_ENTRA_APP_ID:=00000000-0000-0000-0000-000000000000}"

# ---- Sign-in to IAM Identity Center (what the MCP server uses to obtain each user's AWS credentials) ------
# The start URL and the region of the IAM Identity Center instance.
: "${AWS_SSO_START_URL:=https://<instance>.awsapps.com/start}"
: "${AWS_SSO_REGION:=us-east-1}"
