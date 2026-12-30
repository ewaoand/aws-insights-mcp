#!/usr/bin/env bash
# Deploy aws-insights-mcp to AWS Bedrock AgentCore Runtime as an MCP server.
#
# The runtime signs users in to IAM Identity Center itself: a user calls the
# aws_sso_login tool for a sign-in link, the server keeps the tokens in a DynamoDB
# table, and runs the Insights tools with each user's own role. No AWS credentials are
# configured on the runtime.
#
# Every setting of an environment is supplied by the deployer: as environment
# variables or in the local file Deploy/env/<environment>.sh (not committed).
# Deploy/env/example.sh lists them with explanations: the AWS account, the gateway
# and its public address, the gateway's credential provider, the identity provider
# that signs the tokens the gateway forwards, this MCP server's application there,
# and the IAM Identity Center start URL and region.
#
# Usage:
#   bash Deploy/deploy-insights.sh --env <name> [options]
#
# Required:
#   --env <name>                the environment to deploy to; there is no default
#
# AWS access: the credentials come from the environment (for example an assumed
# deploy role). No local AWS profile is used.
#
# The runtime is reached through the AgentCore Gateway. By default the script
# configures the runtime for it:
#   - a JWT authorizer that accepts tokens of this MCP's application at the
#     identity provider (INSIGHTS_ENTRA_APP_ID), issued to requests that come
#     through the gateway;
#   - the Authorization header on the request header allowlist.
# The gateway obtains that token on behalf of the user (OBO, scope
# api://<application>/access_as_user) and sends it in the Authorization header, so
# the server knows who is calling. The runtime needs no Workload Identity settings:
# the sign-in tokens are kept in the DynamoDB table, not in AgentCore Identity.
#
# Options:
#   --dry-run                 print the plan and the JSON that would be sent; call nothing
#   --yes                     skip the confirmation prompt
#   --role-only               only create / check the execution role and the token table
#   --role-arn ARN            use an existing execution role; never created, never modified
#   --refresh-role-policies   re-apply the inline policy to an existing role (it is also
#                             applied by itself when it lacks access to a resource of this deployment)
#   --zip PATH                upload this ZIP instead of building one
#   --bucket NAME             S3 bucket for the ZIP (default per env)
#   --gateway-target          also create the gateway target of the runtime (outbound OBO)
#                             when it does not exist; an existing target is left as it is
#   --authorizer-json JSON    use this JWT authorizer instead of the one built for the
#                             environment
#   --no-authorizer           no JWT authorizer: AWS IAM authentication. No user identity
#                             reaches the server and the sign-in tools refuse to run
#   -h, --help                show this help
#
# The runtime is created when it does not exist and updated when it does, so the
# same command deploys a new version of the source code.
#
# Needs: aws CLI v2 and jq; uv and zip for the build.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
# shellcheck source=common.sh
. "${REPO_ROOT}/Deploy/common.sh"

agentcore_deploy_insights "MCP-AwsInsights_agentcore_execution" "aws_insights_mcp" \
  "aws-insights-mcp - AWS observability and FinOps with IAM Identity Center sign-in" \
  "aws-insights-mcp" "aws-insights-mcp-sso-tokens" "$@"
