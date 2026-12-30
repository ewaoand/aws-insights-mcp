#!/usr/bin/env bash
# Shared steps for deploying aws-insights-mcp to AWS Bedrock AgentCore Runtime.
#
# This file is sourced by deploy-insights.sh; do not run it. The flow: an execution
# role that is created only when it is missing, the ZIP uploaded to S3, the runtime created when it is new or
# updated when it exists, and a wait for READY. On top of that it creates the
# DynamoDB table that keeps the users' IAM Identity Center tokens.

# Settings of the deployment. Without a region the AWS CLI talks to the global
# endpoints, so the region is set before the first AWS call.
AGENTCORE_REGION="${AGENTCORE_REGION:-cn-northwest-1}"
AGENTCORE_PARTITION="${AGENTCORE_PARTITION:-aws-cn}"
export AWS_DEFAULT_REGION="$AGENTCORE_REGION"

AGENTCORE_REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
AGENTCORE_ROLE_POLICY_NAME="agentcore-runtime-and-token-store"
AGENTCORE_ROLE_TRUST_JSON='{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"bedrock-agentcore.amazonaws.com"},"Action":"sts:AssumeRole"}]}'
AGENTCORE_NETWORK_JSON='{"networkMode":"PUBLIC"}'
AGENTCORE_PROTOCOL_JSON='{"serverProtocol":"MCP"}'
AGENTCORE_LIFECYCLE_JSON='{"idleRuntimeSessionTimeout":120,"maxLifetime":7200}'
AGENTCORE_METADATA_JSON='{"requireMMDSV2":true}'
AGENTCORE_ZIP_PATH="/tmp/aws-insights-mcp-agentcore/aws-insights-mcp.zip"

# Name of the gateway target; gateway target names may not contain underscores.
AGENTCORE_TARGET_NAME="mcp-aws-insights"

# ---- settings of one environment --------------------------------------------------------
# A deployment needs the settings listed in Deploy/env/example.sh. Each is read
# from the environment variable <NAME>_<ENVIRONMENT> or <NAME>, or from the local
# file Deploy/env/<environment>.sh when it exists (that file is not committed).
AGENTCORE_ENV_UPPER=""

# The value of setting ``$1`` for the environment being deployed.
agentcore_setting() {
  eval "printf '%s' \"\${$1_${AGENTCORE_ENV_UPPER}:-\${$1:-}}\""
}

# The value of the required setting ``$1``; stops the deployment when it is missing.
agentcore_require() {
  local value
  value="$(agentcore_setting "$1")"
  [ -n "$value" ] || agentcore_die \
    "$1${AGENTCORE_ENV_UPPER:+_$AGENTCORE_ENV_UPPER} is not set: $2 (an environment variable, or Deploy/env/<environment>.sh)"
  printf '%s' "$value"
}

# The JWT authorizer of the runtime: tokens of the given Entra application, and
# only when the request comes through the given gateway.
agentcore_authorizer_json() {
  jq -cn --arg discovery "$discovery_url" --arg app "$1" --arg gateway "$2" \
    '{customJWTAuthorizer:{discoveryUrl:$discovery,
      allowedAudience:["api://\($app)",$app],
      allowedWorkloadConfiguration:{hostingEnvironments:[{arn:$gateway}]}}}'
}

# Write the role's inline policy only when needed: when it is missing, when it does
# not give access to a resource this deployment uses (a new KMS key, a renamed table),
# or when the caller asked for it with --refresh-role-policies. An existing policy
# that already fits is left as it is.
agentcore_ensure_role_policy() {
  local role_name="$1" policy_json="$2" refresh="$3" current
  current="$(aws iam get-role-policy --role-name "$role_name" \
    --policy-name "$AGENTCORE_ROLE_POLICY_NAME" --query PolicyDocument --output json 2>/dev/null)" || current=""
  local needed="" resource
  for resource in $(printf '%s' "$policy_json" | jq -r '.Statement[].Resource | if type == "array" then .[] else . end'); do
    case "$current" in *"$resource"*) ;; *) needed="$needed $resource" ;; esac
  done
  if [ "$refresh" = 1 ]; then
    echo "==> Role ${role_name} exists; re-applying its inline policy"
  elif [ -z "$needed" ]; then
    echo "==> Role ${role_name} exists; its inline policy already fits, leaving it as it is"
    return
  else
    echo "==> Role ${role_name} exists; updating its inline policy, which lacked access to:$needed"
  fi
  aws iam put-role-policy --role-name "$role_name" \
    --policy-name "$AGENTCORE_ROLE_POLICY_NAME" --policy-document "$policy_json"
}

# The credential provider ARN of an OBO provider in this account.
agentcore_provider_arn() {
  echo "arn:${AGENTCORE_PARTITION}:bedrock-agentcore:${AGENTCORE_REGION}:$1:token-vault/default/oauth2credentialprovider/$2"
}

# Create the gateway target of the runtime when it does not exist.
# The target calls the runtime with a token obtained on behalf of the user.
agentcore_ensure_gateway_target() {
  local gateway_id="$1" provider_arn="$2" scope="$3" runtime_arn="$4" account="$5"
  local existing_id=""
  existing_id="$(aws bedrock-agentcore-control list-gateway-targets --gateway-identifier "$gateway_id" \
    --query "items[?name=='${AGENTCORE_TARGET_NAME}'].targetId" \
    --output text | tr '\t' '\n' | grep -v -E '^(None)?$' | head -1 || true)"
  if [ -n "$existing_id" ]; then
    echo "==> Gateway target ${AGENTCORE_TARGET_NAME} already exists (${existing_id}); leaving it as it is"
    return
  fi
  echo "==> Creating gateway target ${AGENTCORE_TARGET_NAME} on ${gateway_id}"
  aws bedrock-agentcore-control create-gateway-target \
    --gateway-identifier "$gateway_id" \
    --name "$AGENTCORE_TARGET_NAME" \
    --description "aws_insights_mcp runtime via OBO. Clients call /${AGENTCORE_TARGET_NAME}/invocations" \
    --target-configuration "{\"http\":{\"agentcoreRuntime\":{\"arn\":\"${runtime_arn}\",\"qualifier\":\"DEFAULT\"}}}" \
    --credential-provider-configurations "[{\"credentialProviderType\":\"OAUTH\",\"credentialProvider\":{\"oauthCredentialProvider\":{\"providerArn\":\"${provider_arn}\",\"scopes\":[\"${scope}\"],\"customParameters\":{\"requested_token_use\":\"on_behalf_of\"},\"grantType\":\"TOKEN_EXCHANGE\"}}}]"
}

# OBO needs the application to expose the scope and to allow the gateway to use it.
agentcore_print_obo_prerequisites() {
  cat <<EOF
    Before the sign-in works through the gateway, in Entra ID for application ${1}:
      1. Expose an API with the scope "access_as_user".
      2. Add the gateway's application as an authorized client application for that scope.
EOF
}

agentcore_die() { echo "!! $*" >&2; exit 1; }

# Print the header comment of the calling script (it ends at "set -euo pipefail").
agentcore_usage() { sed -n '2,/^set -euo pipefail/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//'; }

# Print the direct-code artifact JSON for a ZIP at s3://BUCKET/KEY.
agentcore_artifact_json() {
  jq -cn --arg bucket "$1" --arg key "$2" \
    '{codeConfiguration:{code:{s3:{bucket:$bucket,prefix:$key}},runtime:"PYTHON_3_12",entryPoint:["agentcore_entry.py"]}}'
}

agentcore_role_exists() { aws iam get-role --role-name "$1" >/dev/null 2>&1; }

# The inline policy of the execution role: CloudWatch logs and the token store table.
agentcore_role_policy_json() {
  jq -cn \
    --arg logs "arn:${AGENTCORE_PARTITION}:logs:${AGENTCORE_REGION}:$1:log-group:/aws/bedrock-agentcore/*" \
    --arg table "arn:${AGENTCORE_PARTITION}:dynamodb:${AGENTCORE_REGION}:$1:table/$2" \
    --arg key "$3" \
    '{Version:"2012-10-17",Statement:[
       {Effect:"Allow",Action:["logs:CreateLogGroup","logs:CreateLogStream","logs:PutLogEvents"],Resource:$logs},
       {Effect:"Allow",Action:["dynamodb:GetItem","dynamodb:PutItem","dynamodb:DeleteItem","dynamodb:DescribeTable"],Resource:$table},
       {Effect:"Allow",Action:["kms:Decrypt","kms:GenerateDataKey","kms:DescribeKey"],Resource:$key}]}'
}

# The KMS key that encrypts the sign-ins kept in the token store. It is created when
# it does not exist and its ARN is printed.
agentcore_ensure_key() {
  local account="$1" alias_name="alias/aws-insights-mcp-sso-tokens" key_id=""
  key_id="$(aws kms list-aliases --query "Aliases[?AliasName=='${alias_name}'].TargetKeyId" \
    --output text | tr '\t' '\n' | grep -v -E '^(None)?$' | head -1 || true)"
  if [ -z "$key_id" ]; then
    echo "==> Creating KMS key ${alias_name}" >&2
    local policy
    policy="$(jq -cn --arg root "arn:${AGENTCORE_PARTITION}:iam::${account}:root" \
      '{Version:"2012-10-17",Statement:[{Sid:"Account administration and use through IAM policies",
        Effect:"Allow",Principal:{AWS:$root},Action:"kms:*",Resource:"*"}]}')"
    key_id="$(aws kms create-key --description "Encrypts the IAM Identity Center sign-ins of aws-insights-mcp" \
      --policy "$policy" --query KeyMetadata.KeyId --output text)"
    aws kms create-alias --alias-name "$alias_name" --target-key-id "$key_id"
  else
    echo "==> KMS key ${alias_name} exists" >&2
  fi
  echo "arn:${AGENTCORE_PARTITION}:kms:${AGENTCORE_REGION}:${account}:key/${key_id}"
}

# Create the token store table when it does not exist, with a time-to-live on expires_at.
agentcore_ensure_table() {
  local table="$1"
  if aws dynamodb describe-table --table-name "$table" --query table.tableArn --output text >/dev/null 2>&1; then
    echo "==> Table ${table} exists"
    return
  fi
  echo "==> Creating table ${table}"
  aws dynamodb create-table --table-name "$table" --billing-mode PAY_PER_REQUEST \
    --attribute-definitions AttributeName=user_id,AttributeType=S \
    --key-schema AttributeName=user_id,KeyType=HASH \
    --tags '[{"Key":"Application","Value":"aws-insights-mcp"}]' \
    --query table.tableArn --output text >/dev/null
  aws dynamodb wait table-exists --table-name "$table"
  aws dynamodb update-time-to-live --table-name "$table" \
    --time-to-live-specification "Enabled=true,AttributeName=expires_at" >/dev/null
  echo "==> Table created; waiting for the time-to-live change to apply"
  sleep 20
}

# Poll the runtime until it is READY; exit 1 on a failure or a timeout.
agentcore_wait_ready() {
  local runtime_id="$1" status="" final="" i
  for i in $(seq 1 45); do
    status="$(aws bedrock-agentcore-control get-agent-runtime --agent-runtime-id "$runtime_id" \
      --query status --output text)"
    echo "$(date +%H:%M:%S) ${runtime_id}: ${status}"
    case "$status" in READY|*FAILED) final="$status"; break ;; esac
    sleep 20
  done
  if [ "$final" != "READY" ]; then
    echo "!! runtime not ready (status=${final:-timeout})" >&2
    aws bedrock-agentcore-control get-agent-runtime --agent-runtime-id "$runtime_id" \
      --query '{status: status, version: agentRuntimeVersion, failureReason: failureReason}' \
      --output json >&2
    exit 1
  fi
}

agentcore_deploy_insights() {
  local role_name="$1" runtime_name="$2" description="$3" prefix="$4" table_prefix="$5"
  shift 5

  local env_name="" role_arn="" bucket="" zip_path="" authorizer_json=""
  local dry_run=0 assume_yes=0 role_only=0 refresh_policies=0 manage_role=1
  local no_authorizer=0 gateway_target=0
  while [ $# -gt 0 ]; do
    case "$1" in
      --env) env_name="${2:-}"; shift 2 ;;
      --dry-run) dry_run=1; shift ;;
      --yes) assume_yes=1; shift ;;
      --role-only) role_only=1; shift ;;
      --role-arn) role_arn="${2:-}"; manage_role=0; shift 2 ;;
      --refresh-role-policies) refresh_policies=1; shift ;;
      --zip) zip_path="${2:-}"; shift 2 ;;
      --bucket) bucket="${2:-}"; shift 2 ;;
      --authorizer-json) authorizer_json="${2:-}"; shift 2 ;;
      --no-authorizer) no_authorizer=1; shift ;;
      --gateway-target) gateway_target=1; shift ;;
      -h|--help) agentcore_usage; exit 0 ;;
      *) agentcore_die "unknown argument: $1 (see --help)" ;;
    esac
  done

  # ---- environment -------------------------------------------------------------------
  [[ "$env_name" =~ ^[A-Za-z][A-Za-z0-9_-]*$ ]] \
    || agentcore_die "--env must be a name of letters, digits, - or _ (see --help)"
  AGENTCORE_ENV_UPPER="$(printf '%s' "$env_name" | tr '[:lower:]-' '[:upper:]_')"
  local env_file="${AGENTCORE_REPO_ROOT}/Deploy/env/${env_name}.sh"
  if [ -f "$env_file" ]; then
    echo "==> Reading the settings of ${env_name} from ${env_file}"
    # shellcheck source=/dev/null
    . "$env_file"
  fi
  local account="" start_url="" sso_region="" table=""
  local gateway_id="" gateway_url="" provider="" app_id=""
  account="$(agentcore_require AGENTCORE_ACCOUNT "the ID of the AWS account to deploy to")"
  gateway_id="$(agentcore_require AGENTCORE_GATEWAY_ID "the name of the AgentCore Gateway the runtime is reached through")"
  gateway_url="$(agentcore_require AGENTCORE_GATEWAY_URL "the public address of that gateway")"
  provider="$(agentcore_require AGENTCORE_OBO_PROVIDER "the OAuth credential provider of the gateway for on-behalf-of access")"
  app_id="$(agentcore_require INSIGHTS_ENTRA_APP_ID "the ID of this MCP server's Entra application")"
  start_url="$(agentcore_require AWS_SSO_START_URL "the start URL of the IAM Identity Center instance")"
  sso_region="$(agentcore_require AWS_SSO_REGION "the region of the IAM Identity Center instance")"
  # One token table per environment.
  table="${table_prefix}-${env_name}"

  discovery_url="$(agentcore_require AGENTCORE_ENTRA_DISCOVERY_URL \
    "the discovery document of the identity provider that signs the user tokens")"

  # ---- inbound authentication and outbound OBO ------------------------------------------
  # The runtime is reached through the gateway. The gateway obtains, on behalf of
  # the user, a token for this MCP's Entra application and sends it in the
  # Authorization header; the runtime's JWT authorizer verifies that token.
  local gateway_arn="arn:${AGENTCORE_PARTITION}:bedrock-agentcore:${AGENTCORE_REGION}:${account}:gateway/${gateway_id}"
  local obo_scope="api://${app_id}/access_as_user"
  if [ "$no_authorizer" = 1 ] && { [ -n "$authorizer_json" ] || [ "$gateway_target" = 1 ]; }; then
    agentcore_die "--no-authorizer cannot be combined with --authorizer-json or --gateway-target"
  fi
  if [ -z "$authorizer_json" ] && [ "$no_authorizer" = 0 ]; then
    authorizer_json="$(agentcore_authorizer_json "$app_id" "$gateway_arn")"
  fi

  if [ -n "$role_arn" ]; then
    role_name="${role_arn##*/}"
  else
    role_arn="arn:${AGENTCORE_PARTITION}:iam::${account}:role/${role_name}"
  fi
  : "${bucket:=agentcore-code-${account}-${AGENTCORE_REGION}}"

  if ! [[ "$runtime_name" =~ ^[A-Za-z][A-Za-z0-9_]*$ ]]; then
    agentcore_die "runtime name may only contain letters, digits and underscore: $runtime_name"
  fi
  command -v jq >/dev/null || agentcore_die "jq is required"
  if [ -n "$authorizer_json" ]; then
    echo "$authorizer_json" | jq -e . >/dev/null 2>&1 || agentcore_die "--authorizer-json is not valid JSON"
  fi

  # The sign-in tools trust the bearer token only when the runtime has a JWT
  # authorizer that verified it.
  local trust_jwt="false"
  if [ -n "$authorizer_json" ]; then trust_jwt="true"; fi

  # The KMS key is created by the real run, after the plan is printed; until then
  # its ARN is a placeholder in the plan and in the dry run.
  kms_key_arn="${AGENTCORE_KMS_KEY_ARN:-arn:${AGENTCORE_PARTITION}:kms:${AGENTCORE_REGION}:${account}:key/<created-by-this-script>}"
  local env_json
  env_json="$(jq -cn \
    --arg start_url "$start_url" --arg sso_region "$sso_region" \
    --arg table "$table" --arg region "$AGENTCORE_REGION" --arg trust "$trust_jwt" \
    --arg key_arn "${kms_key_arn}" --arg idle_hours "${SSO_TOKEN_IDLE_HOURS:-720}" \
    --arg allowed_roles "${SSO_ALLOWED_ROLES:-}" \
    '{AWS_SSO_START_URL:$start_url, AWS_SSO_REGION:$sso_region,
      SSO_TOKEN_STORE:"dynamodb", SSO_TOKEN_STORE_TABLE:$table, SSO_TOKEN_STORE_REGION:$region,
      SSO_TOKEN_KMS_KEY_ID:$key_arn, SSO_TOKEN_IDLE_HOURS:$idle_hours,
      MCP_TRUST_RUNTIME_JWT:$trust, LOG_LEVEL:"INFO"}
    | (if $allowed_roles != "" then . + {SSO_ALLOWED_ROLES:$allowed_roles} else . end)')"
  local role_policy_json
  role_policy_json="$(agentcore_role_policy_json "$account" "$table" "$kms_key_arn")"

  echo "==> Plan"
  echo "    environment      : ${env_name} (account ${account}, ${AGENTCORE_REGION})"
  echo "    runtime name     : ${runtime_name}  (created when new, updated when it exists)"
  echo "    execution role   : ${role_arn}"
  if [ "$manage_role" = 1 ]; then
    echo "                       (created if it does not exist)"
  else
    echo "                       (existing role, used as is)"
  fi
  echo "    token store      : DynamoDB table ${table} (created if it does not exist)"
  echo "    encryption       : KMS key alias/aws-insights-mcp-sso-tokens (created if it does not exist);"
  echo "                       the stored sign-ins are encrypted before they are written"
  echo "    SSO start URL    : ${start_url} (${sso_region})"
  if [ -n "$authorizer_json" ]; then
    echo "    gateway          : ${gateway_id}  (requests reach the runtime through it)"
    echo "    outbound OBO     : provider ${provider}, scope ${obo_scope}"
    echo "    client address   : ${gateway_url}/${AGENTCORE_TARGET_NAME}/invocations"
    echo "    gateway target   : $( [ "$gateway_target" = 1 ] && echo "created when it does not exist" || echo "not changed by this run (add --gateway-target to create it)")"
  fi
  if [ -n "$authorizer_json" ]; then
    echo "    inbound auth     : custom JWT authorizer; bearer tokens are trusted as user identities"
  else
    echo "    inbound auth     : AWS IAM. No user identity reaches the server and the"
    echo "                       sign-in tools refuse to run; only request-header credentials work."
  fi
  echo "    S3               : s3://${bucket}/${prefix}/"
  echo "    package          : ${zip_path:-<build from this checkout>}"
  echo "    runtime variables:"
  echo "$env_json" | jq . | sed 's/^/      /'

  if [ "$dry_run" = 1 ]; then
    echo
    echo "==> --dry-run: nothing was built or called. JSON that would be sent:"
    echo "--- environmentVariables"
    echo "$env_json" | jq .
    echo "--- authorizerConfiguration"
    if [ -n "$authorizer_json" ]; then echo "$authorizer_json" | jq .; else echo "(none: the runtime uses AWS IAM authentication)"; fi
    echo "--- credentialProviderConfigurations (the gateway target, created only with --gateway-target)"
    if [ -n "$authorizer_json" ] && [ "$gateway_target" = 1 ]; then
      jq -cn --arg arn "$(agentcore_provider_arn "$account" "$provider")" --arg scope "$obo_scope" \
        '[{credentialProviderType:"OAUTH",credentialProvider:{oauthCredentialProvider:{providerArn:$arn,scopes:[$scope],customParameters:{requested_token_use:"on_behalf_of"},grantType:"TOKEN_EXCHANGE"}}}]' | jq .
    else
      echo "(not created by this run)"
    fi
    echo "--- requestHeaderConfiguration"
    if [ -n "$authorizer_json" ]; then echo '{"requestHeaderAllowlist":["Authorization"]}' | jq .; else echo "(none)"; fi
    echo "--- agentRuntimeArtifact"
    agentcore_artifact_json "$bucket" "${prefix}/aws-insights-mcp-<sha>-<timestamp>.zip" | jq .
    if [ "$manage_role" = 1 ]; then
      echo "--- role ${role_name}: trust policy (only created when the role does not exist yet)"
      echo "$AGENTCORE_ROLE_TRUST_JSON" | jq .
      echo "--- role ${role_name}: inline policy ${AGENTCORE_ROLE_POLICY_NAME}"
      echo "$role_policy_json" | jq .
    fi
    exit 0
  fi

  # ---- AWS identity ------------------------------------------------------------------
  command -v aws >/dev/null || agentcore_die "aws CLI is required"
  local caller=""
  caller="$(aws sts get-caller-identity --query Account --output text)" \
    || agentcore_die "cannot call AWS: no valid credentials in the environment"
  [ "$caller" = "$account" ] \
    || agentcore_die "wrong account: credentials are for ${caller} but --env ${env_name} is ${account}"

  if [ "$assume_yes" != 1 ]; then
    local answer=""
    printf "Deploy to %s now? [y/N] " "$env_name"
    read -r answer
    case "$answer" in y|Y|yes) ;; *) agentcore_die "aborted" ;; esac
  fi

  # ---- KMS key, execution role and token store ------------------------------------------
  # The key must exist before the role policy can name it.
  kms_key_arn="$(agentcore_ensure_key "$account")"
  AGENTCORE_KMS_KEY_ARN="$kms_key_arn"
  role_policy_json="$(agentcore_role_policy_json "$account" "$table" "$kms_key_arn")"
  if [ "$manage_role" = 1 ]; then
    if agentcore_role_exists "$role_name"; then
      agentcore_ensure_role_policy "$role_name" "$role_policy_json" "$refresh_policies"
    else
      echo "==> Creating role ${role_name}"
      aws iam create-role --role-name "$role_name" \
        --assume-role-policy-document "$AGENTCORE_ROLE_TRUST_JSON" \
        --description "Execution role of the ${runtime_name} AgentCore runtime" >/dev/null
      aws iam put-role-policy --role-name "$role_name" \
        --policy-name "$AGENTCORE_ROLE_POLICY_NAME" --policy-document "$role_policy_json"
      aws iam wait role-exists --role-name "$role_name"
      echo "==> Role created; waiting 15s for IAM to propagate"
      sleep 15
    fi
  else
    agentcore_role_exists "$role_name" \
      || agentcore_die "role ${role_name} was not found (or cannot be read) in account ${account}"
    echo "==> Role ${role_name}: existing role, used as is"
  fi
  env_json="$(jq -c --arg key_arn "$kms_key_arn" '.SSO_TOKEN_KMS_KEY_ID=$key_arn' <<<"$env_json")"
  agentcore_ensure_table "$table"

  if [ "$role_only" = 1 ]; then
    echo "==> --role-only: role and token store are ready, stopping before build and deploy."
    exit 0
  fi

  # ---- package + upload --------------------------------------------------------------
  if [ -z "$zip_path" ]; then
    bash "${AGENTCORE_REPO_ROOT}/Deploy/build-agentcore-zip.sh"
    zip_path="$AGENTCORE_ZIP_PATH"
  fi
  [ -f "$zip_path" ] || agentcore_die "package not found: $zip_path"
  local sha="" s3_key=""
  sha="$(git -C "$AGENTCORE_REPO_ROOT" rev-parse --short=8 HEAD 2>/dev/null || echo nogit)"
  git -C "$AGENTCORE_REPO_ROOT" diff --quiet 2>/dev/null || sha="${sha}-dirty"
  s3_key="${prefix}/aws-insights-mcp-${sha}-$(date +%Y%m%d%H%M%S).zip"
  echo "==> Uploading to s3://${bucket}/${s3_key}"
  aws s3 cp "$zip_path" "s3://${bucket}/${s3_key}"

  local artifact_json
  artifact_json="$(agentcore_artifact_json "$bucket" "$s3_key")"

  # With a JWT authorizer the Authorization header is also allowlisted: without an
  # allowlist entry it does not reach the server, and AWS accepts allowlisting
  # Authorization only together with a JWT authorizer.
  local -a authorizer_args=()
  if [ -n "$authorizer_json" ]; then
    authorizer_args=(--authorizer-configuration "$authorizer_json"
      --request-header-configuration '{"requestHeaderAllowlist":["Authorization"]}')
  fi

  # ---- create or update --------------------------------------------------------------
  local runtime_id=""
  runtime_id="$(aws bedrock-agentcore-control list-agent-runtimes \
    --query "agentRuntimes[?agentRuntimeName=='${runtime_name}'].agentRuntimeId" \
    --output text | tr '\t' '\n' | grep -v -E '^(None)?$' | head -1 || true)"

  # An existing runtime is always updated in place, never deleted and recreated.
  if [ -n "$runtime_id" ]; then
    status="$(aws bedrock-agentcore-control get-agent-runtime --agent-runtime-id "$runtime_id" \
      --query status --output text)"
    case "$status" in
      READY) ;;
      *FAILED)
        echo "==> Runtime ${runtime_name} (${runtime_id}) is ${status}); updating it in place"
        ;;
      *)
        echo "==> Runtime ${runtime_name} (${runtime_id}) is ${status}); waiting for it to be ready before updating"
        agentcore_wait_ready "$runtime_id"
        ;;
    esac
  fi

  if [ -n "$runtime_id" ]; then
    echo "==> Updating runtime ${runtime_name} (${runtime_id})"
    aws bedrock-agentcore-control update-agent-runtime \
      --agent-runtime-id "$runtime_id" --role-arn "$role_arn" \
      --agent-runtime-artifact "$artifact_json" \
      --network-configuration "$AGENTCORE_NETWORK_JSON" \
      --protocol-configuration "$AGENTCORE_PROTOCOL_JSON" \
      --environment-variables "$env_json" \
      ${authorizer_args[@]+"${authorizer_args[@]}"} \
      --metadata-configuration "$AGENTCORE_METADATA_JSON" \
      --lifecycle-configuration "$AGENTCORE_LIFECYCLE_JSON" \
      --description "$description" \
      --query '{status: status, version: agentRuntimeVersion}' --output json
  else
    echo "==> Runtime ${runtime_name} does not exist, creating"
    runtime_id="$(aws bedrock-agentcore-control create-agent-runtime \
      --agent-runtime-name "$runtime_name" --platform-version V2 --role-arn "$role_arn" \
      --agent-runtime-artifact "$artifact_json" \
      --network-configuration "$AGENTCORE_NETWORK_JSON" \
      --protocol-configuration "$AGENTCORE_PROTOCOL_JSON" \
      --environment-variables "$env_json" \
      ${authorizer_args[@]+"${authorizer_args[@]}"} \
      --metadata-configuration "$AGENTCORE_METADATA_JSON" \
      --lifecycle-configuration "$AGENTCORE_LIFECYCLE_JSON" \
      --description "$description" --query agentRuntimeId --output text)" \
      || agentcore_die "create-agent-runtime failed"
  fi
  agentcore_wait_ready "$runtime_id"

  local runtime_arn
  runtime_arn="$(aws bedrock-agentcore-control get-agent-runtime --agent-runtime-id "$runtime_id" \
    --query agentRuntimeArn --output text)"

  cat <<EOF

==> Deployed.
    runtime id  : ${runtime_id}
    runtime arn : ${runtime_arn}
    token store : DynamoDB table ${table}
EOF
  if [ -z "$authorizer_json" ]; then
    cat <<'EOF'
    NOTE: this deployment was run without a JWT authorizer setting. The server does
          not trust bearer tokens, so it gets no user identity and the aws_sso_* tools
          refuse to run. A JWT authorizer that an earlier deployment configured on the
          runtime is left in place. Deploy again without --no-authorizer to enable the sign-in.
EOF
    return
  fi

  if [ "$gateway_target" = 1 ]; then
    agentcore_ensure_gateway_target "$gateway_id" "$(agentcore_provider_arn "$account" "$provider")" \
      "$obo_scope" "$runtime_arn" "$account"
  fi
  cat <<EOF
    Client address (through the gateway's public endpoint):
      ${gateway_url}/${AGENTCORE_TARGET_NAME}/invocations
    Outbound: the gateway obtains a token on behalf of the user for scope
      ${obo_scope}
EOF
  agentcore_print_obo_prerequisites "$app_id"
}
