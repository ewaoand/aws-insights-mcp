# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""The security check tools: which security services are enabled, their findings, and whether
storage and network resources are configured securely.

The checks themselves live in ``aws_insights_mcp.security``.
"""

import datetime
import os
from typing import Dict, List, Optional

from fastmcp import Context, FastMCP
from pydantic import Field

from aws_insights_mcp.parameters import tool_with_call_parameters
from aws_insights_mcp.security.aws_session import get_aws_session
from aws_insights_mcp.security.util.network_security import (
    check_network_security,
)
from aws_insights_mcp.security.util.resource_utils import (
    list_services_in_region,
)
from aws_insights_mcp.security.util.security_services import (
    check_access_analyzer,
    check_guard_duty,
    check_inspector,
    check_macie,
    check_security_hub,
    check_trusted_advisor,
    get_access_analyzer_findings,
    get_guardduty_findings,
    get_inspector_findings,
    get_macie_findings,
    get_securityhub_findings,
    get_trusted_advisor_findings,
)
from aws_insights_mcp.security.util.storage_security import (
    check_storage_encryption,
)

# The AWS region and profile to check, when a call does not give them.
AWS_REGION = os.environ.get('AWS_REGION', 'cn-north-1')
AWS_PROFILE = os.environ.get('AWS_PROFILE', 'default')

security_server = FastMCP(
    name="security-checks",
    instructions="Tools for checking the security configuration of an AWS account.",
)

# Shared components, filled in by the first check that needs them.
security_pattern_catalog = None
rule_catalog = None

FIELD_AWS_REGION = Field(
    AWS_REGION, description="AWS region to check for security services status"
)
FIELD_AWS_PROFILE = Field(
    AWS_PROFILE,
    description="Optional AWS profile to use (defaults to AWS_PROFILE environment variable or 'default')",
)
FIELD_STORE_IN_CONTEXT_TRUE = Field(
    True, description="Whether to store results in context for access by other tools"
)
FIELD_DEBUG_TRUE = Field(
    True, description="Whether to include detailed debug information in the response"
)
FIELD_SECURITY_SERVICES = Field(
    ["guardduty", "inspector", "accessanalyzer", "securityhub", "trustedadvisor", "macie"],
    description="List of security services to check. Options: guardduty, inspector, accessanalyzer, securityhub, trustedadvisor, macie",
)
FIELD_ACCOUNT_ID = Field(
    None, description="Optional AWS account ID (defaults to caller's account)"
)
FIELD_MAX_FINDINGS = Field(100, description="Maximum number of findings to retrieve")
FIELD_SEVERITY_FILTER = Field(
    None,
    description="Optional severity filter (e.g., 'HIGH', 'CRITICAL', or for Trusted Advisor: 'ERROR', 'WARNING')",
)
FIELD_CHECK_ENABLED = Field(
    True, description="Whether to check if service is enabled before retrieving findings"
)
FIELD_DETAILED_FALSE = Field(
    False, description="Whether to return the full details of the stored security services data"
)
FIELD_STORAGE_SERVICES = Field(
    ["s3", "ebs", "rds", "dynamodb", "efs", "elasticache"],
    description="List of storage services to check. Options: s3, ebs, rds, dynamodb, efs, elasticache",
)
FIELD_INCLUDE_UNENCRYPTED_ONLY = Field(
    False, description="Whether to include only unencrypted resources in the results"
)
FIELD_SERVICE_FILTER = Field(
    None, description="Optional filter to limit results to a specific service (e.g., 's3', 'ec2')"
)
FIELD_NETWORK_SERVICES = Field(
    ["elb", "vpc", "apigateway", "cloudfront"],
    description="List of network services to check. Options: elb, vpc, apigateway, cloudfront",
)
FIELD_INCLUDE_NON_COMPLIANT_ONLY = Field(
    False, description="Whether to include only non-compliant resources in the results"
)

# Context storage for sharing data between tool calls
context_storage = {}


def _context_key(region):
    """Key of the stored security context.

    Besides the region, the key carries the signed-in user when there is one:
    this server can serve many users, each in a different AWS account, from one
    process, and one user must never read the results another user's calls stored.
    """
    try:
        from aws_insights_mcp.credentials_context import get_identity

        identity = get_identity()
    except Exception:
        identity = None
    if identity is None:
        return f"security_services_{region}"
    return f"security_services_{region}:{identity.user_id}"


@tool_with_call_parameters(security_server, name="CheckSecurityServices")
async def check_security_services(
    ctx: Context,
    region: str = FIELD_AWS_REGION,
    services: List[str] = FIELD_SECURITY_SERVICES,
    account_id: Optional[str] = FIELD_ACCOUNT_ID,
    aws_profile: Optional[str] = FIELD_AWS_PROFILE,
    store_in_context: bool = FIELD_STORE_IN_CONTEXT_TRUE,
    debug: bool = FIELD_DEBUG_TRUE,
) -> Dict:
    """Verify if selected AWS security services are enabled in the specified region and account.

    This consolidated tool checks the status of multiple AWS security services in a single call,
    providing a comprehensive overview of your security posture.

    ## Response format
    Returns a dictionary with:
    - region: The region that was checked
    - services_checked: List of services that were checked
    - all_enabled: Boolean indicating if all specified services are enabled
    - service_statuses: Dictionary with detailed status for each service
    - summary: Summary of security recommendations

    ## AWS permissions required
    - guardduty:ListDetectors, guardduty:GetDetector (if checking GuardDuty)
    - inspector2:GetStatus (if checking Inspector)
    - accessanalyzer:ListAnalyzers (if checking Access Analyzer)
    - securityhub:DescribeHub (if checking Security Hub)
    - support:DescribeTrustedAdvisorChecks (if checking Trusted Advisor)
    """
    try:
        # Start timestamp for measuring execution time
        start_time = datetime.datetime.now()

        if debug:
            print(
                f"[DEBUG:CheckSecurityServices] Starting security services check for region: {region}"
            )
            print(f"[DEBUG:CheckSecurityServices] Services to check: {', '.join(services)}")
            print(f"[DEBUG:CheckSecurityServices] Using AWS profile: {aws_profile or 'default'}")

        # Use the provided AWS profile or default to 'default'
        profile_name = aws_profile or "default"

        # Create a session using the specified profile (or HTTP header credentials)
        session = get_aws_session(region=region, aws_profile=profile_name)

        # Initialize results
        results = {
            "region": region,
            "services_checked": services,
            "all_enabled": True,
            "service_statuses": {},
        }

        if debug:
            # Add debug info to the results
            results["debug_info"] = {
                "start_time": start_time.isoformat(),
                "aws_profile": profile_name,
                "service_details": {},
            }

        # Check each requested service
        for service_name in services:
            # Process status update
            service_start_time = datetime.datetime.now()
            print(f"Checking {service_name} status in {region}...")
            if debug:
                print(f"[DEBUG:CheckSecurityServices] Starting check for {service_name}")

            service_result = None

            # Call the appropriate check function based on service name
            if service_name.lower() == "guardduty":
                service_result = await check_guard_duty(region, session, ctx)
            elif service_name.lower() == "inspector":
                service_result = await check_inspector(region, session, ctx)
            elif service_name.lower() == "accessanalyzer":
                # Call the access analyzer check with additional debugging
                print(
                    f"[DEBUG:CheckSecurityServices] Calling check_access_analyzer for region {region}"
                )
                service_result = await check_access_analyzer(region, session, ctx)
                print(
                    f"[DEBUG:CheckSecurityServices] check_access_analyzer returned: enabled={service_result.get('enabled', False)}"
                )

                # If service_result says not enabled but analyzers are present, override the enabled flag
                analyzers = service_result.get("analyzers", [])
                if not service_result.get("enabled", False) and analyzers and len(analyzers) > 0:
                    print(
                        "[DEBUG:CheckSecurityServices] OVERRIDING: Access Analyzer has analyzers but reported as disabled. Setting enabled=True"
                    )
                    service_result["enabled"] = True
                    service_result["message"] = (
                        f"IAM Access Analyzer is enabled with {len(analyzers)} analyzer(s)."
                    )

                # Always log the analyzers we found
                analyzers = service_result.get("analyzers", [])
                if analyzers:
                    print(
                        f"[DEBUG:CheckSecurityServices] Access Analyzer check found {len(analyzers)} analyzers:"
                    )
                    for idx, analyzer in enumerate(analyzers):
                        print(
                            f"[DEBUG:CheckSecurityServices]   Analyzer {idx + 1}: name={analyzer.get('name')}, status={analyzer.get('status')}"
                        )
                else:
                    print("[DEBUG:CheckSecurityServices] Access Analyzer check found no analyzers")

            elif service_name.lower() == "securityhub":
                service_result = await check_security_hub(region, session, ctx)
            elif service_name.lower() == "trustedadvisor":
                service_result = await check_trusted_advisor(region, session, ctx)
            elif service_name.lower() == "macie":
                service_result = await check_macie(region, session, ctx)
            else:
                # Log warning
                print(f"WARNING: Unknown service: {service_name}. Skipping.")
                continue

            # Add service result to the output
            results["service_statuses"][service_name] = service_result

            # Update all_enabled flag
            if service_result and not service_result.get("enabled", False):
                results["all_enabled"] = False

            # Add debug info for this service if debug is enabled
            if debug:
                service_end_time = datetime.datetime.now()
                service_duration = (service_end_time - service_start_time).total_seconds()

                if "debug_info" in results and "service_details" in results["debug_info"]:
                    results["debug_info"]["service_details"][service_name] = {
                        "duration_seconds": service_duration,
                        "enabled": service_result.get("enabled", False)
                        if service_result
                        else False,
                        "timestamp": service_end_time.isoformat(),
                        "status": "success" if service_result else "error",
                    }

                print(
                    f"[DEBUG:CheckSecurityServices] {service_name} check completed in {service_duration:.2f} seconds"
                )

        # Generate summary based on results
        enabled_services = [
            name
            for name, status in results["service_statuses"].items()
            if status.get("enabled", False)
        ]
        disabled_services = [
            name
            for name, status in results["service_statuses"].items()
            if not status.get("enabled", False)
        ]

        summary = []
        if enabled_services:
            summary.append(f"Enabled services: {', '.join(enabled_services)}")

        if disabled_services:
            summary.append(f"Disabled services: {', '.join(disabled_services)}")
            summary.append("Consider enabling these services to improve your security posture.")

        results["summary"] = " ".join(summary)

        # Store results in context if requested
        if store_in_context:
            context_key = _context_key(region)
            context_storage[context_key] = results
            print(f"Stored security services results in context with key: {context_key}")

        return results

    except Exception as e:
        # Log error
        print(f"ERROR: Error checking security services: {e}")
        return {
            "region": region,
            "services_checked": services,
            "all_enabled": False,
            "error": str(e),
            "message": "Error checking security services status.",
        }


@tool_with_call_parameters(security_server, name="GetSecurityFindings")
async def get_security_findings(
    ctx: Context,
    service: str = Field(
        ...,
        description="Security service to retrieve findings from ('guardduty', 'securityhub', 'inspector', 'accessanalyzer', 'trustedadvisor', 'macie')",
    ),
    region: str = FIELD_AWS_REGION,
    max_findings: int = FIELD_MAX_FINDINGS,
    severity_filter: Optional[str] = FIELD_SEVERITY_FILTER,
    aws_profile: Optional[str] = FIELD_AWS_PROFILE,
    check_enabled: bool = FIELD_CHECK_ENABLED,
) -> Dict:
    """Retrieve security findings from AWS security services.

    This tool provides a consolidated interface to retrieve findings from various AWS security
    services, including GuardDuty, Security Hub, Inspector, IAM Access Analyzer, and Trusted Advisor.

    It first checks if the specified security service is enabled in the region (using data from
    a previous CheckSecurityServices call) and only retrieves findings if the service is enabled.

    ## Response format
    Returns a dictionary with:
    - service: The security service findings were retrieved from
    - enabled: Whether the service is enabled in the specified region
    - findings: List of findings from the service (if service is enabled)
    - summary: Summary statistics about the findings (if service is enabled)
    - message: Status message or error information

    ## AWS permissions required
    - Read permissions for the specified security service

    ## Note
    For optimal performance, run CheckSecurityServices with store_in_context=True
    before using this tool. Otherwise, it will need to check if the service is enabled first.
    """
    try:
        # Normalize service name
        service_name = service.lower()

        # Check if service is supported
        if service_name not in [
            "guardduty",
            "securityhub",
            "inspector",
            "accessanalyzer",
            "trustedadvisor",
            "macie",
        ]:
            raise ValueError(
                f"Unsupported security service: {service}. "
                + "Supported services are: guardduty, securityhub, inspector, accessanalyzer, trustedadvisor, macie"
            )

        # Get context key for security services data
        context_key = _context_key(region)
        service_status = None

        # First check if we need to verify service is enabled
        if check_enabled:
            # Check if security services data is available in context
            if context_key in context_storage:
                print(f"Using stored security services data for region: {region}")
                security_data = context_storage[context_key]

                # Check if the requested service is in the stored data
                service_statuses = security_data.get("service_statuses", {})
                if service_name in service_statuses:
                    service_status = service_statuses[service_name]

                    # Check if service is enabled
                    if not service_status.get("enabled", False):
                        return {
                            "service": service_name,
                            "enabled": False,
                            "message": f"{service_name} is not enabled in region {region}. Please enable it before retrieving findings.",
                            "setup_instructions": service_status.get(
                                "setup_instructions", "No setup instructions available."
                            ),
                        }
                else:
                    print(
                        f"Service {service_name} not found in stored security services data. Will check directly."
                    )
            else:
                print(
                    f"No stored security services data found for region: {region}. Will check service status directly."
                )

        # Use the provided AWS profile or default to 'default'
        profile_name = aws_profile or "default"

        # Create a session using the specified profile
        session = get_aws_session(region=region, aws_profile=profile_name)

        # Prepare filter criteria based on severity
        filter_criteria = None
        if severity_filter:
            if service_name == "guardduty":
                # GuardDuty uses numeric severity levels
                severity_mapping = {
                    "LOW": ["1", "2", "3"],
                    "MEDIUM": ["4", "5", "6"],
                    "HIGH": ["7", "8"],
                    "CRITICAL": ["8"],
                }
                if severity_filter.upper() in severity_mapping:
                    filter_criteria = {
                        "Criterion": {
                            "severity": {"Eq": severity_mapping[severity_filter.upper()]}
                        }
                    }
            elif service_name == "securityhub":
                filter_criteria = {
                    "SeverityLabel": [{"Comparison": "EQUALS", "Value": severity_filter.upper()}]
                }
            elif service_name == "inspector":
                filter_criteria = {
                    "severity": [{"comparison": "EQUALS", "value": severity_filter.upper()}]
                }
            elif service_name == "trustedadvisor":
                # For Trusted Advisor, severity maps to status (error, warning, ok)
                status_filter = [severity_filter.lower()]

        # Initialize result with default values
        result = {
            "service": service_name,
            "enabled": False,
            "message": f"Error retrieving {service_name} findings",
            "findings": [],
        }

        # Call appropriate service function based on service parameter
        if service_name == "guardduty":
            print(f"Retrieving GuardDuty findings from {region}...")
            result = await get_guardduty_findings(
                region, session, ctx, max_findings, filter_criteria
            )
        elif service_name == "securityhub":
            print(f"Retrieving Security Hub findings from {region}...")
            result = await get_securityhub_findings(
                region, session, ctx, max_findings, filter_criteria
            )
        elif service_name == "inspector":
            print(f"Retrieving Inspector findings from {region}...")
            result = await get_inspector_findings(
                region, session, ctx, max_findings, filter_criteria
            )
        elif service_name == "accessanalyzer":
            print(f"Retrieving IAM Access Analyzer findings from {region}...")
            result = await get_access_analyzer_findings(region, session, ctx)
        elif service_name == "trustedadvisor":
            print("Retrieving Trusted Advisor security checks with Error/Warning status...")
            # For Trusted Advisor, we'll focus on security category checks
            # Use the severity filter if provided, otherwise default to error and warning
            if severity_filter:
                status_filter = [severity_filter.lower()]
                print(f"Filtering Trusted Advisor checks by status: {status_filter}")
            else:
                status_filter = ["error", "warning"]
                print(f"Using default status filter for Trusted Advisor: {status_filter}")
            result = await get_trusted_advisor_findings(
                region,
                session,
                ctx,
                max_findings=max_findings,
                status_filter=status_filter,
                category_filter="security",
            )
        elif service_name == "macie":
            print(f"Retrieving Macie findings from {region}...")
            result = await get_macie_findings(region, session, ctx, max_findings, filter_criteria)

        # Add service info to result
        result["service"] = service_name

        # If the result indicates the service isn't enabled, store this information
        if not result.get("enabled", True) and context_key in context_storage:
            security_data = context_storage[context_key]
            service_statuses = security_data.get("service_statuses", {})
            if service_name not in service_statuses:
                service_statuses[service_name] = {"enabled": False}
                print(f"Updated context with status for {service_name}: not enabled")

        return result

    except Exception as e:
        # Log error
        print(f"ERROR: Error retrieving {service} findings: {e}")
        raise e


@tool_with_call_parameters(security_server, name="CheckStorageEncryption")
async def check_storage_encryption_tool(
    ctx: Context,
    region: str = FIELD_AWS_REGION,
    services: List[str] = FIELD_STORAGE_SERVICES,
    include_unencrypted_only: bool = FIELD_INCLUDE_UNENCRYPTED_ONLY,
    aws_profile: Optional[str] = FIELD_AWS_PROFILE,
    store_in_context: bool = FIELD_STORE_IN_CONTEXT_TRUE,
) -> Dict:
    """Check if AWS storage resources have encryption enabled.

    This tool identifies storage resources using Resource Explorer and checks if they
    are properly configured for data protection at rest according to AWS Well-Architected
    Framework Security Pillar best practices.

    ## Response format
    Returns a dictionary with:
    - region: The region that was checked
    - resources_checked: Total number of storage resources checked
    - compliant_resources: Number of resources with proper encryption
    - non_compliant_resources: Number of resources without proper encryption
    - compliance_by_service: Breakdown of compliance by service type
    - resource_details: Details about each resource checked
    - recommendations: Recommendations for improving data protection at rest

    ## AWS permissions required
    - resource-explorer-2:ListResources
    - Read permissions for each storage service being analyzed (s3:GetEncryptionConfiguration, etc.)
    """
    try:
        print(f"Starting storage encryption check for region: {region}")
        print(f"Services to check: {', '.join(services)}")
        print(f"Using AWS profile: {aws_profile or 'default'}")

        # Use the provided AWS profile or default to 'default'
        profile_name = aws_profile or "default"

        # Create a session using the specified profile
        session = get_aws_session(region=region, aws_profile=profile_name)

        # Call the storage security utility function
        results = await check_storage_encryption(
            region, services, session, ctx, include_unencrypted_only
        )

        # Store results in context if requested
        if store_in_context:
            context_key = f"storage_encryption_{region}"
            context_storage[context_key] = results
        return results

    except Exception as e:
        # Log error
        print(f"ERROR: Error checking storage encryption: {e}")
        return {
            "region": region,
            "services_checked": services,
            "error": str(e),
            "message": "Error checking storage encryption status.",
        }


@tool_with_call_parameters(security_server, name="ListServicesInRegion")
async def list_services_in_region_tool(
    ctx: Context,
    region: str = FIELD_AWS_REGION,
    aws_profile: Optional[str] = FIELD_AWS_PROFILE,
    store_in_context: bool = FIELD_STORE_IN_CONTEXT_TRUE,
) -> Dict:
    """List all AWS services being used in a specific region.

    This tool identifies which AWS services are actively being used in the specified region
    by discovering resources through AWS Resource Explorer or direct API calls.

    ## Response format
    Returns a dictionary with:
    - region: The region that was checked
    - services: List of AWS services being used in the region
    - service_counts: Dictionary mapping service names to resource counts
    - total_resources: Total number of resources found across all services

    ## AWS permissions required
    - resource-explorer-2:Search (if Resource Explorer is set up)
    - Read permissions for various AWS services
    """
    print(f"Starting service discovery for region: {region}")
    print(f"Using AWS profile: {aws_profile or 'default'}")

    # Use the provided AWS profile or default to 'default'
    profile_name = aws_profile or "default"

    # Create a session using the specified profile
    session = get_aws_session(region=region, aws_profile=profile_name)

    # Initialize results with default values
    results = {"region": region, "services": [], "service_counts": {}, "total_resources": 0}

    try:
        # First try using Resource Explorer method
        print(f"Attempting to discover services using Resource Explorer in {region}...")
        results = await list_services_in_region(region, session, ctx)

    except Exception as e:
        # If Resource Explorer method fails, log the error and try alternative method
        print(f"Resource Explorer method failed: {e}")
        print("Falling back to alternative service discovery method...")

        return {
            "region": region,
            "error": f"Discovery methods failed. Primary error: {str(e)}.",
            "message": f"Error listing services in region {region}.",
            "services": [],
            "service_counts": {},
            "total_resources": 0,
        }

    # Store results in context if requested
    if store_in_context:
        context_key = f"services_in_region_{region}"
        context_storage[context_key] = results
    return results


@tool_with_call_parameters(security_server, name="CheckNetworkSecurity")
async def check_network_security_tool(
    ctx: Context,
    region: str = FIELD_AWS_REGION,
    services: List[str] = FIELD_NETWORK_SERVICES,
    include_non_compliant_only: bool = FIELD_INCLUDE_NON_COMPLIANT_ONLY,
    aws_profile: Optional[str] = FIELD_AWS_PROFILE,
    store_in_context: bool = FIELD_STORE_IN_CONTEXT_TRUE,
) -> Dict:
    """Check if AWS network resources are configured for secure data-in-transit.

    This tool identifies network resources using Resource Explorer and checks if they
    are properly configured for data protection in transit according to AWS Well-Architected
    Framework Security Pillar best practices.

    ## Response format
    Returns a dictionary with:
    - region: The region that was checked
    - resources_checked: Total number of network resources checked
    - compliant_resources: Number of resources with proper in-transit protection
    - non_compliant_resources: Number of resources without proper in-transit protection
    - compliance_by_service: Breakdown of compliance by service type
    - resource_details: Details about each resource checked
    - recommendations: Recommendations for improving data protection in transit

    ## AWS permissions required
    - resource-explorer-2:ListResources
    - Read permissions for each network service being analyzed (elb:DescribeLoadBalancers, etc.)
    """
    try:
        print(f"Starting network security check for region: {region}")
        print(f"Services to check: {', '.join(services)}")
        print(f"Using AWS profile: {aws_profile or 'default'}")

        # Use the provided AWS profile or default to 'default'
        profile_name = aws_profile or "default"

        # Create a session using the specified profile
        session = get_aws_session(region=region, aws_profile=profile_name)

        # Call the network security utility function
        results = await check_network_security(
            region, services, session, ctx, include_non_compliant_only
        )

        # Store results in context if requested
        if store_in_context:
            context_key = f"network_security_{region}"
            context_storage[context_key] = results
        return results

    except Exception as e:
        # Log error
        print(f"ERROR: Error checking network security: {e}")
        return {
            "region": region,
            "services_checked": services,
            "error": str(e),
            "message": "Error checking network security status.",
        }
