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

"""The billing and cost management tools.

Cost and usage from Cost Explorer, service pricing, free tier usage, detailed cost
recommendations, budgets, SQL over saved results and S3 Storage Lens metrics. What these
tools call lives in ``aws_insights_mcp.billing``.
"""

import asyncio
import json
import os
import re
import uuid
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Any, Dict, List, Optional, TypedDict
from urllib.parse import urlparse

import sqlglot
from botocore.exceptions import ClientError
from fastmcp import Context, FastMCP
from sqlglot.errors import ParseError as SqlglotParseError

from aws_insights_mcp.billing.aws_pricing_operations import (
    get_attribute_values,
    get_pricing_from_api,
    get_service_attributes,
    get_service_codes,
)
from aws_insights_mcp.billing.aws_service_base import (
    create_aws_client,
    format_response,
    handle_aws_error,
    parse_json,
)
from aws_insights_mcp.billing.constants import (
    ACCOUNT_SCOPE_MAP,
    ACTION_TYPE_DELETE,
    ACTION_TYPE_PURCHASE_RESERVED_INSTANCE,
    ACTION_TYPE_PURCHASE_SAVINGS_PLAN,
    ACTION_TYPE_STOP,
    ATHENA_MAX_RETRIES,
    ATHENA_RETRY_DELAY_SECONDS,
    ENV_STORAGE_LENS_MANIFEST_LOCATION,
    ENV_STORAGE_LENS_OUTPUT_LOCATION,
    LOOKBACK_PERIOD_MAP,
    PAYMENT_OPTION_MAP,
    RESOURCE_TYPE_EBS_VOLUME,
    RESOURCE_TYPE_EC2_ASG,
    RESOURCE_TYPE_EC2_INSTANCE,
    RESOURCE_TYPE_ECS_SERVICE,
    RESOURCE_TYPE_LAMBDA_FUNCTION,
    RESOURCE_TYPE_RDS,
    SAVINGS_PLANS_TYPE_MAP,
    SERVICE_MAP,
    STORAGE_LENS_DEFAULT_DATABASE,
    STORAGE_LENS_DEFAULT_TABLE,
    TERM_MAP,
)
from aws_insights_mcp.billing.cost_explorer_operations import (
    get_cost_and_usage,
    get_cost_and_usage_with_resources,
    get_cost_categories,
    get_cost_forecast,
    get_dimension_values,
    get_savings_plans_utilization,
    get_tags,
    get_usage_forecast,
)
from aws_insights_mcp.billing.logging_utils import get_logger
from aws_insights_mcp.billing.sql_utils import execute_session_sql
from aws_insights_mcp.parameters import tool_with_call_parameters

logger = get_logger(__name__)

billing_server = FastMCP(
    name="billing-and-cost-management",
    instructions="Tools for AWS billing and cost management.",
)






@tool_with_call_parameters(billing_server, 
    name='cost-explorer',
    description="""Retrieves AWS cost and usage data using the Cost Explorer API.

IMPORTANT USAGE GUIDELINES:
- Use UnblendedCost metric by default (not BlendedCost) unless user specifies otherwise
- Exclude record_types 'Credit' and 'Refund' by default unless user requests inclusion
- Choose DAILY granularity for periods <3 months, MONTHLY for longer periods
- Start with high-level dimensions (SERVICE, LINKED_ACCOUNT) before detailed ones
- Always remember that the end_date is exclusive

USE THIS TOOL FOR:
- **Historical cost trends** and spending analysis (any time period)
- **Usage pattern analysis** over time
- **Cost breakdown** by service, account, region, or any dimension
- **Forecasting** future costs and usage
- **Resource-level cost analysis** (last 14 days)
- **Multi-dimensional cost analysis** with complex grouping

## OPERATIONS

1) getCostAndUsage — account-level historical cost/usage
   Required: operation="getCostAndUsage", start_date, end_date, granularity, metrics
   Optional: group_by, filter, next_token, max_pages, billing_view_arn
   Example: {"operation": "getCostAndUsage", "start_date": "2024-01-01", "end_date": "2024-02-01", "granularity": "DAILY", "metrics": [\"UnblendedCost\"], "group_by": "[{\"Type\": \"DIMENSION\", \"Key\": \"SERVICE\"}]"}

2. getCostAndUsageWithResources - Resource-level cost data (limited to last 14 days)
   Required: operation="getCostAndUsageWithResources", filter, granularity, start_date, end_date
   Optional: metrics, group_by, next_token, max_pages, billing_view_arn
   Notes: RESOURCE_ID must be included in either filter OR group_by parameters. This operation is limited to past 14 days of data from current date. Hourly granularity is only available for EC2-Instances resource-level data. All other resource-level data is available at daily granularity.
   Example: {"operation": "getCostAndUsageWithResources", "start_date": "2025-08-07", "end_date": "2025-08-21", "granularity": "DAILY", "filter": "{\"Dimensions\": {\"Key\": \"SERVICE\", \"Values\": [\"Amazon Elastic Compute Cloud - Compute\"]}}", "group_by": "[{\"Type\": \"DIMENSION\", \"Key\": \"RESOURCE_ID\"}]"}
   Returns: Cost data with resource-level granularity

3. getDimensionValues - List of available values for specified dimension
   Required: operation="getDimensionValues", dimension, start_date, end_date
   Optional: context, search_string, filter, max_results, billing_view_arn
   Example: {"operation": "getDimensionValues", "dimension": "SERVICE", "start_date": "2024-01-01", "end_date": "2024-02-01"}
   Returns: List of values for specified dimension with automatic pagination

4. getCostForecast - Future cost projections
   Required: operation="getCostForecast", metric, granularity, start_date, end_date
   Optional: filter, prediction_interval_level, billing_view_arn
   Example: {"operation": "getCostForecast", "metric": "UNBLENDED_COST", "granularity": "MONTHLY", "start_date": "2025-08-22", "end_date": "2025-11-22"}
   Notes: metric value for this operation should be in all caps
   Returns: Cost forecast for specified time period and granularity

5. getUsageForecast - Future usage projections
   Required: operation="getUsageForecast", metric, granularity, start_date, end_date, filter
   Optional: prediction_interval_level, billing_view_arn
   Example 1: {"operation": "getUsageForecast", "metric": "USAGE_QUANTITY", "granularity": "MONTHLY", "start_date": "2025-08-22", "end_date": "2025-11-22", "filter": "{\"Dimensions\": {\"Key\": \"USAGE_TYPE_GROUP\", \"Values\": [\"EC2-Instance\"]}}"}
   Example 2: {"operation": "getUsageForecast", "metric": "USAGE_QUANTITY", "granularity": "MONTHLY", "start_date": "2025-08-22", "end_date": "2025-11-22", "filter": "{\"And\": [{\"Dimensions\": {\"Key\": \"SERVICE\", \"Values\": [\"Amazon Elastic Compute Cloud - Compute\"]}}, {\"Dimensions\": {\"Key\": \"USAGE_TYPE\", \"Values\": [\"BoxUsage:p4de.24xlarge\"]}}]}"}
   Example 3: {"operation": "getUsageForecast", "metric": "USAGE_QUANTITY", "granularity": "MONTHLY", "start_date": "2025-08-22", "end_date": "2025-11-22", "filter": "{\"Dimensions\": {\"Key\": \"USAGE_TYPE\", \"Values\": [\"BoxUsage:p4de.24xlarge\", \"Reservation:p4de.24xlarge\", \"UnusedBox:p4de.24xlarge\"]}}", "group_by": "[{\"Type\": \"DIMENSION\", \"Key\": \"REGION\"}]"}
   Notes: Valid values for metric is: USAGE_QUANTITY, NORMALIZED_USAGE_AMOUNT. Valid values for granularity is: DAILY, MONTHLY. Filter is REQUIRED and must specify USAGE_TYPE or USAGE_TYPE_GROUP to define what usage units to forecast.
   Returns: Usage forecast for specified time period and granularity

6. getTagsOrValues - Available cost allocation tags or values
   Required: operation="getTagsOrValues"
   Optional: start_date, end_date, search_string, next_token, max_pages, billing_view_arn
   Example 1: {"operation": "getTagsOrValues"}
   Example 2: {"operation": "getTagsOrValues", "tag_key": "Environment"}
   Returns: List of available cost allocation tags with automatic pagination. If tag values for a particular key are needed, pass the tag key as a parameter.

7. getCostCategories - Available cost categories or values inside a category
   Required: operation="getCostCategories", start_date, end_date
   Optional: cost_category_name, search_string, next_token, max_pages, billing_view_arn
   Example 1 (list category names): {"operation": "getCostCategories", "start_date": "2024-01-01", "end_date": "2024-08-01"}
   Example 2 (list values inside a category): {"operation": "getCostCategories", "cost_category_name": "CostCenters", "start_date": "2024-01-01", "end_date": "2024-08-01"}
   Notes: Without cost_category_name the response contains CostCategoryNames. With cost_category_name set the response contains CostCategoryValues for that category. Pagination is automatic.

8. getSavingsPlansUtilization - Savings Plans utilization data
   Required: operation="getSavingsPlansUtilization", start_date, end_date
   Optional: granularity, filter
   Example: {"operation": "getSavingsPlansUtilization", "granularity": "MONTHLY"}
   Notes: This operation supports only DAILY and MONTHLY granularity
   Returns: Savings Plans utilization for the specified time period

DIMENSION REFERENCE:
- AZ: The Availability Zone (e.g., us-east-1a)
- DATABASE_ENGINE: The Amazon RDS database (e.g., Aurora, MySQL)
- DEPLOYMENT_OPTION: RDS deployment scope (SingleAZ, MultiAZ)
- INSTANCE_TYPE: The EC2 instance type (e.g., m4.xlarge)
- INSTANCE_TYPE_FAMILY: Family of instances (e.g., Compute Optimized, Memory Optimized)
- LINKED_ACCOUNT: AWS member accounts
- OPERATING_SYSTEM: OS type (e.g., Windows, Linux)
- PLATFORM: EC2 operating system
- PURCHASE_TYPE: Reservation type (e.g., On-Demand, Reserved)
- REGION: AWS Region
- SERVICE: AWS service (e.g., Amazon DynamoDB)
- TAG: Cost allocation tag
- TENANCY: EC2 tenancy (shared, dedicated)
- USAGE_TYPE: Usage type (e.g., DataTransfer-In-Bytes)
- RECORD_TYPE: Charge types (e.g., RI fees, usage costs)

BILLING VIEW SUPPORT:
Most Cost Explorer operations support an optional billing_view_arn parameter that allows you to scope
your query to a specific billing view. If not provided, the query defaults to the account's primary
billing view. You can use the list-billing-views and get-billing-view tools upon request to discover
available billing views and their ARNs.

Billing view types:
- PRIMARY: Default view with all cost data for the account/org. Use for standard cost analysis.
- BILLING_GROUP: AWS managed view for Billing Conductor billing groups with pro forma cost data.
- CUSTOM: Customer-created views with filtered cost data that can be shared across accounts and
  organizations. Use for business-unit, team, or cross-org cost visibility without management
  account access.
- BILLING_TRANSFER: Available to Bill Transfer (bill receiver) account, who is responsible for
  paying the consolidated bill on behalf of the other organization.
  AWS managed view containing chargeable data, which is what the Bill Transfer (bill receiver)
  account owes to AWS for their Bill Source accounts' cloud consumption.
- BILLING_TRANSFER_SHOWBACK: Available to Bill Transfer (bill receiver) account.
  AWS managed view showing pro forma showback/chargeback data (what Bill Source account owe their partner).
  Use for showback/chargeback reporting in billing transfer scenarios.""",
)
async def cost_explorer(
    ctx: Context,
    operation: str,
    start_date: Optional[str] = None,
    end_date: Optional[str] = None,
    granularity: str = 'DAILY',
    metrics: Optional[str] = None,
    group_by: Optional[str] = None,
    filter: Optional[str] = None,
    dimension: Optional[str] = None,
    search_string: Optional[str] = None,
    max_results: Optional[int] = None,
    next_token: Optional[str] = None,
    max_pages: Optional[int] = None,
    metric: Optional[str] = None,
    prediction_interval_level: int = 80,
    tag_key: Optional[str] = None,
    cost_category_name: Optional[str] = None,
    billing_view_arn: Optional[str] = None,
) -> Dict[str, Any]:
    """Main entry point for Cost Explorer operations.

    This function routes requests to the appropriate operation handler
    based on the operation parameter.

    Args:
        ctx: MCP context
        operation: The operation to perform
        start_date: Start date for cost data in YYYY-MM-DD format
        end_date: End date for cost data in YYYY-MM-DD format (exclusive)
        granularity: Granularity of the returned data (DAILY, MONTHLY, etc.)
        metrics: Metrics to include in the response
        group_by: How to group the results
        filter: Filter to apply to the results
        dimension: Dimension to get values for (getDimensionValues)
        search_string: Search string to filter dimension values
        max_results: Maximum number of results to return
        next_token: Pagination token
        max_pages: Maximum number of pages to retrieve
        metric: Metric for cost forecasts
        prediction_interval_level: Confidence level for forecasts
        tag_key: Tag key to get values for
        cost_category_name: Cost category to get values for
        billing_view_arn: Optional ARN of a billing view to scope the query

    Returns:
        Response from the operation handler
    """
    await ctx.info(f'Cost Explorer operation: {operation}')

    # Create Cost Explorer client
    try:
        ce_client = create_aws_client('ce')
    except Exception as client_error:
        await ctx.error(f'Failed to create AWS client: {str(client_error)}')
        return format_response(
            'error',
            {
                'error_type': 'client_creation_error',
                'message': f'Failed to create AWS client: {str(client_error)}',
                'details': repr(client_error),
            },
        )

    # Route to the appropriate operation handler
    try:
        await ctx.info(f'Routing to operation: {operation}')

        if operation == 'getCostAndUsage':
            return await get_cost_and_usage(
                ctx,
                ce_client,
                start_date,
                end_date,
                granularity,
                metrics,
                group_by,
                filter,
                next_token,
                max_pages,
                billing_view_arn,
            )

        elif operation == 'getCostAndUsageWithResources':
            return await get_cost_and_usage_with_resources(
                ctx,
                ce_client,
                start_date,
                end_date,
                granularity,
                metrics,
                group_by,
                filter,
                next_token,
                max_pages,
                billing_view_arn,
            )

        elif operation == 'getDimensionValues':
            if not dimension:
                return format_response(
                    'error', {'message': 'dimension is required for getDimensionValues operation'}
                )

            return await get_dimension_values(
                ctx,
                ce_client,
                dimension,
                start_date,
                end_date,
                search_string,
                filter,
                max_results,
                next_token,
                max_pages,
                billing_view_arn,
            )

        elif operation == 'getCostForecast':
            if not metric:
                return format_response(
                    'error', {'message': 'metric is required for getCostForecast operation'}
                )

            return await get_cost_forecast(
                ctx,
                ce_client,
                metric,
                start_date,
                end_date,
                granularity,
                filter,
                prediction_interval_level,
                billing_view_arn,
            )

        elif operation == 'getUsageForecast':
            if not metric:
                return format_response(
                    'error', {'message': 'metric is required for getUsageForecast operation'}
                )

            return await get_usage_forecast(
                ctx,
                ce_client,
                metric,
                start_date,
                end_date,
                granularity,
                filter,
                prediction_interval_level,
                billing_view_arn,
            )

        elif operation == 'getTagsOrValues':
            return await get_tags(
                ctx,
                ce_client,
                start_date,
                end_date,
                search_string,
                tag_key,
                next_token,
                max_pages,
                billing_view_arn,
            )

        elif operation == 'getCostCategories':
            # When `cost_category_name` is provided, the same AWS API
            # (GetCostCategories) returns the values inside that category
            # instead of the list of category names.
            return await get_cost_categories(
                ctx,
                ce_client,
                start_date,
                end_date,
                search_string,
                cost_category_name,
                next_token,
                max_pages,
                billing_view_arn,
            )

        elif operation == 'getSavingsPlansUtilization':
            return await get_savings_plans_utilization(
                ctx, ce_client, start_date, end_date, granularity, filter, next_token, max_pages
            )

        else:
            return format_response('error', {'message': f'Unknown operation: {operation}'})

    except ClientError as e:
        # Let the shared handler take care of this
        return await handle_aws_error(ctx, e, operation, 'Cost Explorer')
    except Exception as e:
        # For all other exceptions, use the shared error handler
        return await handle_aws_error(ctx, e, operation, 'Cost Explorer')



# Import operation handlers from local module




@tool_with_call_parameters(billing_server, 
    name='aws-pricing',
    description="""Comprehensive AWS pricing analysis tool that provides access to AWS service pricing information and cost analysis capabilities.

This tool supports four main operations:
1. get_service_codes: Get a comprehensive list of AWS service codes from the AWS Price List API
2. get_service_attributes: Get filterable attributes for a specific AWS service's pricing
3. get_attribute_values: Get all valid values for a specific attribute of an AWS service
4. get_pricing_from_api: Get detailed pricing information from AWS Price List API with optional filters

USE THE OPERATIONS IN THIS ORDER:
1. get_service_codes: Entry point - discover available AWS services and their unique service codes. Note that service codes may not match your expectations, so it's best to get service codes first.
2. get_service_attributes: Second step - understand which dimensions affect pricing for a chosen service
3. get_attribute_values: Third step - get possible values you can use in pricing filters
4. get_pricing_from_api: Final step - retrieve actual pricing data based on service and filters
**If you deviate from this order of operations, you will struggle to form the correct filters, and you will not get results from the API**

IMPORTANT GUIDELINES:
- When retrieving foundation model pricing, always use the latest models for comparison
- For database compatibility with services, only include confirmed supported databases
- Providing less information is better than giving incorrect information
- Price list APIs can return large data volumes. Use narrower filters to retrieve less data when possible
- Service codes often differ from AWS console names (e.g., 'AmazonES' for OpenSearch)

ARGS:
      ctx: The MCP context object
      operation: The pricing operation to perform ('get_service_codes', 'get_service_attributes', 'get_attribute_values', 'get_pricing_from_api')
      service_code: AWS service code (e.g., 'AmazonEC2', 'AmazonS3', 'AmazonES'). Required for get_service_attributes, get_attribute_values, and get_pricing_from_api operations.
      attribute_name: Attribute name (e.g., 'instanceType', 'location', 'storageClass'). Required for get_attribute_values operation.
      filters: Optional filters for pricing queries. Format: {'instanceType': 't3.medium', 'location': 'US East (N. Virginia)'}

RETURNS:
        Dict containing the pricing information""",
)
async def aws_pricing(
    ctx: Context,
    operation: str,
    service_code: Optional[str] = None,
    attribute_name: Optional[str] = None,
    filters: Optional[str] = None,
    max_results: Optional[int] = None,
) -> Dict[str, Any]:
    """AWS pricing analysis tool.

    Args:
        ctx: The MCP context object
        operation: The pricing operation to perform ('get_service_codes', 'get_service_attributes', 'get_attribute_values', 'get_pricing_from_api')
        service_code: AWS service code (e.g., 'AmazonEC2', 'AmazonS3', 'AmazonES'). Required for get_service_attributes, get_attribute_values, and get_pricing_from_api operations.
        attribute_name: Attribute name (e.g., 'instanceType', 'location', 'storageClass'). Required for get_attribute_values operation.
        filters: Optional filters for pricing queries as a JSON string. Format: '{"instanceType": "t3.medium", "location": "US East (N. Virginia)"}'
        max_results: Maximum number of results to return (optional)

    Returns:
        Dict containing the pricing information
    """
    try:
        await ctx.info(f'AWS Pricing operation: {operation}')

        if operation == 'get_service_codes':
            return await get_service_codes(ctx, max_results=max_results)

        elif operation == 'get_service_attributes':
            if not service_code:
                return format_response(
                    'error',
                    {'message': 'service_code is required for get_service_attributes operation'},
                )
            return await get_service_attributes(ctx, service_code)

        elif operation == 'get_attribute_values':
            if not service_code or not attribute_name:
                return format_response(
                    'error',
                    {
                        'message': 'service_code and attribute_name are required for get_attribute_values operation'
                    },
                )
            return await get_attribute_values(
                ctx, service_code, attribute_name, max_results=max_results
            )

        elif operation == 'get_pricing_from_api':
            if not service_code:
                return format_response(
                    'error',
                    {'message': 'service_code is required for get_pricing_from_api operation'},
                )
            return await get_pricing_from_api(ctx, service_code, filters, max_results=max_results)

        else:
            return format_response(
                'error',
                {
                    'message': f'Unknown operation: {operation}. Supported operations: get_service_codes, get_service_attributes, get_attribute_values, get_pricing_from_api'
                },
            )

    except Exception as e:
        # Use shared error handler for consistent error reporting
        return await handle_aws_error(ctx, e, operation, 'AWS Pricing')






@tool_with_call_parameters(billing_server, 
    name='free-tier-usage',
    description="""Retrieves AWS Free Tier usage information using the Free Tier Usage API.

This tool provides insights into your AWS Free Tier usage across services:

1. get_free_tier_usage: Shows your current Free Tier usage across AWS services
   - Helps identify where you are approaching Free Tier limits
   - Shows actual usage against Free Tier allocations
   - Supports filtering by service, region, or usage type
   - Possible Dimensions values are: 'SERVICE'|'OPERATION'|'USAGE_TYPE'|'REGION'|'FREE_TIER_TYPE'|'DESCRIPTION'|'USAGE_PERCENTAGE'
   - Possible MatchOptions are: 'EQUALS'|'STARTS_WITH'|'ENDS_WITH'|'CONTAINS'|'GREATER_THAN_OR_EQUAL'
   """,
)
async def free_tier_usage(
    ctx: Context,
    operation: str = 'get_free_tier_usage',
    filter: Optional[str] = None,
    max_results: Optional[int] = None,
) -> Dict[str, Any]:
    """Retrieves AWS Free Tier usage information using the Free Tier Usage API.

    Args:
        ctx: The MCP context object
        operation: The operation to perform: 'get_free_tier_usage'
        filter: Optional filter to apply to the results as a JSON string.
        max_results: Maximum number of results to return per page (1-1000). Defaults to 100.

    Returns:
        Dict containing the free tier usage information
    """
    try:
        await ctx.info(f'Free Tier Usage operation: {operation}')

        # Initialize Free Tier client using shared utility
        freetier_client = create_aws_client('freetier', region_name='cn-north-1')

        if operation == 'get_free_tier_usage':
            return await get_free_tier_usage_data(ctx, freetier_client, filter, max_results)
        else:
            return format_response(
                'error', {}, f"Unsupported operation: {operation}. Use 'get_free_tier_usage'."
            )

    except Exception as e:
        # Use shared error handler for consistent error reporting
        return await handle_aws_error(ctx, e, 'free_tier_usage', 'Free Tier Usage')


async def get_free_tier_usage_data(
    ctx: Context, freetier_client: Any, filter_expr: Optional[str], max_results: Optional[int]
) -> Dict[str, Any]:
    """Retrieves Free Tier usage data.

    Args:
        ctx: The MCP context
        freetier_client: Free Tier API client
        filter_expr: Optional filter as JSON string
        max_results: Maximum results to return

    Returns:
        Dict containing Free Tier usage data
    """
    try:
        # Ensure max_results is within valid range (1-1000)
        if max_results is not None:
            if max_results < 1:
                max_results = 1
            elif max_results > 1000:
                max_results = 1000
        else:
            max_results = 100

        # Create request parameters
        request_params = {}

        # Add optional parameters if provided
        if filter_expr:
            request_params['filter'] = parse_json(filter_expr, 'filter')

        if max_results:
            request_params['maxResults'] = max_results

        # Use pagination to collect all usage data
        all_usages = []
        next_token = None
        page_count = 0

        while True:
            page_count += 1

            if next_token:
                request_params['nextToken'] = next_token

            await ctx.info(f'Fetching free tier usage page {page_count}')
            response = freetier_client.get_free_tier_usage(**request_params)

            page_usages = response.get('freeTierUsages', [])
            all_usages.extend(page_usages)

            await ctx.info(
                f'Retrieved {len(page_usages)} free tier usage items (total: {len(all_usages)})'
            )

            next_token = response.get('nextToken')
            if not next_token:
                break

        # Create categorized summaries
        summary = create_free_tier_usage_summary(all_usages)

        # Return formatted response using shared utility
        return format_response('success', {'freeTierUsages': all_usages, 'summary': summary})

    except Exception as e:
        # Use shared error handler for consistent error reporting
        return await handle_aws_error(ctx, e, 'get_free_tier_usage_data', 'Free Tier Usage')


def create_free_tier_usage_summary(usages: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Create a summary of Free Tier usage focusing on items at or near limits.

    Args:
        usages: List of Free Tier usage items

    Returns:
        Dict containing usage summaries
    """
    # Create categories for different usage levels
    at_limit_items = []
    near_limit_items = []
    safe_items = []
    unknown_items = []

    for item in usages:
        # Extract essential fields
        service = item.get('service', 'Unknown Service')
        usage_type = item.get('usageType', 'Unknown Type')
        actual = item.get('actualUsageAmount')
        limit = item.get('limit')
        unit = item.get('unit', '')

        # Create formatted usage item
        usage_item = {
            'service': service,
            'usage_type': usage_type,
            'actual': actual,
            'limit': limit,
            'unit': unit,
        }

        # Categorize based on usage percentage if we have valid numbers
        if actual is not None and limit is not None and limit > 0:
            usage_pct = (actual / limit) * 100
            usage_item['percentage'] = round(usage_pct, 1)

            if usage_pct >= 99.9:  # At limit (accounting for floating point imprecision)
                at_limit_items.append(usage_item)
            elif usage_pct >= 80:  # Near limit (80%+)
                near_limit_items.append(usage_item)
            else:  # Safe (under 80%)
                safe_items.append(usage_item)
        else:
            # Can't calculate percentage - missing data
            unknown_items.append(usage_item)

    # Sort items by percentage (highest first) or service name
    at_limit_items.sort(key=lambda x: (-(x.get('percentage') or 0), x.get('service', '')))
    near_limit_items.sort(key=lambda x: (-(x.get('percentage') or 0), x.get('service', '')))
    safe_items.sort(key=lambda x: (-(x.get('percentage') or 0), x.get('service', '')))
    unknown_items.sort(key=lambda x: x.get('service', ''))

    # Create the summary
    return {
        'at_limit_count': len(at_limit_items),
        'near_limit_count': len(near_limit_items),
        'safe_count': len(safe_items),
        'unknown_count': len(unknown_items),
        'at_limit_items': at_limit_items,
        'near_limit_items': near_limit_items,
        'total_services': len({item.get('service', '') for item in usages}),
    }






@tool_with_call_parameters(billing_server, 
    name='rec-details',
    description="""Get detailed cost optimization recommendation with integrated data from multiple AWS services.

This tool combines data from:
- Cost Optimization Hub (base recommendation)
- AWS Compute Optimizer (detailed metrics for compute resources)
- Cost Explorer (Savings Plans/RI purchase recommendations)

It provides comprehensive analysis with utilization metrics, savings calculations, and implementation guidance.

RESPONSE FORMATTING INSTRUCTIONS:
The tool may return both raw recommendation data and a formatting template.
When presenting the recommendation:
1. If a template is provided, use it to organize your response
2. If no template is provided, structure your response in a clear, logical manner
3. Always include key information like resource details, savings amounts, and implementation steps
4. Ensure all numeric values (costs, savings, metrics) are included
5. Add natural language explanations to make the information more accessible""",
)
async def get_recommendation_details(ctx: Context, recommendation_id: str) -> Dict[str, Any]:
    """Get enhanced recommendation details with integrated data from multiple AWS services.

    Args:
        ctx: The MCP context object
        recommendation_id: ID of the recommendation to retrieve details for

    Returns:
        Dict containing the enhanced recommendation details
    """
    try:
        await ctx.info(f'Getting recommendation details for: {recommendation_id}')

        # Get base recommendation from Cost Optimization Hub using shared utility
        coh_client = create_aws_client('cost-optimization-hub', region_name='cn-north-1')
        base_recommendation = coh_client.get_recommendation(recommendationId=recommendation_id)

        # Process the recommendation with additional data
        response = await process_recommendation(ctx, base_recommendation)

        return format_response('success', response)

    except Exception as e:
        # Use shared error handler for consistent error reporting
        return await handle_aws_error(
            ctx, e, 'get_recommendation_details', 'Cost Optimization Hub'
        )


async def process_recommendation(ctx: Context, recommendation: Dict[str, Any]) -> Dict[str, Any]:
    """Process a recommendation with additional data from appropriate services."""
    action_type = recommendation.get('actionType')

    # Create result dictionary with base recommendation
    result: Dict[str, Any] = {'base_recommendation': format_base_recommendation(recommendation)}

    # Add additional data based on recommendation type
    if action_type in [ACTION_TYPE_PURCHASE_SAVINGS_PLAN, ACTION_TYPE_PURCHASE_RESERVED_INSTANCE]:
        # Get Cost Explorer data for Savings Plans or Reserved Instances
        additional_data = await get_cost_explorer_data(ctx, recommendation)
        result['additional_details'] = additional_data
    else:
        # Get Compute Optimizer data for other recommendation types
        additional_data = await get_compute_optimizer_data(ctx, recommendation)
        result['additional_details'] = additional_data

    # Get the appropriate template
    template_content = get_template_for_recommendation(
        recommendation, result['additional_details']
    )
    if template_content:
        result['template'] = template_content
        result['formatting_instructions'] = """
FORMATTING INSTRUCTIONS:
Use the provided template to organize your response about this recommendation.
The template provides specific guidance on structure, content, and formatting.
Replace template variables with actual data from the recommendation.
Follow the template's rules and examples exactly."""

    return result


def format_base_recommendation(recommendation: Dict[str, Any]) -> Dict[str, Any]:
    """Format the base recommendation from Cost Optimization Hub."""
    formatted = {
        'recommendation_id': recommendation.get('recommendationId'),
        'account_id': recommendation.get('accountId'),
        'region': recommendation.get('region'),
        'resource_id': recommendation.get('resourceId'),
        'resource_arn': recommendation.get('resourceArn'),
        'action_type': recommendation.get('actionType'),
        'current_resource_type': recommendation.get('currentResourceType'),
        'recommended_resource_type': recommendation.get('recommendedResourceType'),
        'estimated_monthly_savings': recommendation.get('estimatedMonthlySavings'),
        'estimated_savings_percentage': recommendation.get('estimatedSavingsPercentage'),
        'estimated_monthly_cost': recommendation.get('estimatedMonthlyCost'),
        'currency_code': recommendation.get('currencyCode'),
        'implementation_effort': recommendation.get('implementationEffort'),
        'last_refresh_timestamp': format_timestamp(recommendation.get('lastRefreshTimestamp')),
        'lookback_period_in_days': recommendation.get('recommendationLookbackPeriodInDays'),
        'cost_calculation_lookback_period_in_days': recommendation.get(
            'costCalculationLookbackPeriodInDays'
        ),
        'estimated_savings_over_lookback_period': recommendation.get(
            'estimatedSavingsOverCostCalculationLookbackPeriod'
        ),
    }

    # Add current resource details if present
    if 'currentResourceDetails' in recommendation:
        formatted['current_resource_details'] = recommendation['currentResourceDetails']

    # Add recommended resource details if present
    if 'recommendedResourceDetails' in recommendation:
        formatted['recommended_resource_details'] = recommendation['recommendedResourceDetails']

    return formatted


async def get_cost_explorer_data(ctx: Context, recommendation: Dict[str, Any]) -> Dict[str, Any]:
    """Get additional data from Cost Explorer for Savings Plans or Reserved Instance recommendations."""
    action_type = recommendation.get('actionType')

    # Initialize Cost Explorer client using shared utility
    ce_client = create_aws_client('ce')

    try:
        if action_type == ACTION_TYPE_PURCHASE_SAVINGS_PLAN:
            # Handle Savings Plans recommendations
            return await get_savings_plans_recommendation(ctx, recommendation, ce_client)
        elif action_type == ACTION_TYPE_PURCHASE_RESERVED_INSTANCE:
            # Handle Reserved Instance recommendations
            return await get_reserved_instances_recommendation(ctx, recommendation, ce_client)
        else:
            return {'error': 'Unsupported action type for Cost Explorer data'}
    except Exception as e:
        await ctx.error(f'Error getting Cost Explorer data: {str(e)}')
        return {'error': f'Error getting Cost Explorer data: {str(e)}'}


async def get_savings_plans_recommendation(
    ctx: Context, recommendation: Dict[str, Any], ce_client
) -> Dict[str, Any]:
    """Get Savings Plans recommendation details from Cost Explorer."""
    # Get recommendation details
    recommended_details = recommendation.get('recommendedResourceDetails', {})

    # Find the Savings Plans key in recommended details
    savings_plans_key = None
    for key in recommended_details.keys():
        if key.endswith('SavingsPlans'):
            savings_plans_key = key
            break

    if not savings_plans_key:
        return {
            'error': f'No Savings Plans details found. Available keys: {list(recommended_details.keys())}'
        }

    # Extract configuration
    config = recommended_details[savings_plans_key].get('configuration', {})
    lookback_period = recommendation.get('recommendationLookbackPeriodInDays')

    # Build parameters for Cost Explorer API
    params = {}

    # Map savings plans type
    if savings_plans_key in SAVINGS_PLANS_TYPE_MAP:
        params['SavingsPlansType'] = SAVINGS_PLANS_TYPE_MAP[savings_plans_key]

    # Map term
    term = config.get('term')
    if term and term in TERM_MAP:
        params['TermInYears'] = TERM_MAP[term]

    # Map payment option
    payment_option = config.get('paymentOption')
    if payment_option and payment_option in PAYMENT_OPTION_MAP:
        params['PaymentOption'] = PAYMENT_OPTION_MAP[payment_option]

    # Map account scope
    account_scope = config.get('accountScope')
    if account_scope and account_scope in ACCOUNT_SCOPE_MAP:
        params['AccountScope'] = ACCOUNT_SCOPE_MAP[account_scope]

    # Only proceed if we have the required parameters
    if not all(
        key in params
        for key in ['SavingsPlansType', 'TermInYears', 'PaymentOption', 'AccountScope']
    ):
        return {
            'error': f'Missing required parameters for Cost Explorer API. Available config: {config}'
        }

    # Add lookback period if available
    if lookback_period is not None and lookback_period in LOOKBACK_PERIOD_MAP:
        lookback_value = LOOKBACK_PERIOD_MAP.get(lookback_period)
        if lookback_value is not None:
            params['LookbackPeriodInDays'] = lookback_value

    try:
        # Call Cost Explorer API
        response = ce_client.get_savings_plans_purchase_recommendation(**params)
        return response.get('SavingsPlansPurchaseRecommendation', {})
    except Exception as e:
        await ctx.error(f'Error getting Savings Plans recommendation: {str(e)}')
        return {'error': f'Error getting Savings Plans recommendation: {str(e)}'}


async def get_reserved_instances_recommendation(
    ctx: Context, recommendation: Dict[str, Any], ce_client
) -> Dict[str, Any]:
    """Get Reserved Instance recommendation details from Cost Explorer."""
    # Get recommendation details
    recommended_details = recommendation.get('recommendedResourceDetails', {})

    # Find the Reserved Instances key in recommended details
    ri_key = None
    for key in recommended_details.keys():
        if key.endswith('ReservedInstances'):
            ri_key = key
            break

    if not ri_key:
        return {
            'error': f'No Reserved Instances details found. Available keys: {list(recommended_details.keys())}'
        }

    # Extract configuration
    config = recommended_details[ri_key].get('configuration', {})
    lookback_period = recommendation.get('recommendationLookbackPeriodInDays')

    # Build parameters for Cost Explorer API
    params = {}

    # Map service
    if ri_key in SERVICE_MAP:
        params['Service'] = SERVICE_MAP[ri_key]

    # Map term
    term = config.get('term')
    if term and term in TERM_MAP:
        params['TermInYears'] = TERM_MAP[term]

    # Map payment option
    payment_option = config.get('paymentOption')
    if payment_option and payment_option in PAYMENT_OPTION_MAP:
        params['PaymentOption'] = PAYMENT_OPTION_MAP[payment_option]

    # Only proceed if we have the required parameters
    if not all(key in params for key in ['Service', 'TermInYears', 'PaymentOption']):
        return {
            'error': f'Missing required parameters for Cost Explorer API. Available config: {config}'
        }

    # Add lookback period if available
    if lookback_period is not None and lookback_period in LOOKBACK_PERIOD_MAP:
        lookback_value = LOOKBACK_PERIOD_MAP.get(lookback_period)
        if lookback_value is not None:
            params['LookbackPeriodInDays'] = lookback_value

    try:
        # Call Cost Explorer API
        response = ce_client.get_reservation_purchase_recommendation(**params)
        return response
    except Exception as e:
        await ctx.error(f'Error getting Reserved Instance recommendation: {str(e)}')
        return {'error': f'Error getting Reserved Instance recommendation: {str(e)}'}


async def get_compute_optimizer_data(
    ctx: Context, recommendation: Dict[str, Any]
) -> Dict[str, Any]:
    """Get additional data from Compute Optimizer for compute resource recommendations."""
    action_type = recommendation.get('actionType')
    resource_type = recommendation.get('currentResourceType')
    resource_arn = recommendation.get('resourceArn')
    region_name = recommendation.get('region')

    if not resource_arn:
        return {'error': 'No resource ARN found in recommendation'}

    try:
        # Initialize Compute Optimizer client using shared utility
        compute_optimizer = create_aws_client('compute-optimizer', region_name=region_name)

        # Handle Stop and Delete recommendations
        if action_type in [ACTION_TYPE_STOP, ACTION_TYPE_DELETE]:
            response = compute_optimizer.get_idle_recommendations(resourceArns=[resource_arn])
            return response

        # Handle resource-specific recommendations
        if resource_type == RESOURCE_TYPE_ECS_SERVICE:
            response = compute_optimizer.get_ecs_service_recommendations(
                serviceArns=[resource_arn]
            )
            return response
        elif resource_type == RESOURCE_TYPE_LAMBDA_FUNCTION:
            response = compute_optimizer.get_lambda_function_recommendations(
                functionArns=[resource_arn]
            )
            return response
        elif resource_type == RESOURCE_TYPE_EBS_VOLUME:
            response = compute_optimizer.get_ebs_volume_recommendations(volumeArns=[resource_arn])
            return response
        elif resource_type == RESOURCE_TYPE_EC2_INSTANCE:
            response = compute_optimizer.get_ec2_instance_recommendations(
                instanceArns=[resource_arn]
            )
            # Strip recommendation options to reduce response size
            if 'instanceRecommendations' in response:
                for instance in response['instanceRecommendations']:
                    if 'recommendationOptions' in instance:
                        del instance['recommendationOptions']
            return response
        elif resource_type == RESOURCE_TYPE_EC2_ASG:
            response = compute_optimizer.get_auto_scaling_group_recommendations(
                autoScalingGroupArns=[resource_arn]
            )
            return response
        elif resource_type == RESOURCE_TYPE_RDS:
            response = compute_optimizer.get_rds_instance_recommendations(
                instanceArns=[resource_arn]
            )
            return response
        else:
            return {'error': f'Unsupported resource type: {resource_type}'}
    except Exception as e:
        await ctx.error(f'Error getting Compute Optimizer data: {str(e)}')
        return {'error': f'Error getting Compute Optimizer data: {str(e)}'}


def format_timestamp(timestamp: Optional[int]) -> Optional[str]:
    """Format Unix timestamp to ISO format string."""
    if timestamp is None:
        return None

    try:
        return datetime.fromtimestamp(timestamp / 1000).isoformat()
    except Exception as e:
        return str(f'Error: {e}, Timestamp: {timestamp}')  # Return as string if conversion fails


def get_template_for_recommendation(
    recommendation: Dict[str, Any], additional_details: Dict[str, Any]
) -> Optional[str]:
    """Get the appropriate template for a recommendation based on its type."""
    action_type = recommendation.get('actionType')
    resource_type = recommendation.get('currentResourceType')

    # Map recommendation types to template files
    template_map = {
        'PurchaseSavingsPlans': 'savings_plans.template',
        'PurchaseReservedInstances': 'reserved_instances.template',
        'Stop': 'idle.template',
        'Delete': 'idle.template',
        'Ec2Instance': 'ec2_instance.template',
        'Ec2AutoScalingGroup': 'ec2_asg.template',
        'EbsVolume': 'ebs_volume.template',
        'EcsService': 'ecs_service.template',
        'LambdaFunction': 'lambda_function.template',
        'RdsDbInstance': 'rds_database.template',
    }

    # Determine template file
    template_file = None
    if action_type in template_map:
        template_file = template_map[action_type]
    elif resource_type in template_map:
        template_file = template_map[resource_type]

    if not template_file:
        return None

    # Load template content
    try:
        # The templates ship with the billing code that these recommendations come from.
        template_path = (
            Path(__file__).resolve().parent.parent
            / 'billing'
            / 'templates'
            / 'recommendation_templates'
            / template_file
        )
        if template_path.exists():
            return template_path.read_text(encoding='utf-8')
        logger.warning(f'Recommendation template not found: {template_path}')
    except Exception as e:  # the template is optional: the recommendation is returned without it
        logger.warning(f'Could not read the recommendation template {template_file}: {e}')

    return None






@tool_with_call_parameters(billing_server, 
    name='session-sql',
    description="""Execute SQL queries on the persistent session database.

This tool queries tables created by other tools (like cost_explorer_sql) within the current session.
All tools share the same database, allowing cross-tool data analysis and joins.

Use this tool to:
- Query tables created by cost_explorer_sql and other tools
- Join data from multiple AWS APIs
- Perform complex analysis across different data sources

Common queries:
- SELECT name FROM sqlite_master WHERE type='table' -- List all tables
- SELECT * FROM [table_name] LIMIT 10 -- Preview table data""",
)
async def session_sql(
    ctx: Context,
    query: str,
    schema: Optional[List[str]] = None,
    data: Optional[List[List[Any]]] = None,
    table_name: Optional[str] = None,
) -> Dict[str, Any]:
    """Execute SQL query on the persistent session database, optionally adding user data first.

    Args:
        ctx: The MCP context object
        query: SQL query to execute
        schema: Optional column definitions for user data (e.g. ["service TEXT", "cost REAL"])
        data: Optional array of data rows to add to database before querying
        table_name: Optional name for user data table (auto-generated if not provided)

    Returns:
        Dict containing query results
    """
    try:
        # Generate a table name if one is not provided but data is
        if data and schema and not table_name:
            table_name = f'user_data_{str(uuid.uuid4())[:8]}'

        # Use the shared SQL utility to execute the query
        return await execute_session_sql(ctx, query, schema, data, table_name)

    except Exception as e:
        # Use shared error handler for consistent error reporting
        return await handle_aws_error(ctx, e, 'session_sql', 'SQL')






@tool_with_call_parameters(billing_server, 
    name='budgets',
    description="""Retrieves AWS budget information using the AWS Budgets API.

This tool uses the DescribeBudgets API to retrieve all budgets for an account.

The API returns information about:
- Budget names, types, and time periods
- Budget limits (amount and unit)
- Current actual spend
- Forecasted spend
- Cost filters applied to budgets

With this information, you can determine which budgets have been exceeded or are projected to exceed their limits.

The tool automatically retrieves the AWS account ID of the calling identity or uses the provided account_id.""",
)
async def budgets(
    ctx: Context,
    budget_name: Optional[str] = None,
    max_results: int = 100,
    account_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Retrieves AWS budget information using the AWS Budgets API.

    Args:
        ctx: The MCP context object
        budget_name: Optional budget name filter. If provided, only returns information for the specified budget.
        max_results: Maximum number of results to return. Defaults to 100.
        account_id: Optional AWS account ID. If not provided, it will be retrieved automatically.

    Returns:
        Dict containing the budget information
    """
    try:
        # Log the request
        await ctx.info(
            f'Retrieving budgets (budget_name={budget_name}, max_results={max_results})'
        )

        # Get the AWS account ID dynamically or use provided one
        if not account_id:
            account_id = await get_aws_account_id(ctx)
        await ctx.info(f'Using AWS Account ID: {account_id}')

        # Call describe_budgets
        return await describe_budgets(ctx, account_id, budget_name, max_results)

    except Exception as e:
        # Use shared error handler for consistent error reporting
        return await handle_aws_error(ctx, e, 'budgets', 'AWS Budgets')


async def get_aws_account_id(ctx: Context) -> str:
    """Retrieves the AWS account ID of the calling identity.

    Returns:
        str: The AWS account ID.

    Raises:
        Exception: If unable to retrieve the AWS account ID.
    """
    try:
        # Create an STS client using shared utility
        sts_client = create_aws_client('sts')

        await ctx.info('Retrieving AWS account ID from STS')

        # Call get-caller-identity to retrieve the account ID
        response = sts_client.get_caller_identity()

        # Extract and return the account ID
        return response['Account']
    except Exception as e:
        # Proper error handling - raise the exception with a clear message
        raise Exception(f'Failed to retrieve AWS account ID: {str(e)}')


async def describe_budgets(
    ctx: Context, account_id: str, budget_name: Optional[str], max_results: int
) -> Dict[str, Any]:
    """Retrieves budgets using the AWS Budgets API.

    Args:
        ctx: The MCP context object.
        account_id: The AWS account ID.
        budget_name: Optional budget name filter.
        max_results: Maximum number of results to return.

    Returns:
        Dict containing the formatted budget information.
    """
    try:
        # Prepare the request parameters
        request_params = {'AccountId': account_id, 'MaxResults': max_results}

        # Initialize Budgets client using shared utility
        budgets_client = create_aws_client('budgets', region_name='cn-north-1')

        # Collect all budgets with internal pagination
        all_budgets = []
        next_token = None
        page_count = 0

        while True:
            page_count += 1
            if next_token:
                request_params['NextToken'] = next_token

            remaining = max_results - len(all_budgets)
            if remaining <= 0:
                break
            request_params['MaxResults'] = min(100, remaining)

            await ctx.info(f'Fetching budgets page {page_count}')
            response = budgets_client.describe_budgets(**request_params)

            page_budgets = response.get('Budgets', [])
            all_budgets.extend(page_budgets)

            await ctx.info(f'Retrieved {len(page_budgets)} budgets (total: {len(all_budgets)})')

            next_token = response.get('NextToken')
            if not next_token:
                break

        # Format the response for better readability
        formatted_budgets = format_budgets(all_budgets)

        # Handle budget name filtering client-side if provided
        if budget_name:
            filtered_budgets = [
                b for b in formatted_budgets if b.get('budget_name') == budget_name
            ]
            await ctx.info(f"Filtered to {len(filtered_budgets)} budgets matching '{budget_name}'")
            formatted_budgets = filtered_budgets

        # Return success response using shared format_response utility
        return format_response(
            'success',
            {
                'budgets': formatted_budgets,
                'total_count': len(formatted_budgets),
                'account_id': account_id,
            },
        )

    except Exception as e:
        # Use shared error handler for consistent error reporting
        return await handle_aws_error(ctx, e, 'describe_budgets', 'AWS Budgets')


def format_budgets(budgets: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Formats the budget objects from the AWS API response.

    Args:
        budgets: List of budget objects from the AWS API.

    Returns:
        List of formatted budget objects.
    """
    formatted_budgets = []

    for budget in budgets:
        formatted_budget = {
            'budget_name': budget.get('BudgetName'),
            'budget_type': budget.get('BudgetType'),
            'time_unit': budget.get('TimeUnit'),
        }

        # Add limit if present
        if 'BudgetLimit' in budget:
            formatted_budget['budget_limit'] = {
                'amount': budget['BudgetLimit'].get('Amount'),
                'unit': budget['BudgetLimit'].get('Unit'),
                'formatted': f'{budget["BudgetLimit"].get("Amount")} {budget["BudgetLimit"].get("Unit")}',
            }

        # Add calculated spend if present
        if 'CalculatedSpend' in budget:
            calculated_spend = budget['CalculatedSpend']
            calculated_spend_dict: Dict[str, Any] = {}

            if 'ActualSpend' in calculated_spend:
                actual = calculated_spend['ActualSpend']
                calculated_spend_dict['actual_spend'] = {
                    'amount': actual.get('Amount'),
                    'unit': actual.get('Unit'),
                    'formatted': f'{actual.get("Amount")} {actual.get("Unit")}',
                }

            if 'ForecastedSpend' in calculated_spend:
                forecast = calculated_spend['ForecastedSpend']
                calculated_spend_dict['forecasted_spend'] = {
                    'amount': forecast.get('Amount'),
                    'unit': forecast.get('Unit'),
                    'formatted': f'{forecast.get("Amount")} {forecast.get("Unit")}',
                }

            formatted_budget['calculated_spend'] = calculated_spend_dict

        # Add cost filters if present
        if 'CostFilters' in budget and budget['CostFilters']:
            formatted_budget['cost_filters'] = budget['CostFilters']

        # Add time period if present
        if 'TimePeriod' in budget:
            time_period = budget['TimePeriod']
            time_period_dict: Dict[str, Any] = {}

            if 'Start' in time_period:
                time_period_dict['start'] = (
                    time_period['Start'].strftime('%Y-%m-%d')
                    if isinstance(time_period['Start'], datetime)
                    else time_period['Start']
                )

            if 'End' in time_period:
                time_period_dict['end'] = (
                    time_period['End'].strftime('%Y-%m-%d')
                    if isinstance(time_period['End'], datetime)
                    else time_period['End']
                )

            formatted_budget['time_period'] = time_period_dict

        # Add budget status (derived field)
        calculated_spend = formatted_budget.get('calculated_spend')
        budget_limit = formatted_budget.get('budget_limit')

        if (
            calculated_spend is not None
            and isinstance(calculated_spend, dict)
            and 'actual_spend' in calculated_spend
            and budget_limit is not None
            and isinstance(budget_limit, dict)
        ):
            actual_spend = calculated_spend.get('actual_spend')
            if actual_spend and isinstance(actual_spend, dict) and 'amount' in actual_spend:
                actual_amount = float(actual_spend['amount'])
                limit_amount = float(budget_limit['amount'])

                if actual_amount >= limit_amount:
                    formatted_budget['status'] = 'EXCEEDED'
                elif 'forecasted_spend' in calculated_spend:
                    forecasted_spend = calculated_spend.get('forecasted_spend')
                    if (
                        forecasted_spend
                        and isinstance(forecasted_spend, dict)
                        and 'amount' in forecasted_spend
                    ):
                        forecast_amount = float(forecasted_spend['amount'])
                        if forecast_amount >= limit_amount:
                            formatted_budget['status'] = 'FORECASTED_TO_EXCEED'
                        else:
                            formatted_budget['status'] = 'OK'
                    else:
                        formatted_budget['status'] = 'OK'
                else:
                    formatted_budget['status'] = 'OK'
            else:
                formatted_budget['status'] = 'OK'

        formatted_budgets.append(formatted_budget)

    return formatted_budgets




# FastMCP server instance


def validate_query_is_readonly_select(query: str) -> str | None:
    """Validate that a user-supplied query is a read-only SELECT or WITH...SELECT.

    Returns None if valid, or an error message string if invalid.
    """
    # Substitute {table} placeholder with a valid identifier for parsing
    parseable = query.replace('{table}', '__placeholder_table__')
    try:
        statements = sqlglot.parse(parseable, read='trino')
    except SqlglotParseError as e:
        return f'Query validation failed: unable to parse SQL: {e}'
    if not statements:
        return 'Query validation failed: empty query.'
    if len(statements) > 1:
        return 'Query validation failed: multiple statements are not allowed.'
    stmt = statements[0]
    if stmt is None:
        return 'Query validation failed: unable to parse SQL statement.'
    # Only allow top-level SELECT (which includes WITH...SELECT CTEs)
    if stmt.key != 'select':
        return f'Query validation failed: only SELECT queries are allowed, got {stmt.key.upper()}.'
    # Scan for any DDL/DML nested in CTE definitions
    _FORBIDDEN = {
        'create',
        'drop',
        'alter',
        'insert',
        'update',
        'delete',
        'merge',
        'grant',
        'revoke',
    }
    for node in stmt.walk():
        if node.key in _FORBIDDEN:
            return f'Query validation failed: {node.key.upper()} statements are not allowed.'
    return None


# Using constants from centralized constants.py file
# STORAGE_LENS_DEFAULT_DATABASE: Default database name for Storage Lens data
# STORAGE_LENS_DEFAULT_TABLE: Default table name for Storage Lens data
# ATHENA_MAX_RETRIES: Maximum number of retries for Athena query completion
# ATHENA_RETRY_DELAY_SECONDS: Delay between retries in seconds
# ENV_STORAGE_LENS_MANIFEST_LOCATION: Environment variable for S3 URI to manifest file
# ENV_STORAGE_LENS_OUTPUT_LOCATION: Environment variable for S3 location for Athena query results


# Schema format enum
class SchemaFormat(Enum):
    """Storage Lens data format."""

    CSV = 'CSV'
    PARQUET = 'PARQUET'


# Helper classes for typed data
class ColumnDefinition(TypedDict):
    """Column definition for Athena tables."""

    name: str
    type: str


class SchemaInfo(TypedDict):
    """Schema information for Storage Lens data."""

    format: SchemaFormat
    columns: List[ColumnDefinition]
    skip_header: bool


class ManifestFile(TypedDict):
    """Manifest file information."""

    key: str
    last_modified: datetime


class AthenaQueryExecution(TypedDict):
    """Athena query execution information."""

    query_execution_id: str
    status: str


class ManifestHandler:
    """Handler for S3 Storage Lens manifest files."""

    def __init__(self, ctx: Context):
        """Initialize the S3 client.

        Args:
            ctx: MCP context for logging
        """
        self.ctx = ctx
        self.s3_client = create_aws_client('s3')

    async def get_manifest(self, manifest_location: str) -> Dict[str, Any]:
        """Locate and parse the manifest file from S3.

        Args:
            manifest_location: S3 URI to manifest file or folder containing manifest files
                (e.g., 's3://bucket-name/path/to/manifest.json' or 's3://bucket-name/path/to/folder/')

        Returns:
            Dict[str, Any]: Parsed manifest JSON content
        """
        try:
            # Parse the S3 URI to get bucket and key
            parsed_uri = urlparse(manifest_location)
            bucket = parsed_uri.netloc
            key = parsed_uri.path.lstrip('/')

            await self.ctx.info(f'Looking for manifest at s3://{bucket}/{key}')

            if key.endswith('manifest.json'):
                return await self._read_manifest_file(bucket, key)
            else:
                return await self._find_latest_manifest(bucket, key)

        except Exception as e:
            await self.ctx.error(f'Failed to get manifest: {str(e)}')
            raise

    async def _read_manifest_file(self, bucket: str, key: str) -> Dict[str, Any]:
        """Read and parse a manifest file from S3.

        Args:
            bucket: S3 bucket name
            key: S3 object key for the manifest file

        Returns:
            Dict[str, Any]: Parsed manifest JSON content
        """
        try:
            response = self.s3_client.get_object(Bucket=bucket, Key=key)
            manifest_content = json.loads(response['Body'].read().decode('utf-8'))
            await self.ctx.info(f'Successfully read manifest file at s3://{bucket}/{key}')
            return manifest_content
        except Exception as e:
            await self.ctx.error(f'Failed to read manifest file at s3://{bucket}/{key}: {str(e)}')
            raise Exception(f'Failed to read manifest file at s3://{bucket}/{key}: {str(e)}')

    async def _find_latest_manifest(self, bucket: str, key: str) -> Dict[str, Any]:
        """Find the latest manifest.json file in the specified S3 location.

        Args:
            bucket: S3 bucket name
            key: S3 prefix to search for manifest files

        Returns:
            Dict[str, Any]: Parsed manifest JSON content
        """
        # Ensure key ends with a slash
        if not key.endswith('/'):
            key += '/'

        await self.ctx.info(f'Searching for manifest.json files in s3://{bucket}/{key}')

        try:
            # List objects with the prefix and filter for manifest.json files
            manifest_files = []

            # Use pagination to handle large directories
            paginator = self.s3_client.get_paginator('list_objects_v2')
            for page in paginator.paginate(Bucket=bucket, Prefix=key):
                if 'Contents' in page:
                    for obj in page['Contents']:
                        if obj['Key'].endswith('manifest.json'):
                            # Use the ManifestFile structure
                            manifest_file = ManifestFile(
                                key=obj['Key'], last_modified=obj['LastModified']
                            )
                            manifest_files.append(manifest_file)

            if not manifest_files:
                raise Exception(f'No manifest.json files found at s3://{bucket}/{key}')

            # Sort by last modified date to get the latest
            latest_manifest = sorted(
                manifest_files, key=lambda x: x['last_modified'], reverse=True
            )[0]

            # Log only the selected latest manifest file
            await self.ctx.info(
                f'Selected latest manifest: s3://{bucket}/{latest_manifest["key"]} '
                f'(Last Modified: {latest_manifest["last_modified"]})'
            )

            # Get the content of the latest manifest file
            return await self._read_manifest_file(bucket, latest_manifest['key'])

        except Exception as e:
            await self.ctx.error(
                f'Failed to locate manifest file in s3://{bucket}/{key}: {str(e)}'
            )
            raise Exception(f'Failed to locate manifest file in s3://{bucket}/{key}: {str(e)}')

    def extract_data_location(self, manifest: Dict[str, Any]) -> str:
        """Extract the S3 location of the data files from the manifest.

        Args:
            manifest: Parsed manifest JSON content

        Returns:
            str: S3 URI to the data files
        """
        report_files = manifest.get('reportFiles', [])

        if not report_files:
            raise Exception('No report files found in manifest')

        # Determine the S3 location of the report files
        sample_file = report_files[0]['key']
        parsed_uri = urlparse(sample_file)

        if not parsed_uri.netloc:
            # If the key is relative, construct the full path
            destination_bucket = manifest.get('destinationBucket', '')
            if destination_bucket.startswith('arn:aws:s3:::'):
                bucket_name = destination_bucket.replace('arn:aws:s3:::', '')
            else:
                bucket_name = destination_bucket

            data_location = f's3://{bucket_name}/{sample_file}'
        else:
            data_location = sample_file

        # Return the directory containing the data files
        return '/'.join(data_location.split('/')[:-1])

    def parse_schema(self, manifest: Dict[str, Any]) -> SchemaInfo:
        """Parse the schema information from the manifest.

        Args:
            manifest: Parsed manifest JSON content

        Returns:
            SchemaInfo: Schema information including format, column definitions, etc.
        """
        report_format = manifest.get('reportFormat', 'CSV')
        report_schema = manifest.get('reportSchema', '')

        if report_format.upper() == 'CSV':
            # For CSV, the schema is a comma-separated list of column names
            columns = report_schema.split(',')
            column_definitions = []

            for column in columns:
                # Default to string type for all columns
                column_definitions.append(ColumnDefinition(name=column.strip(), type='STRING'))

            return SchemaInfo(
                format=SchemaFormat.CSV, columns=column_definitions, skip_header=True
            )
        else:  # Parquet format
            # For Parquet, we need to parse the message schema
            schema_str = report_schema

            # Extract field definitions from the Parquet message schema
            field_pattern = r'required\s+(\w+)\s+(\w+);'
            matches = re.findall(field_pattern, schema_str)

            column_definitions = []
            for match in matches:
                data_type, field_name = match
                # Map Parquet types to Athena types
                if data_type.lower() == 'string':
                    athena_type = 'STRING'
                elif data_type.lower() == 'long':
                    athena_type = 'BIGINT'
                elif data_type.lower() == 'double':
                    athena_type = 'DOUBLE'
                else:
                    athena_type = 'STRING'  # Default to STRING for unknown types

                column_definitions.append(ColumnDefinition(name=field_name, type=athena_type))

            return SchemaInfo(
                format=SchemaFormat.PARQUET, columns=column_definitions, skip_header=False
            )


class AthenaHandler:
    """Handler for Athena operations on S3 Storage Lens data."""

    def __init__(self, ctx: Context):
        """Initialize the Athena client.

        Args:
            ctx: MCP context for logging
        """
        self.ctx = ctx
        # Create Athena client using shared utility function
        self.athena_client = create_aws_client('athena')

    async def create_database(self, database_name: str, output_location: str) -> None:
        """Create an Athena database if it doesn't exist.

        Args:
            database_name: Name of the database to create
            output_location: S3 location for query results
        """
        create_db_query = f'CREATE DATABASE IF NOT EXISTS {database_name}'
        await self.execute_query(create_db_query, 'default', output_location)

    async def create_table_for_csv(
        self,
        database_name: str,
        table_name: str,
        schema_info: SchemaInfo,
        data_location: str,
        output_location: str,
    ) -> None:
        """Create an Athena table for CSV data.

        Args:
            database_name: Name of the database
            table_name: Name of the table to create
            schema_info: Schema information from manifest
            data_location: S3 location of the data files
            output_location: S3 location for query results
        """
        column_definitions = []
        for column in schema_info['columns']:
            column_definitions.append(f'`{column["name"]}` {column["type"]}')

        create_table_query = f"""
        CREATE EXTERNAL TABLE IF NOT EXISTS {database_name}.{table_name} (
            {', '.join(column_definitions)}
        )
        ROW FORMAT DELIMITED
        FIELDS TERMINATED BY ','
        STORED AS TEXTFILE
        LOCATION '{data_location}'
        TBLPROPERTIES ('skip.header.line.count'='1')
        """

        await self.execute_query(create_table_query, database_name, output_location)

    async def create_table_for_parquet(
        self,
        database_name: str,
        table_name: str,
        schema_info: SchemaInfo,
        data_location: str,
        output_location: str,
    ) -> None:
        """Create an Athena table for Parquet data.

        Args:
            database_name: Name of the database
            table_name: Name of the table to create
            schema_info: Schema information from manifest
            data_location: S3 location of the data files
            output_location: S3 location for query results
        """
        column_definitions = []
        for column in schema_info['columns']:
            column_definitions.append(f'`{column["name"]}` {column["type"]}')

        create_table_query = f"""
        CREATE EXTERNAL TABLE IF NOT EXISTS {database_name}.{table_name} (
            {', '.join(column_definitions)}
        )
        STORED AS PARQUET
        LOCATION '{data_location}'
        """

        await self.execute_query(create_table_query, database_name, output_location)

    async def setup_table(
        self,
        database_name: str,
        table_name: str,
        schema_info: SchemaInfo,
        data_location: str,
        output_location: str,
    ) -> None:
        """Set up an Athena table based on the schema information.

        Args:
            database_name: Name of the database
            table_name: Name of the table to create
            schema_info: Schema information from manifest
            data_location: S3 location of the data files
            output_location: S3 location for query results
        """
        await self.ctx.info(f'Setting up Athena table {database_name}.{table_name}')
        await self.ctx.info(f'Data location: {data_location}')
        await self.ctx.info(f'Schema format: {schema_info["format"]}')
        await self.ctx.info(f'Columns: {[col["name"] for col in schema_info["columns"]]}')

        # Create database if it doesn't exist
        await self.create_database(database_name, output_location)

        # Create table based on format
        if schema_info['format'] == SchemaFormat.CSV:
            await self.ctx.info('Creating table for CSV format')
            await self.create_table_for_csv(
                database_name, table_name, schema_info, data_location, output_location
            )
        else:  # Parquet format
            await self.ctx.info('Creating table for Parquet format')
            await self.create_table_for_parquet(
                database_name, table_name, schema_info, data_location, output_location
            )

    async def execute_query(
        self, query: str, database_name: str, output_location: str
    ) -> AthenaQueryExecution:
        """Execute an Athena query.

        Args:
            query: SQL query to execute
            database_name: Athena database name to use
            output_location: S3 location for Athena query results

        Returns:
            AthenaQueryExecution: Query execution ID and status
        """
        try:
            await self.ctx.info(f'Executing Athena query on database {database_name}:')
            await self.ctx.info(f'Query: {query}')
            await self.ctx.info(f'Output location: {output_location}')

            # Start query execution
            response = self.athena_client.start_query_execution(
                QueryString=query,
                QueryExecutionContext={'Database': database_name},
                ResultConfiguration={'OutputLocation': output_location},
            )

            query_execution_id = response['QueryExecutionId']
            await self.ctx.info(f'Query execution ID: {query_execution_id}')

            return AthenaQueryExecution(query_execution_id=query_execution_id, status='STARTED')

        except Exception as e:
            await self.ctx.error(f'Error starting Athena query: {str(e)}')
            # Use shared error handler
            raise Exception(f'Error starting Athena query: {str(e)}')

    async def wait_for_query_completion(
        self, query_execution_id: str, max_retries: int = ATHENA_MAX_RETRIES
    ) -> Dict[str, Any]:
        """Wait for an Athena query to complete.

        Args:
            query_execution_id: Query execution ID
            max_retries: Maximum number of retries

        Returns:
            Dict[str, Any]: Query execution status
        """
        try:
            state = 'RUNNING'  # Initial state assumption
            retries = 0

            await self.ctx.info(f'Waiting for Athena query {query_execution_id} to complete...')

            while (state == 'RUNNING' or state == 'QUEUED') and retries < max_retries:
                response = self.athena_client.get_query_execution(
                    QueryExecutionId=query_execution_id
                )
                state = response['QueryExecution']['Status']['State']

                await self.ctx.info(f'Query state: {state} (retry {retries}/{max_retries})')

                if state == 'FAILED':
                    reason = response['QueryExecution']['Status'].get(
                        'StateChangeReason', 'Unknown error'
                    )
                    await self.ctx.error(f'Query failed: {reason}')
                    raise Exception(f'Query failed: {reason}')
                elif state == 'SUCCEEDED':
                    await self.ctx.info(f'Query succeeded after {retries} retries')
                    return response['QueryExecution']

                # Wait before checking again
                await asyncio.sleep(ATHENA_RETRY_DELAY_SECONDS)
                retries += 1

            if retries >= max_retries:
                await self.ctx.error(f'Query timed out after {max_retries} retries')
                raise Exception('Query timed out')

            # This should never be reached due to the exception above, but return empty dict for type safety
            return {'status': 'ERROR', 'message': 'Query timed out'}

        except Exception as e:
            # Use shared error handler for consistent error reporting
            await self.ctx.error(f'Error waiting for query completion: {str(e)}')
            raise

    async def get_query_results(self, query_execution_id: str) -> Dict[str, Any]:
        """Get the results of a completed Athena query.

        Args:
            query_execution_id: Query execution ID

        Returns:
            Dict[str, Any]: Query results and metadata
        """
        try:
            # Get query results
            results_response = self.athena_client.get_query_results(
                QueryExecutionId=query_execution_id
            )

            # Process results
            columns = [
                col['Label']
                for col in results_response['ResultSet']['ResultSetMetadata']['ColumnInfo']
            ]
            rows = []

            # Skip header row if it exists
            result_rows = results_response['ResultSet']['Rows']
            start_index = (
                1 if len(result_rows) > 0 and len(columns) == len(result_rows[0]['Data']) else 0
            )

            for row in result_rows[start_index:]:
                values = []
                for item in row['Data']:
                    values.append(item.get('VarCharValue', ''))
                rows.append(dict(zip(columns, values)))

            return {'columns': columns, 'rows': rows}

        except Exception as e:
            # Use shared error handler for consistent error reporting
            await self.ctx.error(f'Error getting query results: {str(e)}')
            raise

    def determine_output_location(
        self, data_location: str, output_location: Optional[str] = None
    ) -> str:
        """Determine the output location for Athena query results.

        Args:
            data_location: S3 location of the data files
            output_location: User-provided output location

        Returns:
            str: S3 location for Athena query results
        """
        if output_location:
            return output_location

        # If output_location is not provided, use the same bucket as the data
        parsed_data_uri = urlparse(data_location)
        bucket = parsed_data_uri.netloc
        return f's3://{bucket}/athena-results/'


class StorageLensQueryTool:
    """Tool for querying S3 Storage Lens metrics using Athena."""

    def __init__(self, ctx: Context):
        """Initialize the manifest and Athena handlers.

        Args:
            ctx: MCP context for logging
        """
        self.ctx = ctx
        self.manifest_handler = ManifestHandler(ctx)
        self.athena_handler = AthenaHandler(ctx)

    async def query_storage_lens(
        self,
        query: str,
        manifest_location: str,
        database_name: str = STORAGE_LENS_DEFAULT_DATABASE,
        table_name: str = STORAGE_LENS_DEFAULT_TABLE,
        output_location: Optional[str] = None,
    ) -> Dict[str, Any]:
        """Query S3 Storage Lens metrics using Athena.

        Args:
            query: SQL query to execute against Storage Lens data
            manifest_location: S3 URI to manifest file or folder
            database_name: Athena database name (defaults to 'storage_lens_db')
            table_name: Athena table name (defaults to 'storage_lens_metrics')
            output_location: S3 location for query results (optional)

        Returns:
            Dict[str, Any]: Query results and metadata
        """
        try:
            # 1. Locate and parse manifest file
            manifest = await self.manifest_handler.get_manifest(manifest_location)

            # 2. Extract data location and schema information
            data_location = self.manifest_handler.extract_data_location(manifest)
            schema_info = self.manifest_handler.parse_schema(manifest)

            # 3. Determine output location if not provided
            if not output_location:
                output_location = self.athena_handler.determine_output_location(data_location)

            # 4. Setup Athena database and table if needed
            await self.athena_handler.setup_table(
                database_name, table_name, schema_info, data_location, output_location
            )

            # 5. Replace {table} placeholder in query with actual table name
            formatted_query = query
            if '{table}' in query:
                formatted_query = query.replace('{table}', f'{database_name}.{table_name}')
            elif f'{database_name}.{table_name}' not in query:
                # If query doesn't contain the full table name and doesn't have the placeholder
                # then prepend the database and table name to the FROM clause
                if ' from ' in query.lower():
                    formatted_query = query.lower().replace(
                        ' from ', f' FROM {database_name}.{table_name} '
                    )
                else:
                    raise Exception(
                        'Query must either contain {table} placeholder or explicitly reference the table.'
                    )

            # 6. Execute query
            query_result = await self.athena_handler.execute_query(
                formatted_query, database_name, output_location
            )

            # 7. Wait for query to complete
            execution_details = await self.athena_handler.wait_for_query_completion(
                query_result['query_execution_id']
            )

            # 8. Get query results
            results = await self.athena_handler.get_query_results(
                query_result['query_execution_id']
            )

            # 9. Add query statistics and metadata
            stats = execution_details['Statistics']
            formatted_response = {
                'execution_time_ms': stats.get('TotalExecutionTimeInMillis', 0),
                'data_scanned_bytes': stats.get('DataScannedInBytes', 0),
                'engine_execution_time_ms': stats.get('EngineExecutionTimeInMillis', 0),
                'columns': results['columns'],
                'rows': results['rows'],
                'query': formatted_query,
                'manifest_location': manifest_location,
                'data_location': data_location,
            }

            return format_response('success', formatted_response)

        except Exception as e:
            # Use shared error handler for consistent error reporting
            return await handle_aws_error(self.ctx, e, 'query_storage_lens', 'Storage Lens')


@tool_with_call_parameters(billing_server, 
    name='storage-lens',
    description="""Query S3 Storage Lens metrics data using Athena SQL.

IMPORTANT USAGE GUIDELINES:
- Before using this tool, provide a 1-3 sentence explanation starting with "EXPLANATION:"
- Use standard SQL syntax for Athena queries
- Use {table} as a placeholder for the Storage Lens metrics table name
- Perform aggregations (GROUP BY) when analyzing data across multiple dimensions

This tool allows you to analyze S3 Storage Lens metrics data using SQL queries.
Storage Lens provides metrics about your S3 storage, including:

- Storage metrics: Total bytes, object counts by storage class
- Cost optimization metrics: Transition opportunities, incomplete multipart uploads
- Data protection metrics: Replication, versioning, encryption status
- Activity metrics: Upload, download, and request metrics

STORAGE LENS EXPORT SCHEMA:
The Storage Lens export data has the following standard columns:
- version_number: The version of the S3 Storage Lens metrics being used
- configuration_id: The configuration_id of your S3 Storage Lens configuration
- report_date: The date that the metrics were tracked
- aws_account_number: Your AWS account number
- aws_region: The AWS Region for which the metrics are being tracked
- storage_class: The storage class (STANDARD, STANDARD_IA, GLACIER, etc.)
- record_type: The type of artifact being reported (ACCOUNT, BUCKET, PREFIX, STORAGE_LENS_GROUP_BUCKET, STORAGE_LENS_GROUP_ACCOUNT)
- record_value: The value of the record_type artifact (account ID, bucket name, prefix, or Storage Lens group ARN)
- bucket_name: The name of the bucket (when record_type is BUCKET or PREFIX)
- metric_name: The name of the metric (e.g., 'StorageBytes', 'ObjectCount', 'EncryptedStorageBytes')
- metric_value: The numeric value of the metric

IMPORTANT: Metrics are stored in rows, not columns. Each row represents one metric value for a specific combination of dimensions.

Environment variables:
- STORAGE_LENS_MANIFEST_LOCATION: S3 URI to manifest file or folder (required)
- STORAGE_LENS_OUTPUT_LOCATION: S3 location for Athena query results (optional)

Example queries:
1. Top 10 buckets by storage size:
   SELECT
       bucket_name,
       SUM(CAST(metric_value AS BIGINT)) as total_size
   FROM {table}
   WHERE metric_name = 'StorageBytes'
   GROUP BY bucket_name
   ORDER BY total_size DESC
   LIMIT 10

2. Storage distribution by storage class:
   SELECT
       storage_class,
       SUM(CAST(metric_value AS BIGINT)) as total_size
   FROM {table}
   WHERE metric_name = 'StorageBytes'
   GROUP BY storage_class
   ORDER BY total_size DESC

3. Buckets with incomplete multipart uploads:
   SELECT
       bucket_name,
       SUM(CAST(metric_value AS BIGINT)) as incomplete_bytes
   FROM {table}
   WHERE metric_name = 'IncompleteMultipartUploadStorageBytes'
     AND CAST(metric_value AS BIGINT) > 0
   GROUP BY bucket_name
   ORDER BY incomplete_bytes DESC

4. Storage Distribution by Region and Storage Class:
   SELECT
       aws_region,
       storage_class,
       SUM(CAST(metric_value AS BIGINT)) as total_bytes
   FROM {table}
   WHERE metric_name = 'StorageBytes'
   GROUP BY aws_region, storage_class
   ORDER BY total_bytes DESC

5. Object Lifecycle Management Opportunities:
   SELECT
       aws_region,
       storage_class,
       SUM(CASE WHEN metric_name = 'NonCurrentVersionStorageBytes' THEN CAST(metric_value AS BIGINT) ELSE 0 END) as noncurrent_bytes,
       SUM(CASE WHEN metric_name = 'StorageBytes' THEN CAST(metric_value AS BIGINT) ELSE 0 END) as total_bytes
   FROM {table}
   WHERE metric_name IN ('NonCurrentVersionStorageBytes', 'StorageBytes')
   GROUP BY aws_region, storage_class
   HAVING SUM(CASE WHEN metric_name = 'NonCurrentVersionStorageBytes' THEN CAST(metric_value AS BIGINT) ELSE 0 END) > 0
   ORDER BY noncurrent_bytes DESC

6. Lifecycle Rule Analysis:
   SELECT
       bucket_name,
       SUM(CASE WHEN metric_name = 'TotalLifecycleRuleCount' THEN CAST(metric_value AS INTEGER) ELSE 0 END) as lifecycle_rule_count,
       SUM(CASE WHEN metric_name = 'StorageBytes' THEN CAST(metric_value AS BIGINT) ELSE 0 END) as total_bytes
   FROM {table}
   WHERE metric_name IN ('TotalLifecycleRuleCount', 'StorageBytes')
   GROUP BY bucket_name
   ORDER BY lifecycle_rule_count ASC, total_bytes DESC""",
)
async def storage_lens_run_query(
    ctx: Context,
    query: str,
    manifest_location: Optional[str] = None,
    output_location: Optional[str] = None,
    database_name: Optional[str] = None,
    table_name: Optional[str] = None,
) -> Dict[str, Any]:
    """Query S3 Storage Lens metrics data using Athena SQL.

    Args:
        ctx: The MCP context
        query: SQL query to execute against the data (use {table} as a placeholder for the table name)
        manifest_location: S3 URI to manifest file or folder (overrides environment variable)
        output_location: S3 location for Athena query results (overrides environment variable)
        database_name: Athena database name (defaults to 'storage_lens_db')
        table_name: Athena table name (defaults to 'storage_lens_metrics')

    Returns:
        Dict containing the query results and metadata
    """
    try:
        # Log the request
        await ctx.info(f'Running Storage Lens query: {query}')

        # Validate user-supplied query is a read-only SELECT
        validation_error = validate_query_is_readonly_select(query)
        if validation_error:
            return format_response('error', {}, validation_error)

        # Get manifest location from args or environment variable
        manifest_loc = manifest_location or os.environ.get(ENV_STORAGE_LENS_MANIFEST_LOCATION, '')
        if not manifest_loc:
            return format_response(
                'error',
                {},
                f"Missing manifest location. Provide 'manifest_location' parameter or set {ENV_STORAGE_LENS_MANIFEST_LOCATION} environment variable.",
            )

        # Get output location from args or environment variable (optional)
        output_loc = output_location or os.environ.get(ENV_STORAGE_LENS_OUTPUT_LOCATION, '')

        # Use default or provided database and table names
        db_name = database_name or STORAGE_LENS_DEFAULT_DATABASE
        tbl_name = table_name or STORAGE_LENS_DEFAULT_TABLE

        # Create the query tool
        query_tool = StorageLensQueryTool(ctx)

        # Execute the query
        result = await query_tool.query_storage_lens(
            query=query,
            manifest_location=manifest_loc,
            database_name=db_name,
            table_name=tbl_name,
            output_location=output_loc,
        )

        return result

    except Exception as e:
        # Use shared error handler for consistent error reporting
        return await handle_aws_error(ctx, e, 'storage_lens_run_query', 'Athena')
