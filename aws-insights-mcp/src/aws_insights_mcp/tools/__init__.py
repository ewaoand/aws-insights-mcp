"""The tools of the server, one module per category.

Each module defines its tools on its own FastMCP instance; ``aws_insights_mcp.server``
imports them into the server it exposes:

| Module | Tools |
|---|---|
| ``sign_in`` | sign in to IAM Identity Center, list accounts, status, sign out |
| ``api`` | run any read-only AWS API operation, list what may be run |
| ``billing`` | cost and usage, pricing, free tier, recommendations, budgets |
| ``cloudwatch_logs`` | Logs Insights queries, log group analysis, index recommendations |
| ``cloudwatch_metrics`` | metric data, metric metadata, metric analysis |
| ``cloudwatch_alarms`` | alarm history and investigation hints |
| ``cloudtrail`` | CloudTrail Lake queries |
| ``security`` | security services, findings, storage and network checks |
"""
