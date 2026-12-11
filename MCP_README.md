# MCP Mode in APIScan

## Getting Started

Provide the full MCP endpoint URL, including for example `/mcp`:

```powershell
python apiscan.py --mcp --url https://your-server.example/mcp --flow none
```

With authentication:

```powershell
python apiscan.py --mcp --url https://your-server.example/mcp --flow token --token "YOUR_TOKEN"
```

Existing authentication flows, API key, mTLS, proxy, timeout, TLS settings, and headers file remain available. An anonymous probe uses a separate client without tokens, cookies, API key, client certificate, or netrc credentials. With mTLS, this probe may fail to connect; that is recorded as unresolved.

In the GUI, Target URL shows the **MCP HTTP (--mcp)** option. Enter the MCP endpoint URL. In this mode, Swagger, crawling, and REST module choices are omitted from the command.

## What This Version Performs

- MCP initialization, protocol negotiation, and initialized notification.
- Discovery of advertised tools, resources, resource templates, and prompts, with pagination.
- Validation of tool JSON schemas and the structure of resource, template, and prompt metadata.
- A normal ping and a ping with an unknown Origin; observable CORS headers are checked for an allowed test Origin.
- Discovery without authentication and with an invalid bearer token.
- JSON and SSE responses, MCP result structures, bounded response size, timeouts, and discovery page counts.

Public discovery is described as an informative observation. This does not prove unauthorized tool access. Token audience, signatures, user isolation, resource content, and business rights are not proven by these discovery checks.

## Explicit Resource Reading and Prompt Retrieval

By default, APIScan does not execute `resources/read` or `prompts/get`. You can explicitly specify selected resources and prompts in a JSON file:

```json
[
  {"type": "resource", "uri": "file://example/report"},
  {"type": "prompt", "name": "summary", "arguments": {"topic": "test"}}
]
```

```powershell
python apiscan.py --mcp --url https://your-server.example/mcp --mcp-reads-file .\mcp_reads.json
```

Selections must match discovered resource URIs and prompt names. Prompt arguments are validated against argument definitions from `prompts/list`. Maximum 20 selections and 64 KiB per file. The server executes the requests; therefore, only read resources/prompts for which you have permission. APIScan does not retain or report the returned content and provided prompt arguments, but records that a selection was executed and how many content items/messages were returned. MCP server metadata and any side effects of resources/prompts remain untrusted; the option is therefore explicit and disabled by default.

## Scope

This is a comprehensive, non-destructive baseline audit, not a guarantee of full security assurance of an MCP server. Tool access with different users, OAuth token validation, backend authorization, tool implementations, prompt injection impact, and resource side effects require an authorized test setup and manual checks. APIScan does not perform automatic tool fuzzing or unselected tool calls. Origin/CORS results are observations of the tested endpoint and do not by themselves prove exploitability.

Supported protocol versions: `2025-11-25` (default), `2025-06-18`, and `2025-03-26`. Use `--mcp-version 2025-06-18` if needed. An unsupported negotiated version yields an incomplete scan. This version supports Streamable HTTP; stdio, the old HTTP+SSE transport form, protocol revisions from 2026, and SSE reconnection are explicitly out of scope.

This mode runs independently: do not provide `--swagger`, `--crawl`, or `--api1` through `--api11`. REST plan options are rejected. Existing REST fuzzers are not automatically unleashed on the MCP endpoint.

## Explicit Tool Calls

By default, `tools/call` is not executed, even if the server describes a tool as read-only. Server annotations and descriptions are untrusted metadata.

An explicit selection can be provided in a JSON file. Choose existing tool names and appropriate arguments from `mcp_inventory.json`. For example, only if the server actually has a suitable `echo` tool:

```json
[
  {"name": "echo", "arguments": {"text": "APIScan test"}}
]
```

```powershell
python apiscan.py --mcp --url https://your-server.example/mcp --mcp-calls-file .\mcp_calls.json
```

All selections are pre-validated against discovered JSON schemas. External schema references are not fetched. Maximum 20 explicit calls, maximum 64 KiB for the calls file. The option actually executes the selected actions; choose actions and test data that you want to run on the target server. Requests are not automatically retried. Tool arguments and tool results are not stored in reports; a returned tool error is described as an observation. A successful call does not prove correct business rights or absence of SSRF.

The schema validator `jsonschema>=4.18.0` is listed in requirements.txt and is only needed for explicit tool calls.

## Results

- `mcp_inventory.json`: server metadata, capabilities, and discovered definitions.
- `log/coverage_mcp.json`: execution, checks, and scope limitations.
- `log/telemetry_mcp.json`: protocol, discovery, and execution issues.
- `log/scan_modules.json`: MCP as the selected module.
- `api_mcp_report.html` and `module_reports.html`: MCP module findings.
- `review.html` and `combined_report.html`: findings and execution coverage.
- `all_audit_findings.json`: export including MCP coverage, diagnostics, and module selection.

Inventory data remains untrusted server data and is not executed as scanner instructions. Credentials and MCP session IDs are not stored as findings.

Exit code 0 means the selected checks completed, even if findings are present. Exit code 2 means an incomplete scan or configuration error. A completed discovery is not a complete MCP security audit. Automated SSRF/command-injection tests, two-user tests, AI prompt injection tests, and stdio are follow-up steps.

## Specification and Validation

Implementation based on the official [MCP lifecycle](https://modelcontextprotocol.io/specification/2025-11-25/basic/lifecycle), [Streamable HTTP transport](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports), [tools](https://modelcontextprotocol.io/specification/2025-11-25/server/tools), and [security best practices](https://modelcontextprotocol.io/docs/tutorials/security/security_best_practices).

Targeted MCP tests: `python -m pytest tests/test_mcp_audit.py`. These tests cover, among other things, opt-in behavior, selection validation, metadata and response structures, CORS observations, and data minimization for resources and prompts.
