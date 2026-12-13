//! Minimal JSON-RPC 2.0 MCP server and 8-tool schema registry.

use crate::tools::call_tool;
use crate::{McpBackend, crate_version};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::sync::Arc;

/// Supported MCP protocol revision advertised during `initialize`.
pub const MCP_PROTOCOL_VERSION: &str = "2025-03-26";

/// JSON-RPC 2.0 request or notification frame.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JsonRpcRequest {
    pub jsonrpc: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<Value>,
    pub method: String,
    #[serde(default)]
    pub params: Option<Value>,
}

/// JSON-RPC 2.0 error object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JsonRpcError {
    pub code: i64,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

/// JSON-RPC 2.0 response frame.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JsonRpcResponse {
    pub jsonrpc: String,
    pub id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<JsonRpcError>,
}

impl JsonRpcResponse {
    #[must_use]
    pub fn success(id: Value, result: Value) -> Self {
        Self {
            jsonrpc: "2.0".to_owned(),
            id,
            result: Some(result),
            error: None,
        }
    }

    #[must_use]
    pub fn err(id: Value, code: i64, message: impl Into<String>) -> Self {
        Self {
            jsonrpc: "2.0".to_owned(),
            id,
            result: None,
            error: Some(JsonRpcError {
                code,
                message: message.into(),
                data: None,
            }),
        }
    }
}

/// MCP `tools/call` content block.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolTextContent {
    #[serde(rename = "type")]
    pub kind: String,
    pub text: String,
}

/// MCP `tools/call` result envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CallToolResult {
    pub content: Vec<ToolTextContent>,
    pub is_error: bool,
}

impl CallToolResult {
    #[must_use]
    pub fn text(text: String) -> Self {
        Self {
            content: vec![ToolTextContent {
                kind: "text".to_owned(),
                text,
            }],
            is_error: false,
        }
    }

    #[must_use]
    pub fn error(message: impl Into<String>) -> Self {
        Self {
            content: vec![ToolTextContent {
                kind: "text".to_owned(),
                text: message.into(),
            }],
            is_error: true,
        }
    }
}

/// Stateful MCP server dispatcher backed by [`McpBackend`].
#[derive(Clone)]
pub struct McpServer {
    backend: Arc<dyn McpBackend>,
}

impl McpServer {
    #[must_use]
    pub fn new(backend: Arc<dyn McpBackend>) -> Self {
        Self { backend }
    }

    /// Handles a single JSON-RPC 2.0 request. Returns `None` for notifications.
    pub async fn handle(&self, req: JsonRpcRequest) -> Option<JsonRpcResponse> {
        if req.jsonrpc != "2.0" {
            return req
                .id
                .map(|id| JsonRpcResponse::err(id, -32600, "jsonrpc must be \"2.0\""));
        }

        if req.method.starts_with("notifications/") && req.id.is_none() {
            return None;
        }

        let id = req.id?;

        let response = match req.method.as_str() {
            "initialize" => JsonRpcResponse::success(id, initialize_result(req.params.as_ref())),
            "ping" => JsonRpcResponse::success(id, json!({})),
            "tools/list" => JsonRpcResponse::success(id, json!({ "tools": tool_definitions() })),
            "tools/call" => self.handle_tools_call(id, req.params).await,
            other => JsonRpcResponse::err(id, -32601, format!("method not found: {other}")),
        };
        Some(response)
    }

    async fn handle_tools_call(&self, id: Value, params: Option<Value>) -> JsonRpcResponse {
        let Some(params_val) = params else {
            return JsonRpcResponse::err(id, -32602, "missing tools/call params");
        };
        let name = params_val
            .get("name")
            .and_then(Value::as_str)
            .map(str::to_owned);
        let Some(tool_name) = name else {
            return JsonRpcResponse::err(id, -32602, "missing tool `name`");
        };
        let args = params_val
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| json!({}));

        let result = call_tool(self.backend.as_ref(), &tool_name, args).await;
        match serde_json::to_value(result) {
            Ok(val) => JsonRpcResponse::success(id, val),
            Err(err) => JsonRpcResponse::err(id, -32603, err.to_string()),
        }
    }
}

/// Builds the standard MCP `initialize` result payload.
#[must_use]
pub fn initialize_result(params: Option<&Value>) -> Value {
    let client_proto = params
        .and_then(|p| p.get("protocolVersion"))
        .and_then(Value::as_str);
    let negotiated = match client_proto {
        Some("2024-11-05") => "2024-11-05",
        _ => MCP_PROTOCOL_VERSION,
    };
    json!({
        "protocolVersion": negotiated,
        "capabilities": {
            "tools": {
                "listChanged": false
            }
        },
        "serverInfo": {
            "name": "vein",
            "version": crate_version(),
        },
        "instructions": "Use start_capture -> reproduce or run tests -> stop_capture -> compare_captures to inspect runtime SQL/HTTP bugs and prove fixes."
    })
}

/// Exact 8 MCP tools exposed by Vein (`get_status`, capture lifecycle, findings, request, compare, verify_fix).
#[must_use]
pub fn tool_definitions() -> Vec<Value> {
    vec![
        json!({
            "name": "get_status",
            "description": "Check Vein daemon status, listener ports, upstream configuration, active capture window, and SQL parse-failure count.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        }),
        json!({
            "name": "start_capture",
            "description": "Start a named capture window (default 300s timeout). Replaces any currently active capture with a notice.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "label": {
                        "type": "string",
                        "description": "Human-readable capture label (e.g. 'buggy-orders' or 'after-fix')."
                    },
                    "timeout_s": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 86400,
                        "default": 300,
                        "description": "Auto-stop timeout in seconds (default 300)."
                    }
                },
                "required": ["label"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "stop_capture",
            "description": "Flush settlement and stop the active capture window, returning request/query counts, findings per severity class, and top 5 heaviest routes.",
            "inputSchema": {
                "type": "object",
                "properties": {},
                "additionalProperties": false
            }
        }),
        json!({
            "name": "get_findings",
            "description": "Flush settlement and return findings ordered Critical -> High -> Performance with compact redacted evidence. Without capture_id, reads the rolling buffer.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "capture_id": {
                        "type": "string",
                        "description": "Optional capture ID. Omit to read rolling-buffer findings."
                    },
                    "min_severity": {
                        "type": "string",
                        "enum": ["critical", "high", "performance"],
                        "description": "Minimum severity class to return."
                    },
                    "cursor": {
                        "type": "string",
                        "description": "Pagination cursor returned by a previous call."
                    }
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "get_request",
            "description": "Inspect one recorded HTTP request with redacted headers, capped redacted body previews, grouped SQL patterns with counts, and timings.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "request_id": {
                        "type": "string",
                        "description": "Recorded HTTP request ID."
                    }
                },
                "required": ["request_id"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "compare_captures",
            "description": "Flush settlement and compare two captures (before vs after) with per-route normalized metrics, totals, unique routes, and resolved/new findings.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "before": {
                        "type": "string",
                        "description": "Baseline capture ID."
                    },
                    "after": {
                        "type": "string",
                        "description": "New capture ID."
                    },
                    "cursor": {
                        "type": "string",
                        "description": "Pagination cursor returned by a previous call."
                    }
                },
                "required": ["before", "after"],
                "additionalProperties": false
            }
        }),
        json!({
            "name": "list_captures",
            "description": "List recent capture windows (including auto-stopped and pinned flags) for selecting baselines.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "limit": {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": 100,
                        "default": 20,
                        "description": "Maximum captures per page (default 20, max 100)."
                    },
                    "cursor": {
                        "type": "string",
                        "description": "Pagination cursor returned by a previous call."
                    }
                },
                "additionalProperties": false
            }
        }),
        json!({
            "name": "verify_fix",
            "description": "Verify whether a fix resolved findings and improved SQL/DB latency between a before and after capture, optionally scoped to a single route.",
            "inputSchema": {
                "type": "object",
                "properties": {
                    "before_capture_id": {
                        "type": "string",
                        "description": "Baseline capture ID before the fix."
                    },
                    "after_capture_id": {
                        "type": "string",
                        "description": "Capture ID after applying the fix."
                    },
                    "route": {
                        "type": "string",
                        "description": "Optional endpoint or normalized route filter (e.g. 'POST /api/orders' or '/api/orders')."
                    }
                },
                "required": ["before_capture_id", "after_capture_id"],
                "additionalProperties": false
            }
        }),
    ]
}
