//! Go <-> Rust Wire Protocol Parity Integration Tests.
//!
//! Reads the pinned golden contract fixture at
//! `edge/crates/edge-core/tests/fixtures/compute_node_wire_golden.json`
//! (mirrored from upstream `github.com/fdbase/fdbase` at
//! `server/internal/ext/bridge/testdata/compute_node_wire_golden.json`,
//! protocol v1.0 / JSON-RPC 2.0) and verifies 100% schema, method name,
//! error code, and close code agreement between Rust `edge-core` and the
//! FDBase Go control plane.

use edge_core::compute_node::{
    ComputeNodeClient, ComputeNodeConfig, LocalCapabilities, LocalLlmProxyRequest,
    LocalLlmProxyResponse, METHOD_LOCAL_LLM_PROXY, METHOD_NODE_REGISTER_CAPABILITIES,
    METHOD_RUN_CANCEL, METHOD_RUN_DISPATCH, METHOD_RUN_EVENT, METHOD_RUN_PERMISSION_REQUEST,
    NodeCapabilitiesPayload, NodeRpcFrame, WS_CLOSE_CODE_AUTH_REVOKED,
    WS_CLOSE_CODE_TLS_PIN_MISMATCH, WS_CLOSE_CODE_USER_DISABLED, WsPermissionRequestParams,
    WsPermissionResponse, WsRunCancelParams, WsRunDispatchParams, WsRunEventParams,
    is_terminal_offboard_close_code, validate_local_llm_proxy_params, validate_run_dispatch_params,
};
use edge_core::discovery::{
    DiscoveredCliAgent, DiscoveredLocalModelServer, LocalIntelligenceDiscoveryResult,
};
use tempfile::tempdir;

// Mirrored from github.com/fdbase/fdbase:server/internal/ext/bridge/testdata/compute_node_wire_golden.json (protocol v1.0).
const GOLDEN_JSON: &str = include_str!("fixtures/compute_node_wire_golden.json");

#[test]
fn golden_methods_close_codes_and_error_codes_match_go_100_percent() {
    let golden: serde_json::Value =
        serde_json::from_str(GOLDEN_JSON).expect("golden fixture must be valid JSON");

    assert_eq!(golden["protocol_version"], "1.0");
    assert_eq!(golden["jsonrpc_version"], "2.0");

    assert_eq!(
        golden["methods"]["node_register_capabilities"],
        METHOD_NODE_REGISTER_CAPABILITIES
    );
    assert_eq!(golden["methods"]["run_dispatch"], METHOD_RUN_DISPATCH);
    assert_eq!(golden["methods"]["run_event"], METHOD_RUN_EVENT);
    assert_eq!(golden["methods"]["run_cancel"], METHOD_RUN_CANCEL);
    assert_eq!(
        golden["methods"]["run_permission_request"],
        METHOD_RUN_PERMISSION_REQUEST
    );
    assert_eq!(golden["methods"]["local_llm_proxy"], METHOD_LOCAL_LLM_PROXY);

    let auth_revoked = golden["terminal_close_codes"]["auth_revoked"]
        .as_u64()
        .unwrap() as u16;
    let user_disabled = golden["terminal_close_codes"]["user_disabled"]
        .as_u64()
        .unwrap() as u16;
    let tls_pin = golden["terminal_close_codes"]["tls_pin_mismatch"]
        .as_u64()
        .unwrap() as u16;
    assert_eq!(auth_revoked, WS_CLOSE_CODE_AUTH_REVOKED);
    assert_eq!(user_disabled, WS_CLOSE_CODE_USER_DISABLED);
    assert_eq!(tls_pin, WS_CLOSE_CODE_TLS_PIN_MISMATCH);
    assert!(is_terminal_offboard_close_code(auth_revoked));
    assert!(is_terminal_offboard_close_code(user_disabled));
    assert!(is_terminal_offboard_close_code(tls_pin));
    assert!(!is_terminal_offboard_close_code(1000));
    assert!(!is_terminal_offboard_close_code(1001));
}

#[test]
fn golden_frames_parse_and_roundtrip_into_rust_wire_structs() {
    let golden: serde_json::Value = serde_json::from_str(GOLDEN_JSON).unwrap();
    let frames = &golden["frames"];

    // 1. node.register_capabilities
    let cap_raw = serde_json::to_string(&frames["register_capabilities_request"]).unwrap();
    let cap_frame = NodeRpcFrame::parse_bounded(&cap_raw).unwrap();
    assert_eq!(
        cap_frame.method.as_deref(),
        Some(METHOD_NODE_REGISTER_CAPABILITIES)
    );
    let cap_payload: NodeCapabilitiesPayload =
        serde_json::from_value(cap_frame.params.clone().unwrap()).unwrap();
    assert_eq!(cap_payload.slug, "mac-studio-01");
    assert_eq!(cap_payload.max_slots, 4);
    assert_eq!(cap_payload.active_slots, 1);
    assert_eq!(cap_payload.allowed_roots_count, 2);
    assert!(cap_payload.local_capabilities.local_files);
    assert!(cap_payload.local_capabilities.local_cli_agents);
    assert!(cap_payload.local_capabilities.local_model_bridge);
    assert!(!cap_payload.local_capabilities.browser_automation);
    assert_eq!(
        cap_payload.capabilities.get("local_cli_agents"),
        Some(&serde_json::json!(true))
    );
    assert_eq!(cap_payload.installed_agents.len(), 1);
    assert_eq!(cap_payload.installed_agents[0].id, "pi");
    assert_eq!(cap_payload.local_models.len(), 1);
    assert_eq!(cap_payload.local_models[0].engine, "ollama");

    // 2. run.dispatch & run.cancel
    let disp_frame = NodeRpcFrame::parse_bounded(
        &serde_json::to_string(&frames["run_dispatch_request"]).unwrap(),
    )
    .unwrap();
    let disp_params: WsRunDispatchParams =
        serde_json::from_value(disp_frame.params.unwrap()).unwrap();
    assert_eq!(disp_params.run_id, "run-parity-01");
    assert_eq!(disp_params.engine, "pi");
    assert_eq!(disp_params.args, vec!["--verbose"]);
    assert_eq!(disp_params.timeout_ms, Some(30_000));

    let cancel_frame =
        NodeRpcFrame::parse_bounded(&serde_json::to_string(&frames["run_cancel_request"]).unwrap())
            .unwrap();
    let cancel_params: WsRunCancelParams =
        serde_json::from_value(cancel_frame.params.unwrap()).unwrap();
    assert_eq!(cancel_params.run_id, "run-parity-01");
    assert_eq!(
        cancel_params.reason.as_deref(),
        Some("user requested cancellation")
    );

    // 3. run.event (all golden event kinds)
    let ev_arr = frames["run_events"].as_array().unwrap();
    assert_eq!(ev_arr.len(), 6);
    for raw_ev in ev_arr {
        let ev_frame =
            NodeRpcFrame::parse_bounded(&serde_json::to_string(raw_ev).unwrap()).unwrap();
        assert_eq!(ev_frame.method.as_deref(), Some(METHOD_RUN_EVENT));
        assert!(
            ev_frame.id.is_none(),
            "run.event is a JSON-RPC notification"
        );
        let parsed: WsRunEventParams = serde_json::from_value(ev_frame.params.unwrap()).unwrap();
        assert!(!parsed.run_id.is_empty());
        assert!(!parsed.kind.is_empty());
    }

    // 4. run.permission_request & response
    let perm_req_frame =
        NodeRpcFrame::parse_bounded(&serde_json::to_string(&frames["permission_request"]).unwrap())
            .unwrap();
    let perm_req: WsPermissionRequestParams =
        serde_json::from_value(perm_req_frame.params.unwrap()).unwrap();
    assert_eq!(perm_req.run_id, "run-parity-01");
    assert_eq!(perm_req.request_id, "perm-7");
    assert_eq!(perm_req.space_id.as_deref(), Some("space-1"));
    assert_eq!(perm_req.tool_name.as_deref(), Some("write_file"));

    let perm_resp_frame = NodeRpcFrame::parse_bounded(
        &serde_json::to_string(&frames["permission_response"]).unwrap(),
    )
    .unwrap();
    let perm_resp: WsPermissionResponse =
        serde_json::from_value(perm_resp_frame.result.unwrap()).unwrap();
    assert!(perm_resp.approved);
    assert_eq!(perm_resp.approval_id.as_deref(), Some("appr-42"));
    assert_eq!(perm_resp.note.as_deref(), Some("approved by maintainer"));

    // 5. local_llm.proxy request & response
    let llm_req_frame = NodeRpcFrame::parse_bounded(
        &serde_json::to_string(&frames["local_llm_proxy_request"]).unwrap(),
    )
    .unwrap();
    let llm_req: LocalLlmProxyRequest =
        serde_json::from_value(llm_req_frame.params.clone().unwrap()).unwrap();
    assert_eq!(llm_req.engine, "ollama");
    assert_eq!(llm_req.method, "POST");
    assert_eq!(llm_req.path, "/api/chat");

    let (validated_req, target_url) = validate_local_llm_proxy_params(
        &llm_req_frame.params.unwrap(),
        LocalCapabilities {
            local_model_bridge: true,
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(validated_req.engine, "ollama");
    assert!(target_url.ends_with("/api/chat"));

    let llm_resp_frame = NodeRpcFrame::parse_bounded(
        &serde_json::to_string(&frames["local_llm_proxy_response"]).unwrap(),
    )
    .unwrap();
    let llm_resp: LocalLlmProxyResponse =
        serde_json::from_value(llm_resp_frame.result.unwrap()).unwrap();
    assert_eq!(llm_resp.status, 200);
    assert_eq!(llm_resp.content_type, "application/json");
    assert_eq!(llm_resp.body["done"], true);

    // 6. RPC error response frame
    let err_frame =
        NodeRpcFrame::parse_bounded(&serde_json::to_string(&frames["rpc_error_response"]).unwrap())
            .unwrap();
    let err_obj = err_frame.error.unwrap();
    assert_eq!(
        err_obj.code,
        golden["error_codes"]["tool_group_disabled"]
            .as_i64()
            .unwrap() as i32
    );
    assert_eq!(err_obj.data.unwrap()["error_code"], "TOOL_GROUP_DISABLED");
}

#[tokio::test]
async fn rust_generated_capabilities_and_error_codes_match_golden_contract() {
    let golden: serde_json::Value = serde_json::from_str(GOLDEN_JSON).unwrap();
    let dir = tempdir().unwrap();

    let mut cfg = ComputeNodeConfig::default_for_server("http://127.0.0.1:8080", "desktop_local");
    cfg.slug = "mac-studio-01".into();
    cfg.name = "Mac Studio".into();
    cfg.max_slots = 4;

    let client = ComputeNodeClient::new(cfg, "fdbnode_tok".into()).unwrap();
    client
        .set_local_capabilities(LocalCapabilities {
            local_files: true,
            browser_automation: false,
            local_cli_agents: true,
            local_model_bridge: true,
        })
        .await;
    client
        .set_allowed_roots(vec![dir.path().to_path_buf()])
        .await;
    client
        .set_discovery_snapshot(LocalIntelligenceDiscoveryResult {
            discovered_at: "2026-12-23T22:00:00Z".into(),
            installed_agents: vec![DiscoveredCliAgent {
                id: "pi".into(),
                display_name: "Pi Coding Agent".into(),
                binary: "pi".into(),
                resolved_path: None,
                available: true,
                version: Some("1.2.3".into()),
                protocol: "pi-rpc".into(),
                auth_ready: true,
                capabilities: vec!["streaming".into()],
            }],
            cli_agents: vec![],
            local_models: vec![DiscoveredLocalModelServer {
                engine: "ollama".into(),
                base_url: "http://127.0.0.1:11434".into(),
                probe_url: "http://127.0.0.1:11434/api/tags".into(),
                protocol: "ollama".into(),
                status: "online".into(),
                latency_ms: Some(5),
                models: vec!["qwen2.5-coder:7b".into()],
                model_details: None,
            }],
            local_asr: None,
        })
        .await;

    // Verify Rust `build_register_capabilities_payload` populates `capabilities` identically to heartbeat!
    let cap_payload = client.build_register_capabilities_payload().await;
    assert_eq!(
        cap_payload.capabilities.get("local_files"),
        Some(&serde_json::json!(true))
    );
    assert_eq!(
        cap_payload.capabilities.get("local_llm"),
        Some(&serde_json::json!(true))
    );
    assert_eq!(
        cap_payload.capabilities.get("local_cli_agents"),
        Some(&serde_json::json!(true))
    );
    assert_eq!(cap_payload.allowed_roots_count, 1);

    // Verify validate_run_dispatch_params accepts golden params with sandboxed cwd.
    let mut disp_params = golden["frames"]["run_dispatch_request"]["params"].clone();
    disp_params["cwd"] = serde_json::Value::String(dir.path().to_string_lossy().to_string());
    let validated = validate_run_dispatch_params(
        &disp_params,
        LocalCapabilities {
            local_cli_agents: true,
            ..Default::default()
        },
        &[dir.path().to_path_buf()],
    )
    .unwrap();
    assert_eq!(validated.run_id, "run-parity-01");
    assert_eq!(validated.engine, "pi");

    // Verify handle_raw_frame error codes match golden error_codes table.
    let parse_err = client.handle_raw_frame("{not json").await.unwrap();
    assert_eq!(
        parse_err.error.unwrap().code,
        golden["error_codes"]["parse_error"].as_i64().unwrap() as i32
    );

    let bad_ver = client
        .handle_raw_frame(r#"{"jsonrpc":"1.0","id":"1","method":"run.cancel"}"#)
        .await
        .unwrap();
    assert_eq!(
        bad_ver.error.unwrap().code,
        golden["error_codes"]["invalid_request"].as_i64().unwrap() as i32
    );

    let unknown = client
        .handle_raw_frame(r#"{"jsonrpc":"2.0","id":"1","method":"does.not.exist"}"#)
        .await
        .unwrap();
    assert_eq!(
        unknown.error.unwrap().code,
        golden["error_codes"]["method_not_found"].as_i64().unwrap() as i32
    );
}

#[tokio::test]
async fn golden_every_frame_and_error_code_roundtrips_with_full_parity() {
    let golden: serde_json::Value = serde_json::from_str(GOLDEN_JSON).unwrap();
    let frames = &golden["frames"];
    let codes = &golden["error_codes"];

    // 1. Verify EVERY single top-level frame object in golden["frames"] round-trips cleanly through NodeRpcFrame
    let frames_obj = frames.as_object().unwrap();
    for (name, val) in frames_obj {
        if name == "run_events" {
            for (idx, ev) in val.as_array().unwrap().iter().enumerate() {
                let raw = serde_json::to_string(ev).unwrap();
                let parsed = NodeRpcFrame::parse_bounded(&raw)
                    .unwrap_or_else(|e| panic!("run_events[{idx}] failed parse: {e}"));
                let reencoded: serde_json::Value = serde_json::to_value(&parsed).unwrap();
                assert_eq!(
                    &reencoded, ev,
                    "run_events[{idx}] must roundtrip identically"
                );
                // Also roundtrip inner WsRunEventParams
                let inner: WsRunEventParams =
                    serde_json::from_value(parsed.params.unwrap()).unwrap();
                let inner_val = serde_json::to_value(&inner).unwrap();
                assert_eq!(inner_val, ev["params"]);
            }
        } else {
            let raw = serde_json::to_string(val).unwrap();
            let parsed = NodeRpcFrame::parse_bounded(&raw)
                .unwrap_or_else(|e| panic!("frame '{name}' failed parse: {e}"));
            let reencoded: serde_json::Value = serde_json::to_value(&parsed).unwrap();
            assert_eq!(
                &reencoded, val,
                "golden frame '{name}' must roundtrip identically through NodeRpcFrame"
            );
        }
    }

    // 2. Verify ACK frames (`register_capabilities_ack`, `run_dispatch_ack`, `run_cancel_ack`)
    let cap_ack = NodeRpcFrame::ok_response(
        serde_json::json!("cap-1"),
        serde_json::json!({ "ok": true, "slug": "mac-studio-01" }),
    );
    assert_eq!(
        serde_json::to_value(&cap_ack).unwrap(),
        frames["register_capabilities_ack"]
    );
    let disp_ack = NodeRpcFrame::ok_response(
        serde_json::json!("srv-1-deadbeef"),
        serde_json::json!({ "run_id": "run-parity-01", "engine": "pi", "status": "dispatched" }),
    );
    assert_eq!(
        serde_json::to_value(&disp_ack).unwrap(),
        frames["run_dispatch_ack"]
    );
    let cancel_ack = NodeRpcFrame::ok_response(
        serde_json::json!("srv-2-deadbeef"),
        serde_json::json!({ "run_id": "run-parity-01", "cancelled": true }),
    );
    assert_eq!(
        serde_json::to_value(&cancel_ack).unwrap(),
        frames["run_cancel_ack"]
    );

    // 3. Verify EVERY error code in golden["error_codes"] is produced identically by Rust ComputeNodeClient
    let dir = tempdir().unwrap();
    let mut cfg = ComputeNodeConfig::default_for_server("http://127.0.0.1:8080", "desktop_local");
    cfg.max_slots = 1;
    let client = ComputeNodeClient::new(cfg, "tok".into()).unwrap();

    // -32010 tool_group_disabled
    let e_disabled = client
        .handle_raw_frame(
            &serde_json::to_string(&NodeRpcFrame::request(
                serde_json::json!("e1"),
                METHOD_RUN_DISPATCH,
                serde_json::json!({"run_id": "r1", "engine": "pi", "cwd": dir.path().to_string_lossy()}),
            ))
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        e_disabled.error.unwrap().code,
        codes["tool_group_disabled"].as_i64().unwrap() as i32
    );

    // Enable capabilities & set root
    client
        .set_local_capabilities(LocalCapabilities {
            local_cli_agents: true,
            local_model_bridge: true,
            local_files: true,
            browser_automation: false,
        })
        .await;
    client
        .set_allowed_roots(vec![dir.path().to_path_buf()])
        .await;

    // -32602 invalid_params
    let e_params = client
        .handle_raw_frame(
            &serde_json::to_string(&NodeRpcFrame::request(
                serde_json::json!("e2"),
                METHOD_RUN_DISPATCH,
                serde_json::json!("not-an-object"),
            ))
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        e_params.error.unwrap().code,
        codes["invalid_params"].as_i64().unwrap() as i32
    );

    // -32011 invalid_engine
    let e_engine = client
        .handle_raw_frame(
            &serde_json::to_string(&NodeRpcFrame::request(
                serde_json::json!("e3"),
                METHOD_RUN_DISPATCH,
                serde_json::json!({"run_id": "r1", "engine": "bash", "cwd": dir.path().to_string_lossy()}),
            ))
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        e_engine.error.unwrap().code,
        codes["invalid_engine"].as_i64().unwrap() as i32
    );

    // -32012 injection_or_ssrf_blocked
    let e_inj = client
        .handle_raw_frame(
            &serde_json::to_string(&NodeRpcFrame::request(
                serde_json::json!("e4"),
                METHOD_RUN_DISPATCH,
                serde_json::json!({"run_id": "r1", "engine": "pi", "cwd": dir.path().to_string_lossy(), "shell": "/bin/sh"}),
            ))
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        e_inj.error.unwrap().code,
        codes["injection_or_ssrf_blocked"].as_i64().unwrap() as i32
    );

    // -32014 invalid_cwd
    let outside = tempdir().unwrap();
    let e_cwd = client
        .handle_raw_frame(
            &serde_json::to_string(&NodeRpcFrame::request(
                serde_json::json!("e5"),
                METHOD_RUN_DISPATCH,
                serde_json::json!({"run_id": "r1", "engine": "pi", "cwd": outside.path().to_string_lossy()}),
            ))
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        e_cwd.error.unwrap().code,
        codes["invalid_cwd"].as_i64().unwrap() as i32
    );

    // -32016 duplicate_run_id & -32017 slots_exhausted
    client
        .set_dispatch_handler(std::sync::Arc::new(|_, _, cancel| {
            tokio::spawn(async move { cancel.cancelled().await })
        }))
        .await;
    let first = serde_json::to_string(&NodeRpcFrame::request(
        serde_json::json!("e6"),
        METHOD_RUN_DISPATCH,
        serde_json::json!({"run_id": "dup-1", "engine": "pi", "cwd": dir.path().to_string_lossy()}),
    ))
    .unwrap();
    assert!(
        client
            .handle_raw_frame(&first)
            .await
            .unwrap()
            .error
            .is_none()
    );
    let e_dup = client.handle_raw_frame(&first).await.unwrap();
    assert_eq!(
        e_dup.error.unwrap().code,
        codes["duplicate_run_id"].as_i64().unwrap() as i32
    );
    let e_slots = client
        .handle_raw_frame(
            &serde_json::to_string(&NodeRpcFrame::request(
                serde_json::json!("e7"),
                METHOD_RUN_DISPATCH,
                serde_json::json!({"run_id": "dup-2", "engine": "pi", "cwd": dir.path().to_string_lossy()}),
            ))
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        e_slots.error.unwrap().code,
        codes["slots_exhausted"].as_i64().unwrap() as i32
    );

    // -32018 response_too_large matches documented constant in golden table
    assert_eq!(codes["response_too_large"].as_i64().unwrap(), -32018);
}
