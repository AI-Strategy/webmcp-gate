use serde_json::Value;

use super::directives::*;
use super::working_step::*;
use crate::a2a::*;
use crate::sales::reject_confused_deputy_metadata;

pub fn handle_a2a_jsonrpc_str_with_context(
    raw_json: &str,
    store: &mut A2aTaskStore,
    ctx: &mut A2aExecutionContext<'_>,
) -> Value {
    let req = match crate::jcs::parse_strict_ijson(raw_json, crate::jcs::MAX_JCS_DEPTH) {
        Ok(v) => v,
        Err(e) => {
            return jsonrpc_err(
                Value::Null,
                -32700,
                &format!("RFC 7493 strict I-JSON parse error: {e}"),
            );
        }
    };
    if !req.is_object() {
        return jsonrpc_err(
            Value::Null,
            JSONRPC_INVALID_REQUEST,
            "JSON-RPC 2.0 request must be a JSON object",
        );
    }
    handle_a2a_jsonrpc_with_context(&req, store, ctx)
}

/// Parses and validates a raw JSON string strictly via RFC 7493 [`crate::jcs::parse_strict_ijson`]
/// (`depth <= 32`, zero duplicate keys, zero NUL keys, `±(2^53 - 1)` safe integers, `SOTA-05`)
/// before dispatching to [`handle_a2a_jsonrpc`].
pub fn handle_a2a_jsonrpc_str(raw_json: &str, store: &mut A2aTaskStore) -> Value {
    let req = match crate::jcs::parse_strict_ijson(raw_json, crate::jcs::MAX_JCS_DEPTH) {
        Ok(v) => v,
        Err(e) => {
            return jsonrpc_err(
                Value::Null,
                -32700,
                &format!("RFC 7493 strict I-JSON parse error: {e}"),
            );
        }
    };
    if !req.is_object() {
        return jsonrpc_err(
            Value::Null,
            JSONRPC_INVALID_REQUEST,
            "JSON-RPC 2.0 request must be a JSON object",
        );
    }
    handle_a2a_jsonrpc(&req, store)
}

/// Processes a Google A2A v1.0 JSON-RPC 2.0 request against `store` with full cryptographic
/// [`A2aExecutionContext`] verification (`RT-01`, `RT-02`, `RT-16`, `RT-17`, `RT-35`..`RT-38`, `SOTA-05`).
pub fn handle_a2a_jsonrpc_with_context(
    req: &Value,
    store: &mut A2aTaskStore,
    ctx: &mut A2aExecutionContext<'_>,
) -> Value {
    if !req.is_object() {
        return jsonrpc_err(
            Value::Null,
            JSONRPC_INVALID_REQUEST,
            "JSON-RPC 2.0 request must be a JSON object",
        );
    }
    let id = req.get("id").cloned().unwrap_or(Value::Null);
    if let Err(e) = crate::jcs::validate_strict_ijson_value(req, crate::jcs::MAX_JCS_DEPTH) {
        return jsonrpc_err(
            id,
            JSONRPC_INVALID_REQUEST,
            &format!("RFC 7493 I-JSON ingress violation: {e}"),
        );
    }
    if req.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return jsonrpc_err(
            id,
            JSONRPC_INVALID_REQUEST,
            "Invalid JSON-RPC version: expected '2.0'",
        );
    }
    let Some(method) = req.get("method").and_then(Value::as_str) else {
        return jsonrpc_err(id, JSONRPC_INVALID_REQUEST, "Missing string 'method'");
    };
    let params = req.get("params").unwrap_or(&Value::Null);

    let negotiated = match negotiate_a2a_extensions(ctx.agent_card, ctx.raw_extension_header) {
        Ok(neg) => neg,
        Err(e) => return jsonrpc_err(id, JSONRPC_INVALID_REQUEST, &e.to_string()),
    };

    match method {
        "message/send" | "SendMessage" => {
            if let Some(meta) = params.get("metadata")
                && !meta.is_null()
                && let Err(e) = reject_confused_deputy_metadata(meta)
            {
                return jsonrpc_err(
                    id,
                    JSONRPC_INVALID_PARAMS,
                    &format!("invalid params.metadata: {e}"),
                );
            }
            let Some(msg_val) = params.get("message") else {
                return jsonrpc_err(
                    id,
                    JSONRPC_INVALID_PARAMS,
                    "message/send requires 'params.message'",
                );
            };
            let mut message: A2aMessage = match serde_json::from_value(msg_val.clone()) {
                Ok(m) => m,
                Err(e) => {
                    return jsonrpc_err(
                        id,
                        JSONRPC_INVALID_PARAMS,
                        &format!("invalid A2aMessage payload: {e}"),
                    );
                }
            };

            let target_task_id = message
                .task_id
                .clone()
                .or_else(|| {
                    params
                        .get("taskId")
                        .or_else(|| params.get("id"))
                        .and_then(Value::as_str)
                        .map(str::to_string)
                })
                .filter(|s| !s.trim().is_empty());

            let separated = separate_message_directives(&message, params.get("metadata"));

            if let Some(existing_id) = target_task_id {
                let needs_x402_resume = bool_field(
                    &separated.effective,
                    &["requireX402", "require_x402", "x402Required"],
                ) == Some(true);
                let pre_dpop = if ctx.caller.is_none() && !needs_x402_resume {
                    Some(try_resolve_inline_dpop_caller(
                        store,
                        ctx,
                        &separated.effective,
                    ))
                } else {
                    None
                };
                let inline_caller_opt = match &pre_dpop {
                    Some(Ok(Some(c))) => Some(c),
                    _ => None,
                };
                let effective_caller = ctx.caller.as_ref().or(inline_caller_opt);
                let resume_token =
                    str_field(&separated.effective, &["resumeToken", "resume_token"]);

                if !store.verify_task_access_with_resume_token(
                    &existing_id,
                    effective_caller,
                    resume_token,
                    ctx.now_unix,
                ) {
                    return jsonrpc_err(
                        id,
                        A2A_ERR_TASK_NOT_FOUND,
                        &format!("A2A task '{existing_id}' not found"),
                    );
                }
                let Some(expected_ctx_id) =
                    store.get_task(&existing_id).map(|t| t.context_id.clone())
                else {
                    return jsonrpc_err(
                        id,
                        A2A_ERR_TASK_NOT_FOUND,
                        &format!("A2A task '{existing_id}' not found"),
                    );
                };

                let previously_locked = store.is_security_locked_for_caller(
                    &expected_ctx_id,
                    Some(&existing_id),
                    effective_caller.map(|c| (&c.company_id, &c.caller_id)),
                    ctx.now_unix,
                );
                if let Err(e) = negotiated.verify_no_downgrade(previously_locked) {
                    return jsonrpc_err(id, e.jsonrpc_error_code(), &e.to_string());
                }

                let supplied_ctx = message
                    .context_id
                    .as_deref()
                    .or_else(|| params.get("contextId").and_then(Value::as_str))
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                if supplied_ctx != Some(expected_ctx_id.as_str()) {
                    return jsonrpc_err(
                        id,
                        JSONRPC_INVALID_PARAMS,
                        &format!(
                            "non-empty matching contextId required when resuming task '{existing_id}'"
                        ),
                    );
                }

                let (was_input_required, was_auth_required, task_id_cl) = {
                    let Some(task) = store.get_task_mut(&existing_id) else {
                        return jsonrpc_err(
                            id,
                            A2A_ERR_TASK_NOT_FOUND,
                            &format!("A2A task '{existing_id}' not found"),
                        );
                    };
                    if task.status.state.is_terminal() {
                        return jsonrpc_err(
                            id,
                            A2A_ERR_ILLEGAL_STATE,
                            &format!(
                                "A2A task '{}' is in immutable terminal state '{}'",
                                task.id,
                                task.status.state.as_kebab_str()
                            ),
                        );
                    }
                    let was_ir = task.status.state == TaskState::InputRequired;
                    let was_ar = task.status.state == TaskState::AuthRequired;
                    message.task_id = Some(task.id.clone());
                    message.context_id = Some(task.context_id.clone());
                    if let Err(e) = append_bounded_history(task, message) {
                        let msg = e.to_string();
                        task.force_reject_terminal(msg.clone());
                        return jsonrpc_err(id, e.jsonrpc_error_code(), &msg);
                    }
                    if task.status.state != TaskState::Working
                        && let Err(e) = task.transition_to(
                            TaskState::Working,
                            None,
                            Some("resumed task via message/send".to_string()),
                        )
                    {
                        let msg = e.to_string();
                        task.force_reject_terminal(msg.clone());
                        return jsonrpc_err(id, e.jsonrpc_error_code(), &msg);
                    }
                    (was_ir, was_ar, task.id.clone())
                };

                let mut task_owned = match store.tasks.remove(&task_id_cl) {
                    Some(t) => t,
                    None => {
                        return jsonrpc_err(
                            id,
                            A2A_ERR_TASK_NOT_FOUND,
                            &format!("A2A task '{existing_id}' not found"),
                        );
                    }
                };
                if negotiated.security_locked || previously_locked {
                    task_owned.latch_security_lock(
                        negotiated.ap2_mandate_active || task_owned.ap2_mandate_active,
                    );
                    let lock_scope = A2aContextScope::for_task(&task_owned);
                    if let Err(e) =
                        store.latch_security_lock_for_scope(lock_scope, &task_id_cl, ctx.now_unix)
                    {
                        task_owned.force_reject_terminal(e.to_string());
                        store.tasks.insert(task_id_cl.clone(), task_owned);
                        store.touch_task(&task_id_cl);
                        return jsonrpc_err(id, e.jsonrpc_error_code(), &e.to_string());
                    }
                }
                let step_res = apply_working_step_with_context(
                    store,
                    ctx,
                    &negotiated,
                    &mut task_owned,
                    &separated,
                    was_input_required,
                    was_auth_required,
                    pre_dpop,
                );
                if let Err(ref e) = step_res {
                    task_owned.force_reject_terminal(e.to_string());
                }
                let snapshot = task_owned.clone();
                store.tasks.insert(task_id_cl.clone(), task_owned);
                store.touch_task(&task_id_cl);
                if let Err(e) = step_res {
                    return jsonrpc_err(id, e.jsonrpc_error_code(), &e.to_string());
                }
                jsonrpc_ok(id, &snapshot)
            } else {
                let (task_id, context_id) = match store.allocate_ids(message.context_id.as_deref())
                {
                    Ok(ids) => ids,
                    Err(e) => return jsonrpc_err(id, -32603, &e.to_string()),
                };
                let previously_locked = store.is_security_locked_for_caller(
                    &context_id,
                    None,
                    ctx.caller.as_ref().map(|c| (&c.company_id, &c.caller_id)),
                    ctx.now_unix,
                );
                if let Err(e) = negotiated.verify_no_downgrade(previously_locked) {
                    return jsonrpc_err(id, e.jsonrpc_error_code(), &e.to_string());
                }

                message.task_id = Some(task_id.clone());
                message.context_id = Some(context_id.clone());

                let mut task = if let Some(ref caller) = ctx.caller {
                    A2aTask::new_submitted_for_owner(
                        task_id,
                        context_id,
                        caller.company_id.clone(),
                        caller.caller_id.clone(),
                    )
                } else {
                    A2aTask::new_submitted(task_id, context_id)
                };
                if negotiated.security_locked || previously_locked {
                    task.latch_security_lock(negotiated.ap2_mandate_active);
                }
                if let Err(e) = append_bounded_history(&mut task, message) {
                    return jsonrpc_err(id, e.jsonrpc_error_code(), &e.to_string());
                }
                if let Err(e) = task.transition_to(
                    TaskState::Working,
                    None,
                    Some("started task via message/send".to_string()),
                ) {
                    return jsonrpc_err(id, e.jsonrpc_error_code(), &e.to_string());
                }
                if let Err(e) = apply_working_step_with_context(
                    store,
                    ctx,
                    &negotiated,
                    &mut task,
                    &separated,
                    false,
                    false,
                    None,
                ) {
                    return jsonrpc_err(id, e.jsonrpc_error_code(), &e.to_string());
                }
                let snapshot = task.clone();
                if let Err(e) = store.insert_task_at(task, ctx.now_unix) {
                    return jsonrpc_err(id, e.jsonrpc_error_code(), &e.to_string());
                }
                jsonrpc_ok(id, &snapshot)
            }
        }
        "tasks/get" | "GetTask" => {
            let Some(task_id) = params
                .get("id")
                .or_else(|| params.get("taskId"))
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
            else {
                return jsonrpc_err(
                    id,
                    JSONRPC_INVALID_PARAMS,
                    "tasks/get requires string 'params.id' (or 'params.taskId')",
                );
            };
            let inline_caller = if ctx.caller.is_none() {
                match params
                    .get("metadata")
                    .map(|m| try_resolve_inline_dpop_caller(store, ctx, m))
                {
                    Some(Ok(c)) => c,
                    Some(Err(_)) => {
                        return jsonrpc_err(
                            id,
                            A2A_ERR_TASK_NOT_FOUND,
                            &format!("A2A task '{task_id}' not found"),
                        );
                    }
                    None => None,
                }
            } else {
                None
            };
            let effective_caller = ctx.caller.as_ref().or(inline_caller.as_ref());
            if !store.verify_task_access(task_id, effective_caller, false) {
                return jsonrpc_err(
                    id,
                    A2A_ERR_TASK_NOT_FOUND,
                    &format!("A2A task '{task_id}' not found"),
                );
            }
            if let Some(meta) = params.get("metadata")
                && !meta.is_null()
                && let Err(e) = reject_confused_deputy_metadata(meta)
            {
                return jsonrpc_err(
                    id,
                    JSONRPC_INVALID_PARAMS,
                    &format!("invalid params.metadata: {e}"),
                );
            }
            let Some((found_ctx_id, found_scope)) = store
                .get_task(task_id)
                .map(|t| (t.context_id.clone(), A2aContextScope::for_task(t)))
            else {
                return jsonrpc_err(
                    id,
                    A2A_ERR_TASK_NOT_FOUND,
                    &format!("A2A task '{task_id}' not found"),
                );
            };
            let previously_locked = store.is_security_locked_for_caller(
                &found_ctx_id,
                Some(task_id),
                effective_caller.map(|c| (&c.company_id, &c.caller_id)),
                ctx.now_unix,
            );
            if let Err(e) = negotiated.verify_no_downgrade(previously_locked) {
                return jsonrpc_err(id, e.jsonrpc_error_code(), &e.to_string());
            }
            if negotiated.security_locked
                && let Err(e) =
                    store.latch_security_lock_for_scope(found_scope, task_id, ctx.now_unix)
            {
                return jsonrpc_err(id, e.jsonrpc_error_code(), &e.to_string());
            }
            store.touch_task(task_id);
            let Some(found) = store.get_task(task_id) else {
                return jsonrpc_err(
                    id,
                    A2A_ERR_TASK_NOT_FOUND,
                    &format!("A2A task '{task_id}' not found"),
                );
            };
            serialize_task_view_jsonrpc(id, found, params)
        }
        "tasks/cancel" | "CancelTask" => {
            let Some(task_id) = params
                .get("id")
                .or_else(|| params.get("taskId"))
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
            else {
                return jsonrpc_err(
                    id,
                    JSONRPC_INVALID_PARAMS,
                    "tasks/cancel requires string 'params.id' (or 'params.taskId')",
                );
            };
            let inline_caller = if ctx.caller.is_none() {
                match params
                    .get("metadata")
                    .map(|m| try_resolve_inline_dpop_caller(store, ctx, m))
                {
                    Some(Ok(c)) => c,
                    Some(Err(_)) => {
                        return jsonrpc_err(
                            id,
                            A2A_ERR_TASK_NOT_FOUND,
                            &format!("A2A task '{task_id}' not found"),
                        );
                    }
                    None => None,
                }
            } else {
                None
            };
            let effective_caller = ctx.caller.as_ref().or(inline_caller.as_ref());
            if !store.verify_task_access(task_id, effective_caller, false) {
                return jsonrpc_err(
                    id,
                    A2A_ERR_TASK_NOT_FOUND,
                    &format!("A2A task '{task_id}' not found"),
                );
            }
            if let Some(meta) = params.get("metadata")
                && !meta.is_null()
                && let Err(e) = reject_confused_deputy_metadata(meta)
            {
                return jsonrpc_err(
                    id,
                    JSONRPC_INVALID_PARAMS,
                    &format!("invalid params.metadata: {e}"),
                );
            }
            let Some((found_ctx_id, found_scope)) = store
                .get_task(task_id)
                .map(|t| (t.context_id.clone(), A2aContextScope::for_task(t)))
            else {
                return jsonrpc_err(
                    id,
                    A2A_ERR_TASK_NOT_FOUND,
                    &format!("A2A task '{task_id}' not found"),
                );
            };
            let previously_locked = store.is_security_locked_for_caller(
                &found_ctx_id,
                Some(task_id),
                effective_caller.map(|c| (&c.company_id, &c.caller_id)),
                ctx.now_unix,
            );
            if let Err(e) = negotiated.verify_no_downgrade(previously_locked) {
                return jsonrpc_err(id, e.jsonrpc_error_code(), &e.to_string());
            }
            if negotiated.security_locked
                && let Err(e) =
                    store.latch_security_lock_for_scope(found_scope, task_id, ctx.now_unix)
            {
                return jsonrpc_err(id, e.jsonrpc_error_code(), &e.to_string());
            }
            match store.cancel_task(task_id) {
                Ok(canceled) => {
                    let snapshot = canceled.clone();
                    jsonrpc_ok(id, &snapshot)
                }
                Err(e) => jsonrpc_err(id, e.jsonrpc_error_code(), &e.to_string()),
            }
        }
        other => jsonrpc_err(
            id,
            JSONRPC_METHOD_NOT_FOUND,
            &format!("Unsupported Google A2A JSON-RPC method '{other}'"),
        ),
    }
}

/// Legacy context-free JSON-RPC 2.0 handler (`message/send` / `SendMessage`,
/// `tasks/get` / `GetTask`, `tasks/cancel` / `CancelTask`).
///
/// **Fail-Closed Contract (`RT-01`):** Without [`A2aExecutionContext`], any consequential or
/// auth-gated task pauses at [`TaskState::InputRequired`] / [`TaskState::AuthRequired`] on initial
/// submission and transitions strictly to [`TaskState::Rejected`] if resumed or presented with
/// unverified mandates, tickets, or tokens. Use [`handle_a2a_jsonrpc_with_context`] for verified
/// AP2/HITL/DPoP/x402 settlement.
pub fn handle_a2a_jsonrpc(req: &Value, store: &mut A2aTaskStore) -> Value {
    if !req.is_object() {
        return jsonrpc_err(
            Value::Null,
            JSONRPC_INVALID_REQUEST,
            "JSON-RPC 2.0 request must be a JSON object",
        );
    }
    let id = req.get("id").cloned().unwrap_or(Value::Null);
    if let Err(e) = crate::jcs::validate_strict_ijson_value(req, crate::jcs::MAX_JCS_DEPTH) {
        return jsonrpc_err(
            id,
            JSONRPC_INVALID_REQUEST,
            &format!("RFC 7493 I-JSON ingress violation: {e}"),
        );
    }
    if req.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return jsonrpc_err(
            id,
            JSONRPC_INVALID_REQUEST,
            "Invalid JSON-RPC version: expected '2.0'",
        );
    }
    let Some(method) = req.get("method").and_then(Value::as_str) else {
        return jsonrpc_err(id, JSONRPC_INVALID_REQUEST, "Missing string 'method'");
    };
    let params = req.get("params").unwrap_or(&Value::Null);

    match method {
        "message/send" | "SendMessage" => {
            if let Some(meta) = params.get("metadata")
                && !meta.is_null()
                && let Err(e) = reject_confused_deputy_metadata(meta)
            {
                return jsonrpc_err(
                    id,
                    JSONRPC_INVALID_PARAMS,
                    &format!("invalid params.metadata: {e}"),
                );
            }
            let Some(msg_val) = params.get("message") else {
                return jsonrpc_err(
                    id,
                    JSONRPC_INVALID_PARAMS,
                    "message/send requires 'params.message'",
                );
            };
            let mut message: A2aMessage = match serde_json::from_value(msg_val.clone()) {
                Ok(m) => m,
                Err(e) => {
                    return jsonrpc_err(
                        id,
                        JSONRPC_INVALID_PARAMS,
                        &format!("invalid A2aMessage payload: {e}"),
                    );
                }
            };

            let target_task_id = message
                .task_id
                .clone()
                .or_else(|| {
                    params
                        .get("taskId")
                        .or_else(|| params.get("id"))
                        .and_then(Value::as_str)
                        .map(str::to_string)
                })
                .filter(|s| !s.trim().is_empty());

            let separated = separate_message_directives(&message, params.get("metadata"));
            let store_requires_auth = store.require_bearer_or_x402_auth;
            let server_tariff = store.server_x402_tariff.clone();

            if let Some(existing_id) = target_task_id {
                let resume_token =
                    str_field(&separated.effective, &["resumeToken", "resume_token"]);
                let access_ok = if store
                    .unowned_auth_resume_tokens
                    .contains_key_at(&existing_id, 0)
                {
                    store.verify_task_access_with_resume_token(&existing_id, None, resume_token, 0)
                } else {
                    store.verify_task_access(&existing_id, None, true)
                };
                if !access_ok {
                    return jsonrpc_err(
                        id,
                        A2A_ERR_TASK_NOT_FOUND,
                        &format!("A2A task '{existing_id}' not found"),
                    );
                }
                let Some(task) = store.get_task_mut(&existing_id) else {
                    return jsonrpc_err(
                        id,
                        A2A_ERR_TASK_NOT_FOUND,
                        &format!("A2A task '{existing_id}' not found"),
                    );
                };
                if task.status.state.is_terminal() {
                    return jsonrpc_err(
                        id,
                        A2A_ERR_ILLEGAL_STATE,
                        &format!(
                            "A2A task '{}' is in immutable terminal state '{}'",
                            task.id,
                            task.status.state.as_kebab_str()
                        ),
                    );
                }
                let supplied_ctx = message
                    .context_id
                    .as_deref()
                    .or_else(|| params.get("contextId").and_then(Value::as_str))
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                if supplied_ctx != Some(task.context_id.as_str()) {
                    return jsonrpc_err(
                        id,
                        JSONRPC_INVALID_PARAMS,
                        &format!(
                            "non-empty matching contextId required when resuming task '{}'",
                            task.id
                        ),
                    );
                }

                let was_input_required = task.status.state == TaskState::InputRequired;
                let was_auth_required = task.status.state == TaskState::AuthRequired;
                message.task_id = Some(task.id.clone());
                message.context_id = Some(task.context_id.clone());
                if let Err(e) = append_bounded_history(task, message) {
                    let msg = e.to_string();
                    task.force_reject_terminal(msg.clone());
                    return jsonrpc_err(id, A2A_ERR_ILLEGAL_STATE, &msg);
                }

                if task.status.state != TaskState::Working
                    && let Err(e) = task.transition_to(
                        TaskState::Working,
                        None,
                        Some("resumed task via message/send".to_string()),
                    )
                {
                    let msg = e.to_string();
                    task.force_reject_terminal(msg.clone());
                    return jsonrpc_err(id, A2A_ERR_ILLEGAL_STATE, &msg);
                }

                if let Err(e) = apply_working_step_without_context(
                    task,
                    &separated,
                    store_requires_auth,
                    server_tariff.as_ref(),
                    was_input_required,
                    was_auth_required,
                ) {
                    let msg = e.to_string();
                    task.force_reject_terminal(msg.clone());
                    return jsonrpc_err(id, A2A_ERR_ILLEGAL_STATE, &msg);
                }
                let snapshot = task.clone();
                jsonrpc_ok(id, &snapshot)
            } else {
                let (task_id, context_id) = match store.allocate_ids(message.context_id.as_deref())
                {
                    Ok(ids) => ids,
                    Err(e) => return jsonrpc_err(id, -32603, &e.to_string()),
                };
                message.task_id = Some(task_id.clone());
                message.context_id = Some(context_id.clone());

                let mut task = A2aTask::new_submitted(task_id, context_id);
                if let Err(e) = append_bounded_history(&mut task, message) {
                    return jsonrpc_err(id, A2A_ERR_ILLEGAL_STATE, &e.to_string());
                }

                if let Err(e) = task.transition_to(
                    TaskState::Working,
                    None,
                    Some("started task via message/send".to_string()),
                ) {
                    return jsonrpc_err(id, A2A_ERR_ILLEGAL_STATE, &e.to_string());
                }

                if let Err(e) = apply_working_step_without_context(
                    &mut task,
                    &separated,
                    store_requires_auth,
                    server_tariff.as_ref(),
                    false,
                    false,
                ) {
                    return jsonrpc_err(id, A2A_ERR_ILLEGAL_STATE, &e.to_string());
                }

                let snapshot = task.clone();
                if let Err(e) = store.insert_task(task) {
                    return jsonrpc_err(id, A2A_ERR_ILLEGAL_STATE, &e.to_string());
                }
                jsonrpc_ok(id, &snapshot)
            }
        }
        "tasks/get" | "GetTask" => {
            let Some(task_id) = params
                .get("id")
                .or_else(|| params.get("taskId"))
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
            else {
                return jsonrpc_err(
                    id,
                    JSONRPC_INVALID_PARAMS,
                    "tasks/get requires string 'params.id' (or 'params.taskId')",
                );
            };
            if !store.verify_task_access(task_id, None, false) {
                return jsonrpc_err(
                    id,
                    A2A_ERR_TASK_NOT_FOUND,
                    &format!("A2A task '{task_id}' not found"),
                );
            }
            if let Some(meta) = params.get("metadata")
                && !meta.is_null()
                && let Err(e) = reject_confused_deputy_metadata(meta)
            {
                return jsonrpc_err(
                    id,
                    JSONRPC_INVALID_PARAMS,
                    &format!("invalid params.metadata: {e}"),
                );
            }
            store.touch_task(task_id);
            let Some(found) = store.get_task(task_id) else {
                return jsonrpc_err(
                    id,
                    A2A_ERR_TASK_NOT_FOUND,
                    &format!("A2A task '{task_id}' not found"),
                );
            };
            serialize_task_view_jsonrpc(id, found, params)
        }
        "tasks/cancel" | "CancelTask" => {
            let Some(task_id) = params
                .get("id")
                .or_else(|| params.get("taskId"))
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty())
            else {
                return jsonrpc_err(
                    id,
                    JSONRPC_INVALID_PARAMS,
                    "tasks/cancel requires string 'params.id' (or 'params.taskId')",
                );
            };

            if !store.verify_task_access(task_id, None, false) || store.get_task(task_id).is_none()
            {
                return jsonrpc_err(
                    id,
                    A2A_ERR_TASK_NOT_FOUND,
                    &format!("A2A task '{task_id}' not found"),
                );
            }
            if let Some(meta) = params.get("metadata")
                && !meta.is_null()
                && let Err(e) = reject_confused_deputy_metadata(meta)
            {
                return jsonrpc_err(
                    id,
                    JSONRPC_INVALID_PARAMS,
                    &format!("invalid params.metadata: {e}"),
                );
            }

            match store.cancel_task(task_id) {
                Ok(canceled) => {
                    let snapshot = canceled.clone();
                    jsonrpc_ok(id, &snapshot)
                }
                Err(e) => jsonrpc_err(id, e.jsonrpc_error_code(), &e.to_string()),
            }
        }
        other => jsonrpc_err(
            id,
            JSONRPC_METHOD_NOT_FOUND,
            &format!("Unsupported Google A2A JSON-RPC method '{other}'"),
        ),
    }
}
