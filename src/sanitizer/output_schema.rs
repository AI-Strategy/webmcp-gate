use serde_json::Value;

use crate::error::WebMcpGateError;

use super::*;

pub(super) fn value_matches_json_schema_type(
    expected_type: &str,
    value: &Value,
) -> Result<bool, String> {
    match expected_type {
        "object" => Ok(value.is_object()),
        "array" => Ok(value.is_array()),
        "string" => Ok(value.is_string()),
        "boolean" => Ok(value.is_boolean()),
        "null" => Ok(value.is_null()),
        "number" => Ok(value.is_number()),
        "integer" => {
            if value.is_i64() || value.is_u64() {
                Ok(true)
            } else if let Some(f) = value.as_f64() {
                Ok(f.is_finite() && f.fract() == 0.0)
            } else {
                Ok(false)
            }
        }
        other => Err(format!("unsupported outputSchema type '{other}'")),
    }
}

#[derive(Debug)]
pub(super) enum SchemaEvalFailure {
    /// Data value violated a valid Draft 2020-12 constraint (handled normally by `anyOf`/`oneOf`/`not`).
    ValueMismatch(String),
    /// Schema uses an unsupported/unknown keyword, external/cyclic/unresolved `$ref`, malformed
    /// keyword type, nesting depth `> 16`, or exceeded [`MAX_OUTPUT_SCHEMA_EVAL_STEPS`] (`2,048`).
    /// Must propagate immediately without ever being inverted by `not` or swallowed by `anyOf`/`oneOf`.
    FatalSchemaError(String),
}

impl SchemaEvalFailure {
    fn into_gate_error(self, tool_name: &str) -> WebMcpGateError {
        let reason = match self {
            Self::ValueMismatch(msg) | Self::FatalSchemaError(msg) => msg,
        };
        WebMcpGateError::OutputSchemaViolation {
            tool_name: tool_name.to_string(),
            reason,
        }
    }
}

pub(super) fn is_supported_output_schema_keyword(key: &str) -> bool {
    matches!(
        key,
        "$schema"
            | "$id"
            | "$anchor"
            | "$comment"
            | "title"
            | "description"
            | "default"
            | "examples"
            | "deprecated"
            | "readOnly"
            | "writeOnly"
            | "$defs"
            | "definitions"
            | "$ref"
            | "type"
            | "enum"
            | "const"
            | "anyOf"
            | "oneOf"
            | "allOf"
            | "not"
            | "required"
            | "properties"
            | "additionalProperties"
            | "minProperties"
            | "maxProperties"
            | "minItems"
            | "maxItems"
            | "uniqueItems"
            | "prefixItems"
            | "items"
            | "minimum"
            | "maximum"
            | "exclusiveMinimum"
            | "exclusiveMaximum"
            | "minLength"
            | "maxLength"
    )
}

pub(super) fn decode_rfc6901_pointer_token(token: &str) -> Result<String, String> {
    if !token.contains('~') {
        return Ok(token.to_string());
    }
    let mut out = String::with_capacity(token.len());
    let mut chars = token.chars();
    while let Some(ch) = chars.next() {
        if ch == '~' {
            match chars.next() {
                Some('0') => out.push('~'),
                Some('1') => out.push('/'),
                other => {
                    return Err(format!(
                        "invalid RFC 6901 JSON Pointer '~' escape ({other:?}) in '$ref'"
                    ));
                }
            }
        } else {
            out.push(ch);
        }
    }
    Ok(out)
}

pub(super) fn resolve_local_output_schema_ref<'a>(
    root_schema: &'a Value,
    raw_ref: &str,
    path: &str,
) -> Result<(String, &'a Value), SchemaEvalFailure> {
    if raw_ref == "#" {
        return Ok(("#".to_string(), root_schema));
    }
    let (container_key, encoded_name) = if let Some(rest) = raw_ref.strip_prefix("#/$defs/") {
        ("$defs", rest)
    } else if let Some(rest) = raw_ref.strip_prefix("#/definitions/") {
        ("definitions", rest)
    } else {
        return Err(SchemaEvalFailure::FatalSchemaError(format!(
            "external or unsupported '$ref' URI '{raw_ref}' in outputSchema at '{path}' (only local '#/$defs/<name>' or '#/definitions/<name>' supported)"
        )));
    };

    if encoded_name.is_empty() || encoded_name.contains('/') {
        return Err(SchemaEvalFailure::FatalSchemaError(format!(
            "unsupported '$ref' pointer '{raw_ref}' in outputSchema at '{path}'"
        )));
    }
    let def_name = decode_rfc6901_pointer_token(encoded_name)
        .map_err(|msg| SchemaEvalFailure::FatalSchemaError(format!("{msg} at '{path}'")))?;

    let target = root_schema
        .as_object()
        .and_then(|root_obj| root_obj.get(container_key))
        .and_then(Value::as_object)
        .and_then(|defs| defs.get(&def_name))
        .ok_or_else(|| {
            SchemaEvalFailure::FatalSchemaError(format!(
                "unresolved local '$ref' '{raw_ref}' in outputSchema at '{path}'"
            ))
        })?;

    let canonical_key = format!("#/{container_key}/{def_name}");
    Ok((canonical_key, target))
}

pub(super) fn json_number_as_i128(v: &Value) -> Option<i128> {
    if let Some(i) = v.as_i64() {
        Some(i128::from(i))
    } else {
        v.as_u64().map(i128::from)
    }
}

pub(super) fn compare_json_numbers(lhs: &Value, rhs: &Value) -> Option<std::cmp::Ordering> {
    if let (Some(a), Some(b)) = (json_number_as_i128(lhs), json_number_as_i128(rhs)) {
        return Some(a.cmp(&b));
    }
    let a = lhs.as_f64()?;
    let b = rhs.as_f64()?;
    if !a.is_finite() || !b.is_finite() {
        return None;
    }
    a.partial_cmp(&b)
}

pub(super) fn json_schema_values_equal(a: &Value, b: &Value) -> bool {
    if a.is_number() && b.is_number() {
        return compare_json_numbers(a, b) == Some(std::cmp::Ordering::Equal);
    }
    match (a, b) {
        (Value::Array(aa), Value::Array(bb)) => {
            aa.len() == bb.len()
                && aa
                    .iter()
                    .zip(bb.iter())
                    .all(|(x, y)| json_schema_values_equal(x, y))
        }
        (Value::Object(oa), Value::Object(ob)) => {
            oa.len() == ob.len()
                && oa
                    .iter()
                    .all(|(k, va)| ob.get(k).is_some_and(|vb| json_schema_values_equal(va, vb)))
        }
        _ => a == b,
    }
}

pub(super) fn array_has_unique_items(items: &[Value]) -> bool {
    if items.len() <= 1 {
        return true;
    }
    let mut jcs_set = std::collections::BTreeSet::new();
    let mut all_jcs_ok = true;
    for item in items {
        if let Ok(bytes) = crate::jcs::canonicalize_jcs_value(item) {
            if !jcs_set.insert(bytes) {
                return false;
            }
        } else {
            all_jcs_ok = false;
            break;
        }
    }
    if all_jcs_ok {
        return true;
    }
    for i in 0..items.len() {
        for j in (i + 1)..items.len() {
            if json_schema_values_equal(&items[i], &items[j]) {
                return false;
            }
        }
    }
    true
}

pub(super) fn validate_output_schema_inner(
    root_schema: &Value,
    path: &str,
    schema: &Value,
    value: &Value,
    depth: usize,
    eval_steps: &mut usize,
    active_refs: &mut Vec<String>,
) -> Result<(), SchemaEvalFailure> {
    *eval_steps = eval_steps.saturating_add(1);
    if *eval_steps > MAX_OUTPUT_SCHEMA_EVAL_STEPS {
        return Err(SchemaEvalFailure::FatalSchemaError(format!(
            "outputSchema evaluation exceeded maximum combinator step budget ({MAX_OUTPUT_SCHEMA_EVAL_STEPS}) at '{path}'"
        )));
    }

    if depth > MAX_SCHEMA_VALIDATION_DEPTH {
        return Err(SchemaEvalFailure::FatalSchemaError(format!(
            "outputSchema validation depth exceeded maximum ({MAX_SCHEMA_VALIDATION_DEPTH}) at '{path}'"
        )));
    }

    if let Some(allowed) = schema.as_bool() {
        return if allowed {
            Ok(())
        } else {
            Err(SchemaEvalFailure::ValueMismatch(format!(
                "schema 'false' rejected value at '{path}'"
            )))
        };
    }

    let Some(obj) = schema.as_object() else {
        return Err(SchemaEvalFailure::FatalSchemaError(format!(
            "malformed non-object outputSchema at '{path}'"
        )));
    };

    // RT-44: Fail closed on any unsupported or unknown Draft 2020-12 constraint keyword!
    for key in obj.keys() {
        if !is_supported_output_schema_keyword(key) {
            return Err(SchemaEvalFailure::FatalSchemaError(format!(
                "unsupported or unknown Draft 2020-12 outputSchema keyword '{key}' (fail-closed) at '{path}'"
            )));
        }
    }

    for defs_key in ["$defs", "definitions"] {
        if let Some(defs_val) = obj.get(defs_key)
            && !defs_val.is_object()
        {
            return Err(SchemaEvalFailure::FatalSchemaError(format!(
                "outputSchema '{defs_key}' must be a JSON object at '{path}'"
            )));
        }
    }

    if let Some(ref_node) = obj.get("$ref") {
        let Some(ref_str) = ref_node.as_str() else {
            return Err(SchemaEvalFailure::FatalSchemaError(format!(
                "outputSchema '$ref' must be a string URI/pointer at '{path}'"
            )));
        };
        let (canonical_ref, target_schema) =
            resolve_local_output_schema_ref(root_schema, ref_str, path)?;
        if active_refs.contains(&canonical_ref) {
            return Err(SchemaEvalFailure::FatalSchemaError(format!(
                "cyclic '$ref' '{ref_str}' detected in outputSchema at '{path}'"
            )));
        }
        active_refs.push(canonical_ref);
        let ref_res = validate_output_schema_inner(
            root_schema,
            path,
            target_schema,
            value,
            depth + 1,
            eval_steps,
            active_refs,
        );
        active_refs.pop();
        ref_res?;
    }

    if let Some(type_node) = obj.get("type") {
        match type_node {
            Value::String(t) => {
                let matched = value_matches_json_schema_type(t, value).map_err(|reason| {
                    SchemaEvalFailure::FatalSchemaError(format!("{reason} at '{path}'"))
                })?;
                if !matched {
                    return Err(SchemaEvalFailure::ValueMismatch(format!(
                        "expected type '{t}' at '{path}'"
                    )));
                }
            }
            Value::Array(types) => {
                if types.is_empty() {
                    return Err(SchemaEvalFailure::FatalSchemaError(format!(
                        "empty 'type' array in outputSchema at '{path}'"
                    )));
                }
                let mut any_matched = false;
                for item in types {
                    let Some(t) = item.as_str() else {
                        return Err(SchemaEvalFailure::FatalSchemaError(format!(
                            "non-string entry in 'type' array at '{path}'"
                        )));
                    };
                    if value_matches_json_schema_type(t, value).map_err(|reason| {
                        SchemaEvalFailure::FatalSchemaError(format!("{reason} at '{path}'"))
                    })? {
                        any_matched = true;
                        break;
                    }
                }
                if !any_matched {
                    return Err(SchemaEvalFailure::ValueMismatch(format!(
                        "value did not match any allowed 'type' at '{path}'"
                    )));
                }
            }
            _ => {
                return Err(SchemaEvalFailure::FatalSchemaError(format!(
                    "invalid 'type' declaration at '{path}'"
                )));
            }
        }
    }

    if let Some(enum_node) = obj.get("enum") {
        let Some(enum_vals) = enum_node.as_array() else {
            return Err(SchemaEvalFailure::FatalSchemaError(format!(
                "'enum' must be an array in outputSchema at '{path}'"
            )));
        };
        if !enum_vals
            .iter()
            .any(|candidate| json_schema_values_equal(candidate, value))
        {
            return Err(SchemaEvalFailure::ValueMismatch(format!(
                "value is not in allowed 'enum' set at '{path}'"
            )));
        }
    }

    if let Some(const_val) = obj.get("const")
        && !json_schema_values_equal(value, const_val)
    {
        return Err(SchemaEvalFailure::ValueMismatch(format!(
            "value did not match 'const' constraint at '{path}'"
        )));
    }

    if let Some(any_of_node) = obj.get("anyOf") {
        let Some(any_of) = any_of_node.as_array().filter(|a| !a.is_empty()) else {
            return Err(SchemaEvalFailure::FatalSchemaError(format!(
                "'anyOf' must be a non-empty array in outputSchema at '{path}'"
            )));
        };
        let mut matched_any = false;
        for sub in any_of {
            match validate_output_schema_inner(
                root_schema,
                path,
                sub,
                value,
                depth + 1,
                eval_steps,
                active_refs,
            ) {
                Ok(()) => {
                    matched_any = true;
                    break;
                }
                Err(SchemaEvalFailure::ValueMismatch(_)) => {}
                Err(fatal @ SchemaEvalFailure::FatalSchemaError(_)) => return Err(fatal),
            }
        }
        if !matched_any {
            return Err(SchemaEvalFailure::ValueMismatch(format!(
                "value matched none of 'anyOf' branches at '{path}'"
            )));
        }
    }

    if let Some(one_of_node) = obj.get("oneOf") {
        let Some(one_of) = one_of_node.as_array().filter(|a| !a.is_empty()) else {
            return Err(SchemaEvalFailure::FatalSchemaError(format!(
                "'oneOf' must be a non-empty array in outputSchema at '{path}'"
            )));
        };
        let mut matches = 0usize;
        for sub in one_of {
            match validate_output_schema_inner(
                root_schema,
                path,
                sub,
                value,
                depth + 1,
                eval_steps,
                active_refs,
            ) {
                Ok(()) => matches = matches.saturating_add(1),
                Err(SchemaEvalFailure::ValueMismatch(_)) => {}
                Err(fatal @ SchemaEvalFailure::FatalSchemaError(_)) => return Err(fatal),
            }
        }
        if matches != 1 {
            return Err(SchemaEvalFailure::ValueMismatch(format!(
                "value matched {matches} 'oneOf' branches (expected 1) at '{path}'"
            )));
        }
    }

    if let Some(all_of_node) = obj.get("allOf") {
        let Some(all_of) = all_of_node.as_array().filter(|a| !a.is_empty()) else {
            return Err(SchemaEvalFailure::FatalSchemaError(format!(
                "'allOf' must be a non-empty array in outputSchema at '{path}'"
            )));
        };
        for sub in all_of {
            validate_output_schema_inner(
                root_schema,
                path,
                sub,
                value,
                depth + 1,
                eval_steps,
                active_refs,
            )?;
        }
    }

    if let Some(not_schema) = obj.get("not") {
        match validate_output_schema_inner(
            root_schema,
            path,
            not_schema,
            value,
            depth + 1,
            eval_steps,
            active_refs,
        ) {
            Ok(()) => {
                return Err(SchemaEvalFailure::ValueMismatch(format!(
                    "value matched forbidden 'not' schema at '{path}'"
                )));
            }
            Err(SchemaEvalFailure::ValueMismatch(_)) => {}
            Err(fatal @ SchemaEvalFailure::FatalSchemaError(_)) => return Err(fatal),
        }
    }

    let req_opt = if let Some(req_node) = obj.get("required") {
        let Some(req_arr) = req_node.as_array() else {
            return Err(SchemaEvalFailure::FatalSchemaError(format!(
                "'required' must be an array of strings at '{path}'"
            )));
        };
        for r in req_arr {
            if !r.is_string() {
                return Err(SchemaEvalFailure::FatalSchemaError(format!(
                    "non-string entry in 'required' array at '{path}'"
                )));
            }
        }
        Some(req_arr)
    } else {
        None
    };

    let props_opt = if let Some(props_node) = obj.get("properties") {
        let Some(props_map) = props_node.as_object() else {
            return Err(SchemaEvalFailure::FatalSchemaError(format!(
                "'properties' must be an object in outputSchema at '{path}'"
            )));
        };
        Some(props_map)
    } else {
        None
    };

    let min_props_opt = if let Some(node) = obj.get("minProperties") {
        let Some(n) = node.as_u64() else {
            return Err(SchemaEvalFailure::FatalSchemaError(format!(
                "'minProperties' must be a non-negative integer at '{path}'"
            )));
        };
        Some(n)
    } else {
        None
    };

    let max_props_opt = if let Some(node) = obj.get("maxProperties") {
        let Some(n) = node.as_u64() else {
            return Err(SchemaEvalFailure::FatalSchemaError(format!(
                "'maxProperties' must be a non-negative integer at '{path}'"
            )));
        };
        Some(n)
    } else {
        None
    };

    if let Some(ap) = obj.get("additionalProperties")
        && !ap.is_boolean()
        && !ap.is_object()
    {
        return Err(SchemaEvalFailure::FatalSchemaError(format!(
            "'additionalProperties' must be a boolean or schema object at '{path}'"
        )));
    }

    if let Some(val_obj) = value.as_object() {
        if let Some(min_p) = min_props_opt
            && (val_obj.len() as u64) < min_p
        {
            return Err(SchemaEvalFailure::ValueMismatch(format!(
                "object property count {} < minProperties {min_p} at '{path}'",
                val_obj.len()
            )));
        }
        if let Some(max_p) = max_props_opt
            && (val_obj.len() as u64) > max_p
        {
            return Err(SchemaEvalFailure::ValueMismatch(format!(
                "object property count {} > maxProperties {max_p} at '{path}'",
                val_obj.len()
            )));
        }

        if let Some(required) = req_opt {
            for req in required {
                if let Some(req_key) = req.as_str()
                    && !val_obj.contains_key(req_key)
                {
                    return Err(SchemaEvalFailure::ValueMismatch(format!(
                        "missing required property '{req_key}' at '{path}'"
                    )));
                }
            }
        }

        if let Some(props) = props_opt {
            for (prop_key, prop_schema) in props {
                if let Some(prop_val) = val_obj.get(prop_key) {
                    validate_output_schema_inner(
                        root_schema,
                        &format!("{path}.{prop_key}"),
                        prop_schema,
                        prop_val,
                        depth + 1,
                        eval_steps,
                        active_refs,
                    )?;
                }
            }
        }

        if let Some(ap) = obj.get("additionalProperties") {
            for (k, v) in val_obj {
                let known = props_opt.is_some_and(|p| p.contains_key(k));
                if !known {
                    validate_output_schema_inner(
                        root_schema,
                        &format!("{path}.{k}"),
                        ap,
                        v,
                        depth + 1,
                        eval_steps,
                        active_refs,
                    )?;
                }
            }
        }
    }

    let min_items_opt = if let Some(node) = obj.get("minItems") {
        let Some(n) = node.as_u64() else {
            return Err(SchemaEvalFailure::FatalSchemaError(format!(
                "'minItems' must be a non-negative integer at '{path}'"
            )));
        };
        Some(n)
    } else {
        None
    };

    let max_items_opt = if let Some(node) = obj.get("maxItems") {
        let Some(n) = node.as_u64() else {
            return Err(SchemaEvalFailure::FatalSchemaError(format!(
                "'maxItems' must be a non-negative integer at '{path}'"
            )));
        };
        Some(n)
    } else {
        None
    };

    let unique_items_opt = if let Some(node) = obj.get("uniqueItems") {
        let Some(b) = node.as_bool() else {
            return Err(SchemaEvalFailure::FatalSchemaError(format!(
                "'uniqueItems' must be a boolean at '{path}'"
            )));
        };
        Some(b)
    } else {
        None
    };

    let prefix_items_opt = if let Some(node) = obj.get("prefixItems") {
        let Some(arr) = node.as_array() else {
            return Err(SchemaEvalFailure::FatalSchemaError(format!(
                "'prefixItems' must be an array of schemas at '{path}'"
            )));
        };
        Some(arr)
    } else {
        None
    };

    if let Some(items_schema) = obj.get("items")
        && !items_schema.is_boolean()
        && !items_schema.is_object()
    {
        return Err(SchemaEvalFailure::FatalSchemaError(format!(
            "'items' must be a boolean or schema object in Draft 2020-12 outputSchema at '{path}'"
        )));
    }

    if let Some(val_arr) = value.as_array() {
        if let Some(min_items) = min_items_opt
            && (val_arr.len() as u64) < min_items
        {
            return Err(SchemaEvalFailure::ValueMismatch(format!(
                "array length {} < minItems {min_items} at '{path}'",
                val_arr.len()
            )));
        }
        if let Some(max_items) = max_items_opt
            && (val_arr.len() as u64) > max_items
        {
            return Err(SchemaEvalFailure::ValueMismatch(format!(
                "array length {} > maxItems {max_items} at '{path}'",
                val_arr.len()
            )));
        }
        if unique_items_opt == Some(true) && !array_has_unique_items(val_arr) {
            return Err(SchemaEvalFailure::ValueMismatch(format!(
                "duplicate array elements violated 'uniqueItems: true' at '{path}'"
            )));
        }

        let mut prefix_count = 0usize;
        if let Some(prefix_items) = prefix_items_opt {
            prefix_count = prefix_items.len();
            for (idx, sub_schema) in prefix_items.iter().enumerate() {
                if let Some(elem) = val_arr.get(idx) {
                    validate_output_schema_inner(
                        root_schema,
                        &format!("{path}[{idx}]"),
                        sub_schema,
                        elem,
                        depth + 1,
                        eval_steps,
                        active_refs,
                    )?;
                }
            }
        }

        if let Some(items_schema) = obj.get("items") {
            if items_schema == &Value::Bool(false) {
                if val_arr.len() > prefix_count {
                    return Err(SchemaEvalFailure::ValueMismatch(format!(
                        "array items disallowed by 'items: false' beyond prefixItems ({prefix_count}) at '{path}'"
                    )));
                }
            } else if items_schema != &Value::Bool(true) {
                for (idx, elem) in val_arr.iter().enumerate().skip(prefix_count) {
                    validate_output_schema_inner(
                        root_schema,
                        &format!("{path}[{idx}]"),
                        items_schema,
                        elem,
                        depth + 1,
                        eval_steps,
                        active_refs,
                    )?;
                }
            }
        }
    }

    for num_kw in ["minimum", "maximum", "exclusiveMinimum", "exclusiveMaximum"] {
        if let Some(bound_node) = obj.get(num_kw)
            && !bound_node.as_f64().is_some_and(f64::is_finite)
        {
            return Err(SchemaEvalFailure::FatalSchemaError(format!(
                "'{num_kw}' must be a finite JSON number at '{path}'"
            )));
        }
    }

    if value.is_number() {
        if let Some(min_node) = obj.get("minimum")
            && compare_json_numbers(value, min_node) == Some(std::cmp::Ordering::Less)
        {
            return Err(SchemaEvalFailure::ValueMismatch(format!(
                "number {value} < minimum {min_node} at '{path}'"
            )));
        }
        if let Some(max_node) = obj.get("maximum")
            && compare_json_numbers(value, max_node) == Some(std::cmp::Ordering::Greater)
        {
            return Err(SchemaEvalFailure::ValueMismatch(format!(
                "number {value} > maximum {max_node} at '{path}'"
            )));
        }
        if let Some(excl_min_node) = obj.get("exclusiveMinimum")
            && matches!(
                compare_json_numbers(value, excl_min_node),
                Some(std::cmp::Ordering::Less | std::cmp::Ordering::Equal)
            )
        {
            return Err(SchemaEvalFailure::ValueMismatch(format!(
                "number {value} <= exclusiveMinimum {excl_min_node} at '{path}'"
            )));
        }
        if let Some(excl_max_node) = obj.get("exclusiveMaximum")
            && matches!(
                compare_json_numbers(value, excl_max_node),
                Some(std::cmp::Ordering::Greater | std::cmp::Ordering::Equal)
            )
        {
            return Err(SchemaEvalFailure::ValueMismatch(format!(
                "number {value} >= exclusiveMaximum {excl_max_node} at '{path}'"
            )));
        }
    }

    let min_len_opt = if let Some(node) = obj.get("minLength") {
        let Some(n) = node.as_u64() else {
            return Err(SchemaEvalFailure::FatalSchemaError(format!(
                "'minLength' must be a non-negative integer at '{path}'"
            )));
        };
        Some(n)
    } else {
        None
    };

    let max_len_opt = if let Some(node) = obj.get("maxLength") {
        let Some(n) = node.as_u64() else {
            return Err(SchemaEvalFailure::FatalSchemaError(format!(
                "'maxLength' must be a non-negative integer at '{path}'"
            )));
        };
        Some(n)
    } else {
        None
    };

    if let Some(s) = value.as_str() {
        let char_len = s.chars().count() as u64;
        if let Some(min_l) = min_len_opt
            && char_len < min_l
        {
            return Err(SchemaEvalFailure::ValueMismatch(format!(
                "string length {char_len} < minLength {min_l} at '{path}'"
            )));
        }
        if let Some(max_l) = max_len_opt
            && char_len > max_l
        {
            return Err(SchemaEvalFailure::ValueMismatch(format!(
                "string length {char_len} > maxLength {max_l} at '{path}'"
            )));
        }
    }

    Ok(())
}

/// Fail-closed Chrome 159+ Draft 2020-12 `outputSchema` validator (`RT-44`), enforcing:
/// - [`MAX_OUTPUT_SCHEMA_EVAL_STEPS`] (`2,048`) combinator step budget against nested `oneOf`/`anyOf` DoS,
/// - Cycle-checked local `#/$defs/<name>` and `#/definitions/<name>` `$ref` resolution (`depth <= 16`),
/// - Boolean `items: false`, tuple `prefixItems`, `not`, `minProperties`/`maxProperties`,
///   `exclusiveMinimum`/`exclusiveMaximum`, `uniqueItems`, and
/// - Hard fail-closed [`WebMcpGateError::OutputSchemaViolation`] rejection on external `$ref` URIs
///   or unsupported/unknown Draft 2020-12 constraint keywords (`pattern`, `patternProperties`,
///   `if`/`then`/`else`, `multipleOf`).
pub fn validate_output_schema(
    tool_name: &str,
    schema: &Value,
    value: &Value,
) -> Result<(), WebMcpGateError> {
    let mut eval_steps = 0usize;
    let mut active_refs = Vec::new();
    validate_output_schema_inner(
        schema,
        "$",
        schema,
        value,
        0,
        &mut eval_steps,
        &mut active_refs,
    )
    .map_err(|err| err.into_gate_error(tool_name))
}

/// Validates a runtime JSON return payload against a Chrome 159+ `outputSchema` definition (`RT-44`).
pub fn validate_value_against_output_schema(
    tool_name: &str,
    schema: &Value,
    value: &Value,
) -> Result<(), WebMcpGateError> {
    validate_output_schema(tool_name, schema, value)
}
