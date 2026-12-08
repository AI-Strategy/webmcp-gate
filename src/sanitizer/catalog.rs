use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::default_catalog_limit;

/// Deterministic out-of-context catalog filter specification (`code-execution-with-mcp`, `#8`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CatalogFilterSpec {
    #[serde(default)]
    pub query: Option<String>,
    #[serde(default)]
    pub max_price_minor: Option<u64>,
    #[serde(default)]
    pub in_stock_only: bool,
    #[serde(default)]
    pub select_fields: Vec<String>,
    #[serde(default = "default_catalog_limit")]
    pub limit: usize,
}

impl Default for CatalogFilterSpec {
    fn default() -> Self {
        Self {
            query: None,
            max_price_minor: None,
            in_stock_only: false,
            select_fields: Vec::new(),
            limit: default_catalog_limit(),
        }
    }
}

fn extract_catalog_array(raw: &Value) -> &[Value] {
    if let Some(arr) = raw.as_array() {
        return arr;
    }
    if let Some(obj) = raw.as_object() {
        for key in ["items", "products", "results", "catalog", "skus"] {
            if let Some(arr) = obj.get(key).and_then(Value::as_array) {
                return arr;
            }
        }
        if let Some(res_obj) = obj.get("result").and_then(Value::as_object) {
            for key in ["items", "products", "results", "catalog", "skus"] {
                if let Some(arr) = res_obj.get(key).and_then(Value::as_array) {
                    return arr;
                }
            }
        }
    }
    &[]
}

fn item_price_minor(item: &Value) -> Option<u64> {
    let obj = item.as_object()?;
    for key in [
        "price_minor",
        "priceMinor",
        "unit_price_minor",
        "unitPriceMinor",
        "amount_minor",
        "amountMinor",
    ] {
        if let Some(val) = obj.get(key) {
            return val.as_u64();
        }
    }
    None
}

fn item_is_in_stock(item: &Value) -> bool {
    let Some(obj) = item.as_object() else {
        return false;
    };
    for key in ["in_stock", "inStock"] {
        if let Some(b) = obj.get(key).and_then(Value::as_bool) {
            return b;
        }
    }
    for key in [
        "stock",
        "inventory",
        "available_quantity",
        "availableQuantity",
    ] {
        if let Some(qty) = obj.get(key).and_then(Value::as_u64) {
            return qty > 0;
        }
    }
    if let Some(avail) = obj.get("availability").and_then(Value::as_str) {
        let trimmed = avail.trim();
        return trimmed.eq_ignore_ascii_case("in_stock")
            || trimmed.eq_ignore_ascii_case("instock")
            || trimmed.eq_ignore_ascii_case("available");
    }
    false
}

fn item_matches_query_terms(item: &Value, terms: &[String]) -> bool {
    if terms.is_empty() {
        return true;
    }
    let mut combined = String::new();
    match item {
        Value::String(s) => combined.push_str(s),
        Value::Object(map) => {
            for v in map.values() {
                if let Some(s) = v.as_str() {
                    combined.push(' ');
                    combined.push_str(s);
                } else if let Some(arr) = v.as_array() {
                    for tag in arr {
                        if let Some(ts) = tag.as_str() {
                            combined.push(' ');
                            combined.push_str(ts);
                        }
                    }
                }
            }
        }
        _ => {}
    }
    combined.make_ascii_lowercase();
    terms.iter().all(|t| combined.contains(t))
}

/// Filters, projects, and slices a raw WebMCP / A2A sales catalog JSON payload out-of-context,
/// returning a compact `{ total_matched, returned_count, items }` object so large catalogs never
/// flood the LLM context window.
#[must_use]
pub fn filter_sales_catalog_value(raw: &Value, spec: &CatalogFilterSpec) -> Value {
    let source_items = extract_catalog_array(raw);
    let query_terms: Vec<String> = spec
        .query
        .as_deref()
        .unwrap_or("")
        .split_whitespace()
        .map(str::to_ascii_lowercase)
        .filter(|s| !s.is_empty())
        .collect();

    let mut matched: Vec<&Value> = Vec::new();
    for item in source_items {
        if spec.in_stock_only && !item_is_in_stock(item) {
            continue;
        }
        if let Some(max_price) = spec.max_price_minor {
            let Some(price) = item_price_minor(item) else {
                continue;
            };
            if price > max_price {
                continue;
            };
        }
        if !item_matches_query_terms(item, &query_terms) {
            continue;
        }
        matched.push(item);
    }

    let total_matched = matched.len();
    let projected: Vec<Value> = matched
        .into_iter()
        .take(spec.limit)
        .map(|item| {
            if spec.select_fields.is_empty() {
                return item.clone();
            }
            if let Some(obj) = item.as_object() {
                let mut sub = serde_json::Map::new();
                for field in &spec.select_fields {
                    if let Some(v) = obj.get(field) {
                        sub.insert(field.clone(), v.clone());
                    }
                }
                Value::Object(sub)
            } else {
                item.clone()
            }
        })
        .collect();

    serde_json::json!({
        "total_matched": total_matched,
        "returned_count": projected.len(),
        "items": projected,
    })
}
