use serde::Serialize;
use serde_json::Value;

use crate::error::CoreError;

pub const MAX_INBOUND_LINE_BYTES: usize = 64 * 1024;
pub const MAX_METHOD_LEN: usize = 128;

#[derive(Debug)]
pub struct Request {
    pub id: u64,
    pub method: String,
    pub params: Value,
}

pub fn parse_request(line: &[u8]) -> Result<Request, (Option<u64>, CoreError)> {
    let value: Value = serde_json::from_slice(line)
        .map_err(|_| (None, CoreError::invalid_request("Malformed JSON.")))?;
    let Some(obj) = value.as_object() else {
        return Err((
            None,
            CoreError::invalid_request("Request must be a JSON object."),
        ));
    };

    let Some(id_value) = obj.get("id") else {
        return Err((None, CoreError::invalid_request("Request id is required.")));
    };
    let Some(id) = id_value.as_u64() else {
        return Err((
            None,
            CoreError::invalid_request("Request id must be a non-negative integer."),
        ));
    };

    let method = match obj.get("method").and_then(Value::as_str) {
        Some(method) if !method.is_empty() && method.len() <= MAX_METHOD_LEN => method.to_string(),
        _ => {
            return Err((
                Some(id),
                CoreError::invalid_request(format!(
                    "Request method must be a non-empty string of at most {MAX_METHOD_LEN} bytes."
                )),
            ));
        }
    };

    let params = obj.get("params").cloned().unwrap_or(Value::Null);
    Ok(Request { id, method, params })
}

pub fn ensure_empty_params(params: &Value) -> Result<(), CoreError> {
    match params {
        Value::Null => Ok(()),
        Value::Object(map) if map.is_empty() => Ok(()),
        _ => Err(CoreError::invalid_params(
            "This method does not accept parameters.",
        )),
    }
}

pub fn ok_response<T: Serialize>(id: u64, result: &T) -> Value {
    serde_json::json!({ "id": id, "ok": true, "result": result })
}

pub fn error_response(id: Option<u64>, error: &CoreError) -> Value {
    serde_json::json!({ "id": id, "ok": false, "error": error.to_wire() })
}

pub fn event_message<T: Serialize>(event: &str, payload: &T) -> Value {
    serde_json::json!({ "type": "event", "event": event, "payload": payload })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_request() {
        let request = parse_request(br#"{"id":7,"method":"system.health","params":{}}"#).unwrap();
        assert_eq!(request.id, 7);
        assert_eq!(request.method, "system.health");
        assert!(ensure_empty_params(&request.params).is_ok());
    }

    #[test]
    fn rejects_malformed_json() {
        let (id, err) = parse_request(b"{oops").unwrap_err();
        assert!(id.is_none());
        assert_eq!(err.code.as_str(), "invalid_request");
    }

    #[test]
    fn rejects_missing_or_invalid_id() {
        let (id, _) = parse_request(br#"{"method":"system.health"}"#).unwrap_err();
        assert!(id.is_none());
        let (id, _) = parse_request(br#"{"id":"abc","method":"system.health"}"#).unwrap_err();
        assert!(id.is_none());
        let (id, _) = parse_request(br#"{"id":-1,"method":"system.health"}"#).unwrap_err();
        assert!(id.is_none());
    }

    #[test]
    fn rejects_empty_or_oversized_method() {
        let (id, _) = parse_request(br#"{"id":1,"method":""}"#).unwrap_err();
        assert_eq!(id, Some(1));
        let long_method = "m".repeat(MAX_METHOD_LEN + 1);
        let line = format!(r#"{{"id":1,"method":"{long_method}"}}"#);
        let (id, err) = parse_request(line.as_bytes()).unwrap_err();
        assert_eq!(id, Some(1));
        assert_eq!(err.code.as_str(), "invalid_request");
    }

    #[test]
    fn rejects_non_empty_params_for_empty_params_methods() {
        let params = serde_json::json!({"unexpected": true});
        assert!(ensure_empty_params(&params).is_err());
    }
}
