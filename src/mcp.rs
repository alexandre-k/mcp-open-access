//! Transport-neutral MCP JSON-RPC payment codecs for x402 and MPP.

use serde_json::{Value, json};

#[cfg(feature = "x402")]
pub mod x402 {
    use super::*;
    use crate::protocols::x402::{X402PaymentPayload, X402PaymentRequired, X402SettlementResponse};

    pub const META_PAYMENT: &str = "x402/payment";
    pub const META_PAYMENT_RESPONSE: &str = "x402/payment-response";

    /// Encodes an x402 `PaymentRequired` as an MCP tool result marked `isError: true`.
    #[must_use]
    pub fn encode_payment_required_tool_result(pr: &X402PaymentRequired) -> Value {
        let pr_val = serde_json::to_value(pr).unwrap_or(Value::Null);
        let text = serde_json::to_string(pr).unwrap_or_default();
        json!({
            "isError": true,
            "content": [{ "type": "text", "text": text }],
            "structuredContent": pr_val,
        })
    }

    /// Extracts an x402 `PaymentRequired` from an MCP tool result (`isError: true`).
    #[must_use]
    pub fn decode_payment_required_tool_result(result: &Value) -> Option<X402PaymentRequired> {
        if !result.get("isError").and_then(Value::as_bool).unwrap_or(false) {
            return None;
        }
        if let Some(sc) = result.get("structuredContent") {
            if let Ok(pr) = serde_json::from_value::<X402PaymentRequired>(sc.clone()) {
                return Some(pr);
            }
        }
        let text = result
            .get("content")
            .and_then(Value::as_array)
            .and_then(|arr| arr.first())
            .and_then(|item| item.get("text"))
            .and_then(Value::as_str)?;
        serde_json::from_str(text).ok()
    }

    /// Attaches an x402 payment payload into MCP request `params._meta["x402/payment"]`.
    pub fn attach_payment_meta(params_meta: &mut Value, payload: &X402PaymentPayload) {
        if !params_meta.is_object() {
            *params_meta = json!({});
        }
        if let Some(obj) = params_meta.as_object_mut() {
            obj.insert(
                META_PAYMENT.to_string(),
                serde_json::to_value(payload).unwrap_or(Value::Null),
            );
        }
    }

    /// Extracts an x402 payment payload from MCP request `params._meta["x402/payment"]`.
    #[must_use]
    pub fn extract_payment_meta(params_meta: &Value) -> Option<X402PaymentPayload> {
        params_meta
            .get(META_PAYMENT)
            .and_then(|v| serde_json::from_value(v.clone()).ok())
    }

    /// Attaches an x402 settlement response into MCP result `_meta["x402/payment-response"]`.
    pub fn attach_receipt_meta(result_meta: &mut Value, receipt: &X402SettlementResponse) {
        if !result_meta.is_object() {
            *result_meta = json!({});
        }
        if let Some(obj) = result_meta.as_object_mut() {
            obj.insert(
                META_PAYMENT_RESPONSE.to_string(),
                serde_json::to_value(receipt).unwrap_or(Value::Null),
            );
        }
    }

    /// Extracts an x402 settlement response from MCP result `_meta["x402/payment-response"]`.
    #[must_use]
    pub fn extract_receipt_meta(result_meta: &Value) -> Option<X402SettlementResponse> {
        result_meta
            .get(META_PAYMENT_RESPONSE)
            .and_then(|v| serde_json::from_value(v.clone()).ok())
    }
}

#[cfg(feature = "mpp")]
pub mod mpp {
    use super::*;
    use crate::core::PaymentReceipt;
    use crate::protocols::mpp::MppCredentialPayload;

    pub const ERROR_CODE: i64 = -32042;
    pub const META_CREDENTIAL: &str = "org.paymentauth/credential";
    pub const META_RECEIPT: &str = "org.paymentauth/receipt";

    /// Builds an MCP JSON-RPC error object (`code = -32042`) carrying MPP challenge data.
    #[must_use]
    pub fn encode_payment_required_error(message: &str, challenges: Value) -> Value {
        json!({
            "code": ERROR_CODE,
            "message": message,
            "data": challenges,
        })
    }

    /// Extracts MPP challenge data from an MCP JSON-RPC error object if `code == -32042`.
    #[must_use]
    pub fn decode_payment_required_error(err: &Value) -> Option<&Value> {
        (err.get("code").and_then(Value::as_i64) == Some(ERROR_CODE))
            .then(|| err.get("data"))
            .flatten()
    }

    /// Attaches an MPP credential into MCP request `params._meta["org.paymentauth/credential"]`.
    pub fn attach_credential_meta(params_meta: &mut Value, cred: &MppCredentialPayload) {
        if !params_meta.is_object() {
            *params_meta = json!({});
        }
        if let Some(obj) = params_meta.as_object_mut() {
            obj.insert(
                META_CREDENTIAL.to_string(),
                serde_json::to_value(cred).unwrap_or(Value::Null),
            );
        }
    }

    /// Extracts an MPP credential from MCP request `params._meta["org.paymentauth/credential"]`.
    #[must_use]
    pub fn extract_credential_meta(params_meta: &Value) -> Option<MppCredentialPayload> {
        params_meta
            .get(META_CREDENTIAL)
            .and_then(|v| serde_json::from_value(v.clone()).ok())
    }

    /// Attaches an MPP settlement receipt into MCP result `_meta["org.paymentauth/receipt"]`.
    pub fn attach_receipt_meta(result_meta: &mut Value, receipt: &PaymentReceipt) {
        if !result_meta.is_object() {
            *result_meta = json!({});
        }
        if let Some(obj) = result_meta.as_object_mut() {
            obj.insert(
                META_RECEIPT.to_string(),
                serde_json::to_value(receipt).unwrap_or(Value::Null),
            );
        }
    }

    /// Extracts an MPP settlement receipt from MCP result `_meta["org.paymentauth/receipt"]`.
    #[must_use]
    pub fn extract_receipt_meta(result_meta: &Value) -> Option<PaymentReceipt> {
        result_meta
            .get(META_RECEIPT)
            .and_then(|v| serde_json::from_value(v.clone()).ok())
    }
}
