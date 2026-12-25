//! A request signed with Cloudflare's web-bot-auth crate is recognised here.
#![cfg(feature = "identity")]

use http::HeaderMap;
use indexmap::IndexMap;
use mcp_open_access::identity::{BoxFuture, Document, Fetch, Identity, Request, Verifier};
use web_bot_auth::components::{CoveredComponent, DerivedComponent, HTTPField, HTTPFieldParameters, HTTPFieldParametersSet};
use web_bot_auth::keyring::{Algorithm, Thumbprintable};
use web_bot_auth::message_signatures::{MessageSigner, UnsignedMessage};

const AGENT: &str = "https://agent.example";
const SITE: &str = "https://mcp.example";
/// The test key of RFC 9421, appendix B.1.4.
const SECRET: &str = "n4Ni-HpISpVObnQMW0wOhCKROaIKqKtW_2ZYb2p9KcU";
const PUBLIC: &str = "JrQLj5P_89iXES9-vFgrIy29clF9CC_oPPsw3c5D0bs";

/// The agent's side: which parts to sign, and where the signature goes.
#[derive(Default)]
struct Outgoing(HeaderMap);

impl UnsignedMessage for Outgoing {
    fn fetch_components_to_cover(&self) -> IndexMap<CoveredComponent, String> {
        let key = HTTPFieldParametersSet(vec![HTTPFieldParameters::Key("sig1".into())]);
        IndexMap::from([
            (CoveredComponent::Derived(DerivedComponent::Authority { req: false }), "mcp.example".into()),
            (CoveredComponent::HTTP(HTTPField { name: "signature-agent".into(), parameters: key }), format!("\"{AGENT}\"")),
        ])
    }
    fn register_header_contents(&mut self, input: String, signature: String) {
        self.0.insert("signature-agent", format!("sig1=\"{AGENT}\"").parse().unwrap());
        self.0.insert("signature-input", format!("sig1={input}").parse().unwrap());
        self.0.insert("signature", format!("sig1={signature}").parse().unwrap());
    }
}

/// The agent's site, where it publishes its key.
struct AgentSite;

impl Fetch for AgentSite {
    fn get<'a>(&'a self, url: &'a str, _max: usize) -> BoxFuture<'a, Result<Document, String>> {
        assert_eq!(url, "https://agent.example/.well-known/http-message-signatures-directory");
        Box::pin(async {
            Ok(Document {
                content_type: "application/http-message-signatures-directory+json".into(),
                body: format!(r#"{{"keys":[{{"kty":"OKP","crv":"Ed25519","x":"{PUBLIC}"}}]}}"#).into(),
            })
        })
    }
}

fn request<'a>(headers: &'a HeaderMap, public_url: &'a str) -> Request<'a> {
    Request { headers, body: b"{}", method: "POST", path: "/mcp", query: None, public_url }
}

#[tokio::test]
async fn what_cloudflares_crate_signs_is_recognised() {
    use base64::Engine;
    let secret = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(SECRET).unwrap();
    let keyid = Thumbprintable::OKP { crv: "Ed25519".into(), x: PUBLIC.into() }.b64_thumbprint();
    let mut out = Outgoing::default();
    MessageSigner { keyid, nonce: "a-nonce".into(), tag: "web-bot-auth".into() }
        .generate_signature_headers_content(&mut out, std::time::Duration::from_secs(60), Algorithm::Ed25519, &secret)
        .unwrap();

    let v = Verifier::new(AgentSite);
    assert!(matches!(v.check(&request(&out.0, "https://other.example"), || true).await, Identity::Invalid(_)), "signed for another server");
    assert_eq!(v.check(&request(&out.0, SITE), || true).await, Identity::Verified { agent: AGENT.into() });
    assert!(matches!(v.check(&request(&out.0, SITE), || true).await, Identity::Invalid(_)), "a copy of the same request");
    assert_eq!(v.check(&request(&HeaderMap::new(), SITE), || panic!("nothing to look up")).await, Identity::None);
}
