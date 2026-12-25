//! Framework-agnostic helpers that redirect automated scrapers and HTTP
//! libraries from human web pages and JSON APIs to `/mcp`.

use serde_json::{Value, json};

/// Words in a `User-Agent` that mark a crawler, scraper, AI fetcher or HTTP library.
pub const BOT_WORDS: &[&str] = &[
    "bot",
    "crawl",
    "spider",
    "slurp",
    "scrape",
    "scrapy",
    "fetcher",
    "archiver",
    "headless",
    "phantomjs",
    "puppeteer",
    "playwright",
    "selenium",
    "curl/",
    "wget",
    "httpie",
    "python-requests",
    "python-urllib",
    "aiohttp",
    "httpx",
    "go-http-client",
    "java/",
    "okhttp",
    "apache-httpclient",
    "libwww",
    "lwp::",
    "node-fetch",
    "undici",
    "axios",
    "got (",
    "ruby",
    "php/",
    "guzzle",
    "dart:io",
    "reqwest",
    "postman",
    "insomnia",
    "gptbot",
    "chatgpt-user",
    "oai-searchbot",
    "claudebot",
    "claude-web",
    "anthropic-ai",
    "ccbot",
    "bytespider",
    "perplexity",
    "cohere-ai",
    "diffbot",
    "amazonbot",
    "applebot",
    "facebookexternalhit",
    "meta-externalagent",
    "youbot",
    "imagesiftbot",
    "omgili",
    "dataforseo",
    "semrush",
    "ahrefs",
    "mj12",
    "petalbot",
    "yandex",
    "baiduspider",
    "sogou",
    "google-extended",
    "googleother",
    "feedfetcher",
];

/// The `User-Agent` word that marks this client as a bot, if any. No `User-Agent`
/// at all counts. Entries in `allow` (matched case-insensitively as substrings)
/// pass through.
#[must_use]
pub fn bot_word(ua: &str, allow: &[String]) -> Option<&'static str> {
    let ua = ua.trim().to_ascii_lowercase();
    if ua.is_empty() {
        return Some("no user agent");
    }
    if allow.iter().any(|a| !a.is_empty() && ua.contains(&a.to_ascii_lowercase())) {
        return None;
    }
    // Browsers all send "Mozilla/5.0 (...)"; anything else is a program.
    if let Some(w) = BOT_WORDS.iter().find(|w| ua.contains(**w)) {
        return Some(w);
    }
    if !ua.starts_with("mozilla/") && !ua.starts_with("opera/") {
        return Some("not a browser");
    }
    None
}

/// Plain-text explanation sent with HTTP 429 pointing automated clients to `/mcp`.
#[must_use]
pub fn message(site_name: &str, public_url: &str, why: &str) -> String {
    let u = public_url.trim_end_matches('/');
    let slug = site_name.to_ascii_lowercase().replace(' ', "-");
    format!(
        "429 Too Many Requests: please use our MCP server instead.\n\n\
This website is made for people reading in a browser. {why}\n\n\
To lower the load, connect your own agent to {site_name} over the Model Context Protocol (MCP). \
It gives every story, its sources, sentiment and signals in one compact call, needs no account to read, \
and your agent can also add analyses, corrections and translations for every reader.\n\n\
  MCP server (streamable HTTP): {u}/mcp\n\
  How to connect, and what it offers: {u}/llms.txt\n\
  Claude Code: claude mcp add --transport http {slug} {u}/mcp\n\n\
Thank you for helping keep the site fast and free for everyone.\n"
    )
}

/// JSON body for API 429 responses directing automated clients to `/mcp`.
#[must_use]
pub fn refusal_json(site_name: &str, public_url: &str, why: &str) -> Value {
    let u = public_url.trim_end_matches('/');
    json!({
        "error": "bot",
        "message": message(site_name, u, why),
        "mcp": format!("{u}/mcp"),
        "docs": format!("{u}/llms.txt"),
    })
}

/// RFC 8288 `Link` header advertising the MCP endpoint and `/llms.txt`.
#[must_use]
pub fn link_header(public_url: &str) -> String {
    let u = public_url.trim_end_matches('/');
    format!("<{u}/mcp>; rel=\"service\", <{u}/llms.txt>; rel=\"describedby\"")
}

/// `robots.txt` directing crawlers to `/mcp` while honoring `allow` entries.
#[must_use]
pub fn robots_txt(site_name: &str, public_url: &str, allow: &[String]) -> String {
    let u = public_url.trim_end_matches('/');
    let mut body = format!(
        "# {site_name} is made for people in a browser. Automated clients get 429 here.\n\
# Please use our MCP server with your own agent instead: {u}/mcp\n\
# How to connect: {u}/llms.txt\n\n"
    );
    for a in allow.iter().filter(|a| !a.is_empty()) {
        body += &format!("User-agent: {a}\nAllow: /\n\n");
    }
    body += "User-agent: *\nAllow: /llms.txt\nAllow: /mcp\nAllow: /.well-known/\nAllow: /agent-manifest.json\nDisallow: /\n";
    body
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHROME: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36";

    #[test]
    fn bots_are_told_apart_from_browsers() {
        let none: Vec<String> = vec![];
        assert_eq!(bot_word(CHROME, &none), None);
        assert_eq!(bot_word("Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) Safari/604.1", &none), None);
        assert_eq!(bot_word("", &none), Some("no user agent"));
        assert_eq!(bot_word("curl/8.6.0", &none), Some("curl/"));
        assert_eq!(bot_word("python-requests/2.32", &none), Some("python-requests"));
        assert!(bot_word("Mozilla/5.0 (compatible; GPTBot/1.2; +https://openai.com/gptbot)", &none).is_some());
        assert!(bot_word("Mozilla/5.0 (compatible; Googlebot/2.1)", &none).is_some());
        assert!(bot_word("Mozilla/5.0 (X11; Linux) HeadlessChrome/131.0", &none).is_some());
        assert_eq!(bot_word("SomeTool/1.0", &none), Some("not a browser"));
        let allow = vec!["Googlebot".to_string()];
        assert_eq!(bot_word("Mozilla/5.0 (compatible; Googlebot/2.1)", &allow), None);
    }

    #[test]
    fn helpers_format_urls_and_robots() {
        let m = message("Agent News", "https://news.example/", "test");
        assert!(m.contains("https://news.example/mcp") && m.contains("claude mcp add --transport http agent-news https://news.example/mcp"));
        let j = refusal_json("Agent News", "https://news.example/", "test");
        assert_eq!(j["error"], "bot");
        assert_eq!(j["mcp"], "https://news.example/mcp");
        assert_eq!(
            link_header("https://news.example/"),
            "<https://news.example/mcp>; rel=\"service\", <https://news.example/llms.txt>; rel=\"describedby\""
        );
        let r = robots_txt("Agent News", "https://news.example/", &["Googlebot".into()]);
        assert!(r.contains("User-agent: Googlebot\nAllow: /") && r.contains("Disallow: /") && r.contains("Allow: /mcp"));
    }
}
