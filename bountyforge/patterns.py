#!/usr/bin/env python3
"""
BountyForge v2.0 - Secret Detection Patterns
Comprehensive regex patterns for 80+ secret types with severity classification.
"""

import re

# ─── SECRET PATTERNS (80+ types) ─────────────────────────────
SECRET_PATTERNS = {
    # ════════ Cloud Providers ════════
    "AWS Access Key":           re.compile(r'(?:AKIA|ASIA|AROA|AIDA)[0-9A-Z]{16}'),
    "AWS Secret Key":           re.compile(r'(?i)aws.{0,20}secret.{0,20}[=:]\s*["\']?([A-Za-z0-9/+=]{40})["\']?'),
    "AWS MWS Key":              re.compile(r'amzn\.mws\.[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}'),
    "AWS Cognito Pool":         re.compile(r'(?i)(?:us|eu|ap|sa|ca|me|af)-(?:east|west|north|south|central|southeast|northeast)-\d:[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}'),
    "Azure Storage Key":        re.compile(r'DefaultEndpointsProtocol=https;AccountName=[^;]+;AccountKey=[A-Za-z0-9+/=]{88}'),
    "Azure Client Secret":      re.compile(r'(?i)azure.{0,20}(?:client.?secret|secret)\s*[=:]\s*["\']?([A-Za-z0-9~._\-]{34,})["\']?'),
    "Azure SAS Token":          re.compile(r'(?i)[?&](?:sv|sig|se|sp|srt|ss)=[^&\s"\']+(?:&(?:sv|sig|se|sp|srt|ss)=[^&\s"\']+){2,}'),
    "Azure Connection String":  re.compile(r'(?i)(?:AccountKey|SharedAccessKey)=[A-Za-z0-9+/=]{30,}'),
    "GCP API Key":              re.compile(r'AIza[0-9A-Za-z\-_]{35}'),
    "GCP OAuth Client":         re.compile(r'[0-9]+-[0-9A-Za-z_]{32}\.apps\.googleusercontent\.com'),
    "GCP Service Account":      re.compile(r'(?i)"type"\s*:\s*"service_account"'),
    "Firebase URL":             re.compile(r'https://[a-z0-9-]+\.firebaseio\.com'),
    "Firebase Key":             re.compile(r'(?i)firebase[_\-\s]?key[\s]*[:=][\s]*["\']?([A-Za-z0-9_\-]{20,})["\']?'),
    "Firebase Config":          re.compile(r'(?i)(?:apiKey|authDomain|databaseURL|storageBucket|messagingSenderId|appId)\s*:\s*["\'][^"\']{10,}["\']'),
    "DigitalOcean Token":       re.compile(r'(?i)(?:do|digitalocean).{0,20}(?:token|key|pat)\s*[=:]\s*["\']?([a-f0-9]{64})["\']?'),
    "DigitalOcean Spaces":      re.compile(r'(?i)(?:spaces|do).{0,20}(?:key|secret)\s*[=:]\s*["\']?([A-Za-z0-9]{20,})["\']?'),
    "Linode Token":             re.compile(r'(?i)linode.{0,20}(?:token|key)\s*[=:]\s*["\']?([a-f0-9]{64})["\']?'),
    "Vultr API Key":            re.compile(r'(?i)vultr.{0,20}(?:key|token)\s*[=:]\s*["\']?([A-Z0-9]{36})["\']?'),

    # ════════ Payment / Financial ════════
    "Stripe Live SK":           re.compile(r'sk_live_[0-9a-zA-Z]{24,}'),
    "Stripe Test SK":           re.compile(r'sk_test_[0-9a-zA-Z]{24,}'),
    "Stripe Live PK":           re.compile(r'pk_live_[0-9a-zA-Z]{24,}'),
    "Stripe Test PK":           re.compile(r'pk_test_[0-9a-zA-Z]{24,}'),
    "Stripe Webhook":           re.compile(r'whsec_[0-9a-zA-Z]{32,}'),
    "PayPal/Braintree":         re.compile(r'access_token\$production\$[0-9a-z]{16}\$[0-9a-f]{32}'),
    "Square OAuth":             re.compile(r'sq0[a-z]{3}-[0-9A-Za-z\-_]{22,43}'),
    "Razorpay Key":             re.compile(r'rzp_(?:live|test)_[0-9a-zA-Z]{14,}'),

    # ════════ Messaging / Communication ════════
    "Twilio SID":               re.compile(r'AC[a-z0-9]{32}'),
    "Twilio Auth Token":        re.compile(r'(?i)twilio.{0,20}["\']([a-f0-9]{32})["\']'),
    "Slack Token":              re.compile(r'xox[baprs]-[0-9A-Za-z\-]{10,48}'),
    "Slack Webhook":            re.compile(r'https://hooks\.slack\.com/services/T[a-zA-Z0-9_]+/B[a-zA-Z0-9_]+/[a-zA-Z0-9_]+'),
    "Discord Token":            re.compile(r'(?i)(?:discord|bot).{0,20}token\s*[=:]\s*["\']?([A-Za-z0-9._\-]{50,})["\']?'),
    "Discord Webhook":          re.compile(r'https://(?:canary\.|ptb\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_\-]+'),
    "Telegram Bot Token":       re.compile(r'\d{8,10}:[A-Za-z0-9_-]{35}'),
    "Telegram API ID":          re.compile(r'(?i)(?:telegram|tg).{0,20}(?:api.?id|app.?id)\s*[=:]\s*["\']?(\d{5,10})["\']?'),

    # ════════ Version Control / CI-CD ════════
    "GitHub PAT":               re.compile(r'ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{82}'),
    "GitHub OAuth":             re.compile(r'gho_[A-Za-z0-9]{36}'),
    "GitHub App Token":         re.compile(r'(?:ghu|ghs)_[A-Za-z0-9]{36}'),
    "GitLab PAT":               re.compile(r'glpat-[A-Za-z0-9\-_]{20}'),
    "GitLab Runner Token":      re.compile(r'GR1348941[A-Za-z0-9_\-]{20}'),
    "Bitbucket App Password":   re.compile(r'(?i)bitbucket.{0,20}(?:password|token|key)\s*[=:]\s*["\']?([A-Za-z0-9]{16,})["\']?'),
    "CircleCI Token":           re.compile(r'(?i)circle.?ci.{0,20}token\s*[=:]\s*["\']?([a-f0-9]{40})["\']?'),
    "Travis CI Token":          re.compile(r'(?i)travis.{0,20}token\s*[=:]\s*["\']?([A-Za-z0-9]{20,})["\']?'),
    "Jenkins Token":            re.compile(r'(?i)jenkins.{0,20}(?:token|key|secret)\s*[=:]\s*["\']?([A-Za-z0-9]{30,})["\']?'),

    # ════════ Email / Marketing ════════
    "SendGrid Key":             re.compile(r'SG\.[A-Za-z0-9\-_]{22}\.[A-Za-z0-9\-_]{43}'),
    "Mailchimp Key":            re.compile(r'[a-f0-9]{32}-us[0-9]{1,2}'),
    "Mailgun Key":              re.compile(r'key-[0-9a-zA-Z]{32}'),
    "Postmark Token":           re.compile(r'(?i)postmark.{0,20}token\s*[=:]\s*["\']?([a-f0-9-]{36})["\']?'),

    # ════════ Auth Tokens ════════
    "JWT Token":                re.compile(r'eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}'),
    "Bearer Token":             re.compile(r'(?i)bearer\s+[a-zA-Z0-9\-_=]+\.[a-zA-Z0-9\-_=]+\.?[a-zA-Z0-9\-_=]*'),
    "Basic Auth (Base64)":      re.compile(r'(?i)basic\s+[a-zA-Z0-9+/]{20,}={0,2}'),
    "OAuth2 Client Secret":     re.compile(r'(?i)(?:client.?secret|consumer.?secret)\s*[=:]\s*["\']?([A-Za-z0-9_\-]{20,})["\']?'),
    "NPM Token":                re.compile(r'npm_[A-Za-z0-9]{36}'),
    "PyPI Token":               re.compile(r'pypi-[A-Za-z0-9_\-]{100,}'),

    # ════════ Infrastructure ════════
    "Heroku API Key":           re.compile(r'(?i)heroku.{0,30}[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}'),
    "Shopify Token":            re.compile(r'shpss_[a-fA-F0-9]{32}|shpat_[a-fA-F0-9]{32}|shpca_[a-fA-F0-9]{32}'),
    "Cloudinary URL":           re.compile(r'cloudinary://[0-9]{15}:[A-Za-z0-9_\-]+@[a-z]+'),
    "Algolia API Key":          re.compile(r'(?i)algolia.{0,20}(?:key|secret)\s*[=:]\s*["\']?([a-f0-9]{32})["\']?'),
    "Sentry DSN":               re.compile(r'https://[a-f0-9]{32}@(?:o\d+\.)?(?:sentry\.io|[^/]+)/\d+'),
    "Datadog API Key":          re.compile(r'(?i)(?:datadog|dd).{0,20}(?:api.?key|app.?key)\s*[=:]\s*["\']?([a-f0-9]{32})["\']?'),
    "New Relic Key":            re.compile(r'(?i)new.?relic.{0,20}(?:key|license)\s*[=:]\s*["\']?([A-Za-z0-9]{40})["\']?'),
    "Supabase Key":             re.compile(r'(?i)(?:supabase|anon).{0,20}key\s*[=:]\s*["\']?(eyJ[A-Za-z0-9_\-]{100,})["\']?'),

    # ════════ CDN / Storage ════════
    "S3 Bucket URL":            re.compile(r'(?i)(?:s3://|https?://[a-z0-9.\-]+\.s3[.\-](?:[a-z0-9\-]+\.)?amazonaws\.com)[^\s\'"<>]*'),
    "GCS Bucket URL":           re.compile(r'(?i)(?:gs://|https?://storage\.googleapis\.com/)[a-z0-9\-._]+'),
    "Azure Blob URL":           re.compile(r'https?://[a-z0-9]+\.blob\.core\.windows\.net/[^\s\'"<>]+'),

    # ════════ Cryptographic Material ════════
    "Private RSA Key":          re.compile(r'-----BEGIN (?:RSA |EC )?PRIVATE KEY-----'),
    "Private DSA Key":          re.compile(r'-----BEGIN DSA PRIVATE KEY-----'),
    "PGP Private Key":          re.compile(r'-----BEGIN PGP PRIVATE KEY BLOCK-----'),
    "SSH Private Key":          re.compile(r'-----BEGIN OPENSSH PRIVATE KEY-----'),
    "PKCS8 Private Key":        re.compile(r'-----BEGIN ENCRYPTED PRIVATE KEY-----'),

    # ════════ Database ════════
    "Database URL":             re.compile(r'(?i)(?:mysql|postgresql|postgres|mongodb|mongodb\+srv|redis|rediss|mssql|sqlite)://[^\s\'"<>]+'),
    "Database Password":        re.compile(r'(?i)(?:db|database|mysql|pg|postgres|mongo|redis).{0,20}(?:password|passwd|pwd|pass)\s*[=:]\s*["\']([^"\']{4,})["\']'),

    # ════════ Hardcoded Credentials ════════
    "Hardcoded Password":       re.compile(r'(?i)(?:password|passwd|pwd|pass)\s*[=:]\s*["\']([^"\']{4,})["\']'),
    "Hardcoded Secret":         re.compile(r'(?i)(?:secret|secret_key|secretkey)\s*[=:]\s*["\']([^"\']{6,})["\']'),
    "Hardcoded API Key":        re.compile(r'(?i)(?:api[_\-]?key|apikey|api[_\-]?secret)\s*[=:]\s*["\']([^"\']{8,})["\']'),
    "Hardcoded Token":          re.compile(r'(?i)(?:token|auth[_\-]?token|access[_\-]?token)\s*[=:]\s*["\']([^"\']{8,})["\']'),
    "Hardcoded Encryption Key": re.compile(r'(?i)(?:encrypt(?:ion)?[_\-]?key|aes[_\-]?key|cipher[_\-]?key)\s*[=:]\s*["\']([^"\']{8,})["\']'),
    "Generic Auth Header":      re.compile(r'(?i)(?:Authorization|X-Api-Key|X-Auth-Token|X-Access-Token)\s*[=:]\s*["\']([^"\']{8,})["\']'),

    # ════════ Network / Infrastructure Info ════════
    "Internal IP (RFC1918)":    re.compile(r'(?:10\.|172\.(?:1[6-9]|2[0-9]|3[01])\.|192\.168\.)[0-9]{1,3}\.[0-9]{1,3}'),
    "Localhost Reference":      re.compile(r'(?i)(?:localhost|127\.0\.0\.1)(?::[0-9]{2,5})?(?:/[^\s\'"<>]*)?'),
    "Debug Mode Enabled":       re.compile(r'(?i)(?:debug|DEBUG)\s*[=:]\s*(?:true|1|yes|on|enable)'),

    # ════════ Development Leaks ════════
    "TODO/FIXME Secret":        re.compile(r'(?i)\b(?:TODO|FIXME|HACK|XXX|BUG)\b[^\n]{0,240}\b(?:password|secret|key|token|auth)\b'),
    "Console Log Creds":        re.compile(r'console\.(?:log|warn|error|debug)\s*\([^)]*(?:password|secret|token|key|auth)[^)]*\)'),
    "Source Map Reference":     re.compile(r'//[#@]\s*sourceMappingURL\s*=\s*(\S+\.map)'),
    "Webpack Chunk Map":        re.compile(r'(?i)(?:webpackChunkName|chunkFilename)\s*:\s*["\']([^"\']+)["\']'),
    "Environment Variable":     re.compile(r'(?i)process\.env\.([A-Z_]{3,40})'),
    "Config Object":            re.compile(r'(?i)(?:config|settings|options)\s*[=:]\s*\{[^}]*(?:key|secret|token|password|auth)[^}]*\}'),
}

# ─── SEVERITY CLASSIFICATION ─────────────────────────────────
SEVERITY = {
    "CRITICAL": [
        "AWS Access Key", "AWS Secret Key", "AWS MWS Key",
        "Azure Storage Key", "Azure Connection String",
        "Private RSA Key", "Private DSA Key", "PGP Private Key",
        "SSH Private Key", "PKCS8 Private Key",
        "Stripe Live SK", "Stripe Live PK", "Stripe Webhook",
        "Database URL", "Database Password",
        "GCP Service Account",
    ],
    "HIGH": [
        "GCP API Key", "Firebase Key", "Firebase Config",
        "GitHub PAT", "GitHub OAuth", "GitHub App Token",
        "GitLab PAT", "GitLab Runner Token",
        "Slack Token", "Slack Webhook",
        "Discord Token", "Discord Webhook",
        "Telegram Bot Token",
        "SendGrid Key", "Mailgun Key",
        "JWT Token", "Bearer Token",
        "Hardcoded Password", "Hardcoded Secret",
        "PayPal/Braintree", "Shopify Token",
        "Sentry DSN", "Supabase Key",
        "OAuth2 Client Secret",
        "DigitalOcean Token", "Linode Token",
        "Razorpay Key",
    ],
    "MEDIUM": [
        "Hardcoded API Key", "Hardcoded Token", "Hardcoded Encryption Key",
        "Generic Auth Header",
        "Twilio SID", "Twilio Auth Token",
        "Mailchimp Key", "Postmark Token",
        "NPM Token", "PyPI Token",
        "Stripe Test SK", "Stripe Test PK",
        "Square OAuth", "Cloudinary URL",
        "Firebase URL", "S3 Bucket URL", "GCS Bucket URL", "Azure Blob URL",
        "Azure Client Secret", "Azure SAS Token",
        "AWS Cognito Pool",
        "Algolia API Key", "Datadog API Key", "New Relic Key",
        "Bitbucket App Password",
        "CircleCI Token", "Travis CI Token", "Jenkins Token",
        "DigitalOcean Spaces", "Vultr API Key",
        "Telegram API ID",
        "Source Map Reference", "Webpack Chunk Map",
    ],
    "LOW": [
        "GCP OAuth Client", "Basic Auth (Base64)",
        "Heroku API Key",
        "Internal IP (RFC1918)", "Localhost Reference",
        "Debug Mode Enabled",
        "TODO/FIXME Secret", "Console Log Creds",
        "Environment Variable", "Config Object",
    ],
}

def get_severity(pattern_name):
    """Get severity level for a pattern name."""
    for sev, names in SEVERITY.items():
        if pattern_name in names:
            return sev
    return "LOW"

# ─── ENDPOINT PATTERNS ───────────────────────────────────────
ENDPOINT_PATTERNS = [
    # API paths in strings
    re.compile(r'''["'`](/(?:api|v\d+|rest|graphql|service|services|webapi|ajax|data|auth|oauth|user|account|admin|internal|backend|webhook|callback|rpc|ws|wss|socket|sse|stream)[^\s"'`<>{}|\\^[\]`]{0,200})["'`]'''),
    # Full URLs in strings
    re.compile(r'''["'`](https?://[a-zA-Z0-9._\-]+(?:/[^\s"'`<>{}|\\^[\]`]*)?)\b["'`]'''),
    # Fetch / Axios / AJAX calls
    re.compile(r'''(?:fetch|axios\.(?:get|post|put|delete|patch|head|options|request)|\.ajax|XMLHttpRequest|\.open|http\.(?:get|post|put|delete))\s*\(\s*["'`]([^"'`\n]{5,200})["'`]'''),
    # URL assignments
    re.compile(r'''(?:url|endpoint|baseUrl|base_url|apiUrl|api_url|path|route|href|action|redirect|location|src|dest)\s*[=:]\s*["'`]([^"'`\n]{5,200})["'`]'''),
    # Template literal URLs
    re.compile(r'''`((?:https?://|\$\{|/api/|/v\d+/)[^`\n]{5,200})`'''),
    # GraphQL endpoints
    re.compile(r'''(?:query|mutation|subscription)\s+\w+\s*(?:\([^)]*\))?\s*\{'''),
    # WebSocket URLs
    re.compile(r'''["'`](wss?://[^\s"'`<>]+)["'`]'''),
]

INTERESTING_PARAMS = re.compile(
    r'(?i)(?:id|user|admin|token|key|secret|pass|auth|file|path|url|redirect|'
    r'callback|next|return|src|dest|debug|test|env|config|lang|page|query|'
    r'search|filter|sort|order|limit|offset|cursor|action|cmd|exec|eval|'
    r'template|render|include|import|require|load|open|read|write|delete|'
    r'upload|download|email|phone|ssn|credit|card|account|role|permission|'
    r'target|host|port|proxy|domain|ip|origin|referer)\s*[=:]\s*["\']?([^"\'&\s]{1,100})["\']?'
)
