"""Shared wordlists and scan limits for web scanner."""

COMMON_SUBDOMAINS = [
    "www", "mail", "ftp", "webmail", "smtp", "admin", "api", "dev", "staging",
    "test", "beta", "app", "portal", "vpn", "cdn", "static", "assets", "blog",
    "shop", "m", "mobile", "support", "docs", "git", "panel", "dashboard",
    "login", "auth", "internal", "intranet", "extranet", "backup", "db",
    "jenkins", "ci", "cd", "status", "monitor", "demo", "sandbox", "qa", "uat",
    "prod", "production", "media", "upload", "files", "secure", "mx",
    "autodiscover", "webdisk", "ns1", "ns2", "dns", "cloud", "storage", "s3",
    "elastic", "kibana", "grafana", "prometheus", "gitlab", "svn", "repo",
    "registry", "docker", "k8s", "kubernetes", "preview", "legacy", "old",
    "archive", "ws", "socket", "gateway", "proxy", "lb", "load", "cms",
    "wordpress", "wp", "billing", "pay", "payment", "crm", "erp", "hr",
    "finance", "account", "accounts", "my", "user", "users", "member",
    "community", "forum", "chat", "meet", "video", "stream", "cdn1", "cdn2",
    "origin", "edge", "img", "images", "js", "css", "assets2", "static1",
    "mobile-api", "api2", "api-dev", "api-staging", "rest", "graphql",
    "hooks", "webhook", "hooks", "notify", "alerts", "log", "logs", "trace",
]

COMMON_API_PATHS = [
    "/api", "/api/v1", "/api/v2", "/api/v3", "/api/v4", "/v1", "/v2", "/v3",
    "/graphql", "/graphiql", "/swagger", "/swagger.json", "/swagger-ui",
    "/swagger-ui.html", "/openapi.json", "/openapi.yaml", "/openapi/v1",
    "/docs", "/redoc", "/health", "/healthz", "/ready", "/readyz", "/live",
    "/status", "/metrics", "/actuator", "/actuator/health", "/actuator/info",
    "/.well-known/openapi.json", "/rest", "/services", "/ws", "/websocket",
    "/rpc", "/json", "/xml", "/feed", "/api/docs", "/api/swagger", "/api/health",
    "/api/status", "/api/users", "/api/auth", "/api/login", "/api/config",
    "/api/admin", "/api/internal", "/api/public", "/api/private", "/v1/users",
    "/v1/auth", "/v2/users", "/admin/api", "/internal/api", "/public/api",
    "/api/graphql", "/query", "/mutation", "/api/v1/users", "/api/v1/auth",
    "/api/v2/users", "/api/v2/auth", "/api/v1/health", "/api/v2/health",
    "/api/v3/health", "/hub", "/signalr", "/socket.io", "/api/socket",
    "/api/webhook", "/webhooks", "/oauth", "/oauth2", "/.well-known/security.txt",
    "/security.txt", "/api/schema", "/schema", "/api/openapi", "/api/spec",
]

SENSITIVE_PATHS = [
    "/.env", "/.env.local", "/.env.production", "/.env.development", "/.env.staging",
    "/config.json", "/config.js", "/settings.json", "/app.config", "/web.config",
    "/database.yml", "/secrets.json", "/credentials.json", "/api/config",
    "/backup.sql", "/dump.sql", "/aws-config.js", "/firebase-config.js",
    "/application.properties", "/application.yml", "/docker-compose.yml",
    "/.aws/credentials", "/config.php", "/config.xml", "/local.settings.json",
    "/appsettings.json", "/appsettings.Development.json", "/.git/config",
    "/wp-config.php", "/config/database.yml", "/server.env", "/.env.backup",
]

SCAN_EXTENSIONS = {
    ".js", ".json", ".env", ".yml", ".yaml", ".xml", ".properties",
    ".config", ".php", ".bak", ".old", ".txt", ".ts", ".jsx", ".tsx",
}

PRIORITY_SUBDOMAIN_KEYWORDS = ("api.", "dev.", "staging.", "test.", "beta.", "admin.", "app.")

OPENAPI_PATHS = ["/openapi.json", "/swagger.json", "/api/openapi.json", "/api/swagger.json", "/v1/openapi.json", "/docs/openapi.json"]
