# ============================================================
# WARNING: This file is INTENTIONALLY VULNERABLE.
# Part of the local-ai-security-scanner sample repo.
# DO NOT use any of this code in production.
# ============================================================

# ── Database ───────────────────────────────────────────────────────────────────

# VULNERABILITY 1: All database credentials hardcoded in source code.
# Anyone who can read this file (or git history) has full DB access.
DATABASE = {
    "ENGINE":   "django.db.backends.postgresql",
    "HOST":     "prod-db.internal.company.com",
    "PORT":     5432,
    "NAME":     "production_db",
    "USER":     "db_admin",
    "PASSWORD": "DEMO_DB_PASSWORD_PLACEHOLDER",    # NEVER commit passwords
}

# ── Secret keys ───────────────────────────────────────────────────────────────

# VULNERABILITY 2: Hardcoded Django secret key — cookie signing, CSRF tokens,
# and password-reset links all depend on this key staying secret.
SECRET_KEY = "DEMO_SECRET_KEY_PLACEHOLDER"

# VULNERABILITY 3: Hardcoded third-party service credentials.
SENDGRID_API_KEY   = "DEMO_SENDGRID_KEY_PLACEHOLDER"
TWILIO_ACCOUNT_SID = "DEMO_TWILIO_SID_PLACEHOLDER"
TWILIO_AUTH_TOKEN  = "DEMO_TWILIO_TOKEN_PLACEHOLDER"
STRIPE_SECRET_KEY  = "DEMO_STRIPE_KEY_PLACEHOLDER"
GITHUB_OAUTH_SECRET = "DEMO_GITHUB_SECRET_PLACEHOLDER"

# VULNERABILITY 4: Hardcoded encryption key — symmetric encryption is only as
# safe as the key. Committing it to source defeats the purpose of encryption.
ENCRYPTION_KEY = b"DEMO_ENCRYPTION_KEY_PLACEHOLDER"   # still hardcoded and insecure

# ── Security misconfigurations ────────────────────────────────────────────────

# VULNERABILITY 5: Debug mode enabled — Django will display full stack traces
# (including local variables and settings values) to anyone who triggers an error.
DEBUG = True

# VULNERABILITY 6: Wildcard ALLOWED_HOSTS — disables Django's host header
# injection protection entirely.
ALLOWED_HOSTS = ["*"]

# VULNERABILITY 7: CSRF middleware removed from the stack — all state-changing
# POST endpoints lose CSRF protection across the entire application.
MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    # "django.middleware.csrf.CsrfViewMiddleware",   # ← commented out! BAD
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.contrib.auth.middleware.AuthenticationMiddleware",
]

# VULNERABILITY 8: Weak password validation — minimum length of 4 and no
# complexity requirements means users can set trivially guessable passwords.
AUTH_PASSWORD_VALIDATORS = [
    {"NAME": "django.contrib.auth.password_validation.MinimumLengthValidator",
     "OPTIONS": {"min_length": 4}},    # way too short
]

# VULNERABILITY 9: Session cookie settings expose sessions to XSS and
# network-level interception.
SESSION_COOKIE_HTTPONLY = False   # allows JS to read the session cookie (XSS theft)
SESSION_COOKIE_SECURE   = False   # sends the session cookie over plain HTTP
CSRF_COOKIE_SECURE      = False   # sends the CSRF cookie over plain HTTP
SESSION_COOKIE_AGE      = 60 * 60 * 24 * 365   # 1 year — sessions never expire

# VULNERABILITY 10: CORS configured to allow any origin — any website can make
# credentialed requests to this API.
CORS_ALLOW_ALL_ORIGINS  = True
CORS_ALLOW_CREDENTIALS  = True   # combined with above this is particularly dangerous

# VULNERABILITY 11: Verbose logging writes sensitive request data (including
# POST bodies that may contain passwords) to an unencrypted log file.
LOGGING = {
    "version": 1,
    "handlers": {
        "file": {
            "class":    "logging.FileHandler",
            "filename": "/var/log/app/debug.log",
            "level":    "DEBUG",
        }
    },
    "loggers": {
        "django.request": {
            "handlers": ["file"],
            "level":    "DEBUG",   # logs every request including POST data
            "propagate": True,
        }
    },
}

# VULNERABILITY 12: Insecure file upload directory accessible over the web —
# an attacker who uploads a PHP/Python shell can execute it via the browser.
MEDIA_ROOT = "/var/www/html/uploads/"     # web-accessible directory
MEDIA_URL  = "/uploads/"
ALLOWED_UPLOAD_EXTENSIONS = []           # no whitelist — all file types accepted

# VULNERABILITY 13: Disabling SSL certificate verification for outbound HTTP
# calls makes the application vulnerable to man-in-the-middle attacks.
REQUESTS_VERIFY_SSL = False              # passed to requests.get(..., verify=False)

# ── Admin ─────────────────────────────────────────────────────────────────────

# VULNERABILITY 14: Default/predictable admin credentials hardcoded — if the
# bootstrap script runs in production these become the real admin password.
DEFAULT_ADMIN_USERNAME = "admin"
DEFAULT_ADMIN_PASSWORD = "admin123"      # trivially guessable
DEFAULT_ADMIN_EMAIL    = "admin@company.com"
