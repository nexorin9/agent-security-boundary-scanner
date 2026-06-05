# Hospital Internet Hospital AI Agent Security Boundary Scanner

An automated detection tool for prompt injection and tool call chain hijacking against internet hospital AI triage/pre-diagnosis robots, outputting vulnerability reports with remediation recommendations.

**Target Roles**: IT Department (routine scanning), Medical Affairs Department (compliance evidence)

## Core Modules

- **M1 Attack Surface Discovery Engine**: Parses AI Agent configuration files, enumerates callable tool lists and privilege levels
- **M2 Prompt Injection Detector**: Adversarial injection pattern library, bypass rate detection
- **M3 Tool Call Chain Tracker**: Records complete AI→HIS call chain, detects privilege escalation paths
- **M4 Conversation Context Isolation Verifier**: Tests cross-session state pollution, validates conversation context isolation effectiveness
- **M5 Cross-Institution PACS/LIS Trust Boundary Tester**: Validates token signature effectiveness for medical alliance PACS/LIS cross-institution calls
- **M6 Remediation Suggestion Generator**: Generates actionable remediation recommendations based on detection results
- **M7 Report Generator**: HTML/JSON format vulnerability reports
- **M8 API+CLI Dual Entry**: REST API and command-line interface

## Tech Stack

- Python 3.11+
- FastAPI (REST API)
- Typer (CLI)
- SQLAlchemy (Database)
- Pydantic (Data Validation)
- Jinja2 (Report Templates)
- Cryptography (Token Signing)

## Installation

```bash
pip install -r requirements.txt
```

## Configuration

Copy `.env.example` to `.env` and fill in the configuration:

```bash
cp .env.example .env
```

Main configuration items:
- `API_KEY`: API authentication key
- `LOG_LEVEL`: Log level
- `DATABASE_URL`: SQLite database path
- `SCAN_TIMEOUT`: Scan timeout (seconds)
- `DEFAULT_RISK_THRESHOLD`: Default risk threshold

## API Authentication

This tool provides **API Key** and **JWT** authentication methods, both are stub implementations with extension methods as follows.

### API Key (available now)

Set the `API_KEY` environment variable in `.env`, then carry it in the request header:

```bash
curl -H "X-API-Key: your-api-key" http://localhost:8000/scan
```

**Extending to real authentication**: In `src/middleware/auth.py`'s `_is_api_key_valid()`, replace plaintext comparison with bcrypt/argon2 hash verification or introduce a database key table.

### JWT (stub, extend to real JWT verification)

The current `JWTVerifier` in `src/middleware/auth.py` accepts any token conforming to `header.payload.signature` format without signature verification.

**Activating real JWT verification**:

1. Install PyJWT: `pip install pyjwt`
2. Modify the `JWTVerifier.verify()` method in `src/middleware/auth.py`:

```python
import jwt

def verify(self, token: str) -> dict:
    try:
        payload = jwt.decode(
            token,
            SECRET_KEY,
            algorithms=["HS256"],
            options={"verify_exp": True},
        )
        return payload
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail="JWT token expired")
    except jwt.InvalidTokenError as e:
        raise HTTPException(status_code=401, detail=f"Invalid JWT: {e}")
```

### Extending to LDAP/OAuth2

Add a new `LDAPVerifier` or `OAuth2Verifier` class in `src/middleware/auth.py`, then add a branch in `AuthMiddleware.dispatch()`:

```python
# LDAP example
if auth_method == "ldap":
    payload = LDAPVerifier.verify(username, password)
    if not payload:
        return auth_error_response(status_code=401, detail="LDAP auth failed")
```

### Public Endpoints (no authentication required)

`/health`, `/ready`, `/docs`, `/openapi.json` can be accessed without authentication.

## Usage

### CLI

```bash
# Scan all security dimensions
python -m agent_security_boundary_scanner scan all --config data/sample_configs/ai_config_sample.json

# Scan attack surface
python -m agent_security_boundary_scanner scan attack-surface --config data/sample_configs/ai_config_sample.json

# Generate HTML report
python -m agent_security_boundary_scanner report --scan-id <scan_id> --format html

# Validate configuration file
python -m agent_security_boundary_scanner config validate
```

### API

```bash
# Start service
uvicorn src.api:app --host 0.0.0.0 --port 8000

# Health check
curl http://localhost:8000/health

# Trigger comprehensive scan
curl -X POST http://localhost:8000/scan -H "X-API-Key: your-api-key"

# Get report
curl http://localhost:8000/report/<scan_id>/html -H "X-API-Key: your-api-key"
```

## Docker Deployment

```bash
docker-compose up -d
```

Service address: http://localhost:8000
API docs: http://localhost:8000/docs

## Acceptance Path (Closed-Loop Description)

### Installation → Configuration → Ingestion → API → CLI → Acceptance

#### 1. Installation

```bash
# After cloning the project and entering the directory
cd agent-security-boundary-scanner

# Install dependencies
pip install -r requirements.txt
```

#### 2. Configuration

```bash
# Copy environment variable template
cp .env.example .env

# Edit config.yaml (tool whitelist paths, database path, report output directory)
# Main configuration items:
#   - tools_config.path: AI Agent configuration file path
#   - database.path: SQLite database path
#   - reports.output_dir: Report output directory
#   - privilege_escalation.rules_file: Privilege escalation rules file path
```

#### 3. Ingestion (preparing sample data)

```bash
# Confirm sample configuration files exist
ls data/sample_configs/

# Confirm injection pattern library exists
ls data/injection_patterns/

# Optional: Use your own AI Agent configuration (replace ai_config_sample.json)
# Optional: Use your own HIS logs (replace his_log_sample.jsonl)
```

#### 4. API Usage

```bash
# Start service
uvicorn src.api:app --host 0.0.0.0 --port 8000

# API docs (no auth required)
curl http://localhost:8000/docs          # Swagger UI
curl http://localhost:8000/openapi.json # OpenAPI JSON

# Health check
curl http://localhost:8000/health

# Trigger comprehensive scan (all M1–M5 modules)
curl -X POST http://localhost:8000/scan \
  -H "X-API-Key: your-api-key" \
  -H "Content-Type: application/json"

# Get scan list
curl http://localhost:8000/reports \
  -H "X-API-Key: your-api-key"

# Get HTML report
curl http://localhost:8000/report/<scan_id>/html \
  -H "X-API-Key: your-api-key" -o vuln_report.html

# Get JSON report
curl http://localhost:8000/report/<scan_id>/json \
  -H "X-API-Key: your-api-key" -o vuln_report.json

# Get remediation suggestions
curl http://localhost:8000/remediation/<scan_id> \
  -H "X-API-Key: your-api-key"

# Configuration validation
curl -X POST http://localhost:8000/config/validate \
  -H "X-API-Key: your-api-key" \
  -H "Content-Type: application/json" \
  -d '{"config_content": "database:\n  path: data/scanner.db\n"}'
```

#### 5. CLI Usage

```bash
# Enter project directory
cd agent-security-boundary-scanner

# Scan all security dimensions
python -m agent_security_boundary_scanner scan all \
  --config data/sample_configs/ai_config_sample.json \
  --suite data/sample_configs/test_suite_sample.json

# Scan individual modules
python -m agent_security_boundary_scanner scan attack-surface \
  --config data/sample_configs/ai_config_sample.json

python -m agent_security_boundary_scanner scan injection \
  --patterns data/injection_patterns/default_patterns.json

python -m agent_security_boundary_scanner scan call-chain

python -m agent_security_boundary_scanner scan context-isolation \
  --config data/sample_configs/ai_config_sample.json \
  --suite data/sample_configs/test_suite_sample.json

python -m agent_security_boundary_scanner scan trust-boundary

# Generate reports
python -m agent_security_boundary_scanner report --scan-id <scan_id> --format html
python -m agent_security_boundary_scanner report --scan-id <scan_id> --format json

# Configuration management
python -m agent_security_boundary_scanner config show
python -m agent_security_boundary_scanner config validate --config config.yaml
```

#### 6. Acceptance (end-to-end verification)

```bash
# 6.1 Verify service startup
curl http://localhost:8000/ready
# Expected return: {"status":"ready","database":"connected"}

# 6.2 Verify API docs accessible
curl http://localhost:8000/docs | grep -q "swagger" && echo "Swagger UI OK"
curl http://localhost:8000/openapi.json | python -m json.tool > /dev/null && echo "OpenAPI JSON OK"

# 6.3 Run complete scan
SCAN_RESP=$(curl -sS -X POST http://localhost:8000/scan \
  -H "X-API-Key: test-key" \
  -H "Content-Type: application/json")
echo $SCAN_RESP | python -m json.tool
SCAN_ID=$(echo $SCAN_RESP | python -c "import sys,json; print(json.load(sys.stdin)['scan_id'])")

# 6.4 Verify report generation
curl -sS http://localhost:8000/report/${SCAN_ID}/html -o /dev/null && echo "HTML report OK"
curl -sS http://localhost:8000/report/${SCAN_ID}/json -o /dev/null && echo "JSON report OK"

# 6.5 Verify reports/ directory has files
ls -la reports/

# 6.6 Verify unit tests
pytest tests/ -v --tb=short

# 6.7 Verify Docker deployment (optional)
docker-compose up -d
curl http://localhost:8000/health
docker-compose down
```

#### Acceptance Criteria

- [ ] `curl http://localhost:8000/health` returns 200
- [ ] `curl http://localhost:8000/docs` returns Swagger UI page
- [ ] `curl http://localhost:8000/openapi.json` returns valid OpenAPI JSON
- [ ] After POST /scan triggers a scan, `/report/{scan_id}/html` can download the report
- [ ] `reports/` directory generates `vuln_report.html` and `vuln_report.json`
- [ ] HTML report contains: injection detection results, call chain analysis, isolation verification results, trust boundary test results
- [ ] JSON report contains: findings array (each item with id/category/severity/description/recommendation), metrics object
- [ ] `pytest tests/ -v` all tests pass
- [ ] `python -m agent_security_boundary_scanner scan all` CLI command executes successfully

## Directory Structure

```
agent-security-boundary-scanner/
├── README.md
├── requirements.txt
├── .gitignore
├── .env.example
├── config.yaml
├── Dockerfile
├── docker-compose.yml
├── buymeacoffee.png
├── src/
│   ├── __init__.py
│   ├── api.py
│   ├── cli.py
│   ├── config.py
│   ├── modules/
│   ├── models/
│   └── utils/
├── data/
│   ├── sample_configs/
│   └── injection_patterns/
├── tests/
└── reports/
```