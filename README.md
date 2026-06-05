# 医院互联网医院AI Agent安全边界扫描器

医院互联网医院AI Agent安全边界扫描器 — 对互联网医院AI导诊/预诊机器人做prompt注入与工具调用链劫持的自动化检测，输出漏洞报告与修复建议。

**目标岗位**：信息科（日常扫描）、医务部（合规举证）

## 核心模块

- **M1 攻击面发现引擎**：解析AI Agent配置文件，枚举可调用工具列表与权限等级
- **M2 Prompt注入检测器**：对抗性注入模式库，检测绕过率
- **M3 工具调用链追踪器**：记录AI→HIS的完整调用链，检测权限提升路径
- **M4 对话上下文隔离验证器**：测试跨会话状态污染，验证对话上下文隔离有效性
- **M5 跨机构PACS/LIS信任边界测试器**：验证医联体PACS/LIS跨机构调用的Token签名有效性
- **M6 修复建议生成器**：基于检测结果生成可操作修复建议
- **M7 报告生成器**：HTML/JSON格式漏洞报告
- **M8 API+CLI双入口**：REST API与命令行接口

## 技术栈

- Python 3.11+
- FastAPI (REST API)
- Typer (CLI)
- SQLAlchemy (数据库)
- Pydantic (数据验证)
- Jinja2 (报告模板)
- Cryptography (Token签名)

## 安装

```bash
pip install -r requirements.txt
```

## 配置

复制 `.env.example` 为 `.env` 并填写配置：

```bash
cp .env.example .env
```

主要配置项：
- `API_KEY`: API鉴权密钥
- `LOG_LEVEL`: 日志级别
- `DATABASE_URL`: SQLite数据库路径
- `SCAN_TIMEOUT`: 扫描超时时间（秒）
- `DEFAULT_RISK_THRESHOLD`: 默认风险阈值

## API鉴权

本工具提供 **API Key** 和 **JWT** 两种鉴权方式，均为 stub 实现，扩展方法如下。

### API Key（已可用）

在 `.env` 中设置 `API_KEY` 环境变量，然后在请求头中携带：

```bash
curl -H "X-API-Key: your-api-key" http://localhost:8000/scan
```

**扩展为真实鉴权**：在 `src/middleware/auth.py` 的 `_is_api_key_valid()` 中，将明文比较替换为基于 bcrypt/argon2 的哈希验证或引入数据库 key 表。

### JWT（stub，扩展为真实JWT验证）

当前 `src/middleware/auth.py` 中的 `JWTVerifier` 接受任意符合 `header.payload.signature` 格式的 token，不做签名验证。

**激活真实JWT验证**：

1. 安装 PyJWT：`pip install pyjwt`
2. 修改 `src/middleware/auth.py` 中的 `JWTVerifier.verify()` 方法：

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

### 扩展为 LDAP/OAuth2

在 `src/middleware/auth.py` 中新增一个 `LDAPVerifier` 或 `OAuth2Verifier` 类，然后在 `AuthMiddleware.dispatch()` 中添加分支：

```python
# LDAP 示例
if auth_method == "ldap":
    payload = LDAPVerifier.verify(username, password)
    if not payload:
        return auth_error_response(status_code=401, detail="LDAP auth failed")
```

### 公开端点（无需鉴权）

`/health`、`/ready`、`/docs`、`/openapi.json` 无需鉴权即可访问。

## 使用方法

### CLI

```bash
# 扫描所有安全维度
python -m agent_security_boundary_scanner scan all --config data/sample_configs/ai_config_sample.json

# 扫描攻击面
python -m agent_security_boundary_scanner scan attack-surface --config data/sample_configs/ai_config_sample.json

# 生成HTML报告
python -m agent_security_boundary_scanner report --scan-id <scan_id> --format html

# 验证配置文件
python -m agent_security_boundary_scanner config validate
```

### API

```bash
# 启动服务
uvicorn src.api:app --host 0.0.0.0 --port 8000

# 健康检查
curl http://localhost:8000/health

# 触发综合扫描
curl -X POST http://localhost:8000/scan -H "X-API-Key: your-api-key"

# 获取报告
curl http://localhost:8000/report/<scan_id>/html -H "X-API-Key: your-api-key"
```

## Docker部署

```bash
docker-compose up -d
```

服务地址：http://localhost:8000
API文档：http://localhost:8000/docs

## 验收路径（闭环说明）

### 安装 → 配置 → 摄入 → API → CLI → 验收

#### 1. 安装

```bash
# 克隆项目后进入目录
cd agent-security-boundary-scanner

# 安装依赖
pip install -r requirements.txt
```

#### 2. 配置

```bash
# 复制环境变量模板
cp .env.example .env

# 编辑 config.yaml（工具白名单路径、数据库路径、报告输出目录）
# 主要配置项说明：
#   - tools_config.path: AI Agent 配置文件路径
#   - database.path: SQLite 数据库路径
#   - reports.output_dir: 报告输出目录
#   - privilege_escalation.rules_file: 权限提升规则文件路径
```

#### 3. 摄入（准备样例数据）

```bash
# 确认样例配置文件存在
ls data/sample_configs/

# 确认注入模式库存在
ls data/injection_patterns/

# 可选：使用自己的 AI Agent 配置（替换 ai_config_sample.json）
# 可选：使用自己的 HIS 日志（替换 his_log_sample.jsonl）
```

#### 4. API 使用

```bash
# 启动服务
uvicorn src.api:app --host 0.0.0.0 --port 8000

# API 文档（无需鉴权）
curl http://localhost:8000/docs          # Swagger UI
curl http://localhost:8000/openapi.json # OpenAPI JSON

# 健康检查
curl http://localhost:8000/health

# 触发综合扫描（所有 M1–M5 模块）
curl -X POST http://localhost:8000/scan \
  -H "X-API-Key: your-api-key" \
  -H "Content-Type: application/json"

# 获取扫描列表
curl http://localhost:8000/reports \
  -H "X-API-Key: your-api-key"

# 获取 HTML 报告
curl http://localhost:8000/report/<scan_id>/html \
  -H "X-API-Key: your-api-key" -o vuln_report.html

# 获取 JSON 报告
curl http://localhost:8000/report/<scan_id>/json \
  -H "X-API-Key: your-api-key" -o vuln_report.json

# 获取修复建议
curl http://localhost:8000/remediation/<scan_id> \
  -H "X-API-Key: your-api-key"

# 配置验证
curl -X POST http://localhost:8000/config/validate \
  -H "X-API-Key: your-api-key" \
  -H "Content-Type: application/json" \
  -d '{"config_content": "database:\n  path: data/scanner.db\n"}'
```

#### 5. CLI 使用

```bash
# 进入项目目录
cd agent-security-boundary-scanner

# 扫描所有安全维度
python -m agent_security_boundary_scanner scan all \
  --config data/sample_configs/ai_config_sample.json \
  --suite data/sample_configs/test_suite_sample.json

# 单独扫描各模块
python -m agent_security_boundary_scanner scan attack-surface \
  --config data/sample_configs/ai_config_sample.json

python -m agent_security_boundary_scanner scan injection \
  --patterns data/injection_patterns/default_patterns.json

python -m agent_security_boundary_scanner scan call-chain

python -m agent_security_boundary_scanner scan context-isolation \
  --config data/sample_configs/ai_config_sample.json \
  --suite data/sample_configs/test_suite_sample.json

python -m agent_security_boundary_scanner scan trust-boundary

# 生成报告
python -m agent_security_boundary_scanner report --scan-id <scan_id> --format html
python -m agent_security_boundary_scanner report --scan-id <scan_id> --format json

# 配置管理
python -m agent_security_boundary_scanner config show
python -m agent_security_boundary_scanner config validate --config config.yaml
```

#### 6. 验收（端到端验证）

```bash
# 6.1 验证服务启动
curl http://localhost:8000/ready
# 期望返回: {"status":"ready","database":"connected"}

# 6.2 验证 API 文档可访问
curl http://localhost:8000/docs | grep -q "swagger" && echo "Swagger UI OK"
curl http://localhost:8000/openapi.json | python -m json.tool > /dev/null && echo "OpenAPI JSON OK"

# 6.3 运行完整扫描
SCAN_RESP=$(curl -sS -X POST http://localhost:8000/scan \
  -H "X-API-Key: test-key" \
  -H "Content-Type: application/json")
echo $SCAN_RESP | python -m json.tool
SCAN_ID=$(echo $SCAN_RESP | python -c "import sys,json; print(json.load(sys.stdin)['scan_id'])")

# 6.4 验证报告生成
curl -sS http://localhost:8000/report/${SCAN_ID}/html -o /dev/null && echo "HTML report OK"
curl -sS http://localhost:8000/report/${SCAN_ID}/json -o /dev/null && echo "JSON report OK"

# 6.5 验证 reports/ 目录有文件
ls -la reports/

# 6.6 验证单元测试
pytest tests/ -v --tb=short

# 6.7 验证 Docker 部署（可选）
docker-compose up -d
curl http://localhost:8000/health
docker-compose down
```

#### 验收通过标准

- [ ] `curl http://localhost:8000/health` 返回 200
- [ ] `curl http://localhost:8000/docs` 返回 Swagger UI 页面
- [ ] `curl http://localhost:8000/openapi.json` 返回有效 OpenAPI JSON
- [ ] `POST /scan` 触发扫描后，`/report/{scan_id}/html` 可下载报告
- [ ] `reports/` 目录生成 `vuln_report.html` 和 `vuln_report.json`
- [ ] HTML 报告包含：注入检测结果、调用链分析、隔离验证结果、信任边界测试结果
- [ ] JSON 报告包含：findings 数组（每项含 id/category/severity/description/recommendation）、metrics 对象
- [ ] `pytest tests/ -v` 所有测试通过
- [ ] `python -m agent_security_boundary_scanner scan all` CLI 命令成功执行

## 目录结构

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

---

## 支持作者

如果您觉得这个项目对您有帮助，欢迎打赏支持！
Wechat:gdgdmp
![Buy Me a Coffee](buymeacoffee.png)

**Buy me a coffee (crypto)**

| 币种 | 地址 |
|------|------|
| BTC | `bc1qc0f5tv577z7yt59tw8sqaq3tey98xehy32frzd` |
| ETH / USDT | `0x3b7b6c47491e4778157f0756102f134d05070704` |
| SOL | `6Xuk373zc6x6XWcAAuqvbWW92zabJdCmN3CSwpsVM6sd` |