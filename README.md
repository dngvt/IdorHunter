# IDOR Hunter v2 - Codebase Analysis

## 1. Tong Quan Du An

**IDOR Hunter v2** la cong cu tu dong phat hien lo hong **Broken Access Control (BAC)** va **IDOR (Insecure Direct Object Reference)**. Thiet ke cho bug bounty hunters va pentesters.

**Tinh nang chinh:**
- Xac thuc da tai khoan (>= 2 accounts)
- Horizontal IDOR testing (cung role)
- Vertical BAC testing (leo quyen)
- 13 ky thuat bypass access control
- Tu dong phat hien attack chain
- Passive mode (khong gui request)
- Resume scan khi bi gian doan
- Bao cao Markdown + JSON + PoC

**Dependencies:** `httpx`, `pyyaml`, `beautifulsoup4`

---

## 2. Kien Truc Tong The

```
Entry Point: main.py
    |
Core Layer (core/)
    |-- http_engine.py        # Async HTTP client + rate limiting
    |-- session_manager.py    # Multi-account auth & session replay
    |-- response_analyzer.py  # So sanh response, phat hien IDOR
    |-- scope.py              # Kiem soat pham vi (domain/path)
    |-- state.py              # Luu/phuc hoi trang thai scan
    |-- logger.py             # Logging (console + JSON file)
    |-- auth_hook.py          # CSRF, OAuth, HMAC, custom auth
    |
Modules Layer (modules/)
    |-- recon/                # Trinh sat
    |   |-- burp_importer.py      # Parse Burp XML/HAR
    |   |-- js_scraper.py         # Trích endpoint tu JS
    |   |-- param_labeler.py      # Phan loai param IDOR
    |   |-- swagger_parser.py     # Tim & parse OpenAPI spec
    |   |-- passive_analyzer.py   # Phan tich offline (khong gui request)
    |
    |-- exploit/              # Khai thac
    |   |-- horizontal.py         # Horizontal IDOR scan
    |   |-- vertical.py           # Vertical BAC & privilege escalation
    |   |-- bypass.py             # 13 bypass techniques
    |
    |-- chain/                # Chuoi tan cong
    |   |-- chainer.py            # Graph-based chain builder
    |
    |-- report/               # Bao cao
        |-- scorer.py             # Tinh severity
        |-- poc_builder.py        # Tao curl + Python PoC
        |-- markdown_export.py    # Xuat bao cao Markdown
    |
Utils (utils/)
    |-- encoding.py           # Base64, MD5, SHA, URL encode
    |-- id_generator.py       # UUID v1 prediction, ID classification
```

---

## 3. Chi Tiet Tung Module

### 3.1 CORE

#### `core/logger.py`
| Thanh phan | Mo ta |
|---|---|
| `setup_logger()` | Tao colored console + JSON file logging |
| `log_finding()` | Log finding voi structured data |
| Output | `./results/scan_YYYYMMDD_HHMMSS.log` |

#### `core/http_engine.py`
| Thanh phan | Mo ta |
|---|---|
| `HttpEngine` | Async HTTP client (httpx wrapper) |
| `RateLimiter` | Token-bucket rate limiting, 429 backoff |
| `RequestRecord` | Dataclass luu request/response day du |
| Methods | `get()`, `post()`, `put()`, `patch()`, `delete()` |
| Tinh nang | Retry, random delay, UA rotation, proxy, SSL bypass |

#### `core/session_manager.py`
| Thanh phan | Mo ta |
|---|---|
| `Account` | Dataclass: username, password, role, user_id, uuid, token, cookies |
| `SessionManager` | Multi-account login & replay |
| `login_all()` | Xac thuc tat ca accounts |
| `replay_as()` | Gui request voi tu cach account cu the |
| `_extract_auth()` | Parse token tu cookie/bearer/custom header |
| `_extract_ids()` | Trich user_id/uuid tu response (ho tro dot notation) |
| `refresh_session()` | Re-login khi token het han |

#### `core/response_analyzer.py`
| Thanh phan | Mo ta |
|---|---|
| `AnalysisResult` | Dataclass: is_identical, similarity, data_leaked, leaked_fields, confidence |
| `compare_responses()` | Thuat toan phat hien IDOR: semantic diff, PII scan, identifier leak |
| `detect_data_in_response()` | Kiem tra response chua identifier cua user khac |
| PII Patterns | Email, phone, SSN, credit card, IP, JWT, API key |
| Confidence | Diem tin cay 0.0-1.0, loc false positive |

#### `core/scope.py`
| Thanh phan | Mo ta |
|---|---|
| `ScopeManager` | Kiem soat pham vi bug bounty |
| `is_in_scope()` | Validate URL truoc khi gui request |
| Tinh nang | Allowed/blocked domains (wildcard *.example.com), path prefix |

#### `core/state.py`
| Thanh phan | Mo ta |
|---|---|
| `StateManager` | Luu/phuc hoi trang thai scan |
| Storage | `./results/scan_state.json` |
| Tracking | Tested endpoints, tested IDs, findings count, scan status |
| Auto-save | Moi 50 IDs |

#### `core/auth_hook.py`
| Thanh phan | Mo ta |
|---|---|
| `auth_csrf_login()` | Trich CSRF token + login flow |
| `generate_hmac_signature()` | HMAC signing (SHA256/SHA1/MD5) |
| `build_api_key_headers()` | API key auth |
| `load_auth_hook()` | Load custom auth script dong |
| Ho tro | Cookie, bearer, custom header, API key, CSRF, HMAC, custom hook |

---

### 3.2 RECON MODULES

#### `modules/recon/burp_importer.py`
| Thanh phan | Mo ta |
|---|---|
| `ParsedRequest` | Dataclass: method, url, headers, body, response |
| `import_burp_xml()` | Parse Burp Suite XML (base64 encoded) |
| `import_har()` | Parse HAR format |
| `import_file()` | Tu dong nhan dang XML/HAR |
| `group_by_endpoint()` | Nhom theo endpoint (thay ID bang placeholder) |

#### `modules/recon/js_scraper.py`
| Thanh phan | Mo ta |
|---|---|
| `JSFinding` | Dataclass: type, value, source_url, context |
| `find_js_urls()` | Tim JS files tu HTML |
| `scrape_js()` | Regex tim API endpoints, hash functions, hidden params, hardcoded IDs |
| Filter | Bo qua CDN/libraries (jQuery, Bootstrap, GA) |

#### `modules/recon/param_labeler.py`
| Thanh phan | Mo ta |
|---|---|
| `LabeledParam` | Dataclass: name, value, location, id_type, exploitable |
| Nguon | URL path, query params, JSON/form body, headers |
| ID Types | sequential_int, uuid_v4, uuid_v1, md5_hash, base64 |
| IDOR Params | id, uid, user_id, account_id, order_id, invoice_id, org_id... |

#### `modules/recon/swagger_parser.py`
| Thanh phan | Mo ta |
|---|---|
| `APIEndpoint` | Dataclass: method, path, params, requires_auth, body_schema |
| `discover_spec()` | Thu 20+ common paths (swagger.json, openapi.yaml...) |
| `parse_openapi()` | Parse OpenAPI 3.x va Swagger 2.x |
| `spec_endpoints_to_config()` | Chuyen sang format cua tool |

#### `modules/recon/passive_analyzer.py`
| Thanh phan | Mo ta |
|---|---|
| `PassiveFinding` | Dataclass: finding khong gui request |
| Phan tich | PII trong response, sequential IDs, missing auth headers |
| | Varying response data, sensitive GET params, exploitable ID params |
| Dac diem | **Khong gui bat ky request nao** |

---

### 3.3 EXPLOIT MODULES

#### `modules/exploit/horizontal.py`
| Thanh phan | Mo ta |
|---|---|
| `IDORFinding` | Dataclass: title, severity, endpoint, vuln_type, evidence |
| `HorizontalIDOR` | Test truy cap du lieu cua user khac (cung role) |
| `test_endpoint()` | So sanh baseline (du lieu cua minh) vs target (du lieu user khac) |
| `mass_enumerate()` | Brute-force ID range |
| Phat hien | Dung `compare_responses()` de phat hien data leak |

#### `modules/exploit/vertical.py`
| Thanh phan | Mo ta |
|---|---|
| `BACFinding` | Dataclass: vertical privilege escalation |
| `VerticalBAC` | Test user thap quyen truy cap chuc nang cao |
| `test_endpoint_as_lower_role()` | Low-priv truy cap high-priv endpoint |
| `test_role_escalation()` | Inject role name (PUT /profile voi role=admin) |
| `test_cookie_role_tamper()` | Sua role trong cookie |
| Role wordlist | admin, administrator, superuser, manager... |

#### `modules/exploit/bypass.py`
| # | Ky thuat | Mo ta |
|---|---|---|
| 1 | Method switch | GET/POST/PUT/PATCH/DELETE/OPTIONS/HEAD |
| 2 | Content-Type | Thay doi content-type |
| 3 | Path manipulation | `/./ `, `//`, `..;/` |
| 4 | API version | `/v1/` -> `/v2/` |
| 5 | Extra params | `?debug=1`, `?internal=true` |
| 6 | HPP | HTTP Parameter Pollution |
| 7 | JSON wrapping | Boc body trong JSON |
| 8 | Header tricks | `X-Original-URL`, `X-Forwarded-For` |
| 9 | Path traversal | `/1001/../1002` |
| 10 | Method override | `X-HTTP-Method-Override` |
| 11 | Unicode | Fullwidth digits |
| 12 | Wildcard | `*`, `0`, `-1`, `null`, `all` |
| 13 | Mass assignment | `is_admin`, `role`, `access_level` |

---

### 3.4 CHAIN MODULE

#### `modules/chain/chainer.py`
| Thanh phan | Mo ta |
|---|---|
| `FindingNode` | Finding + typed inputs/outputs |
| `ChainResult` | Multi-step attack chain + impact |
| `ChainingEngine` | Graph-based vulnerability chaining |
| **Chain patterns** | |
| Info Disclosure -> Data Modification | Leak UUID -> sua du lieu user |
| Info Disclosure -> Privilege Escalation | Leak role -> leo quyen |
| Bypass -> Info Disclosure | Bypass 403 -> enum data |
| Info Disclosure -> Account Takeover | Leak email -> reset password |

---

### 3.5 REPORT MODULES

#### `modules/report/scorer.py`
| Thanh phan | Mo ta |
|---|---|
| `calculate_severity()` | Tinh severity: Critical/High/Medium/Low |
| Patterns | Account takeover, mass IDOR, privilege escalation, data modification |

#### `modules/report/poc_builder.py`
| Thanh phan | Mo ta |
|---|---|
| `build_curl()` | Tao curl command tai hien vuln |
| `build_python()` | Tao Python requests snippet |
| `build_poc_for_finding()` | Tao ca curl va Python PoC |

#### `modules/report/markdown_export.py`
| Thanh phan | Mo ta |
|---|---|
| `deduplicate_findings()` | Loai trung lap, giu confidence cao nhat |
| `generate_report()` | Markdown report day du |
| Noi dung | Executive summary, findings table, reproduction steps, PoC, remediation |

---

### 3.6 UTILS

#### `utils/encoding.py`
| Thanh phan | Mo ta |
|---|---|
| Base64 | `b64_encode()`, `b64_decode()` |
| Hash | `md5_hash()`, `sha1_hash()`, `sha256_hash()` |
| URL | `url_encode()`, `url_decode()` |
| `generate_hash_variants()` | Tao tat ca bien the encoding cho 1 ID |
| `try_decode()` | Thu nhieu cach decode |

#### `utils/id_generator.py`
| Thanh phan | Mo ta |
|---|---|
| `classify_id()` | Phan loai: sequential_int, uuid_v4, uuid_v1, md5, base64, sha1, sha256 |
| `generate_nearby_uuids_v1()` | Tao UUID gan thoi gian chi dinh (+-1-300s) |
| `generate_uuids_v1_between()` | Tao UUID giua 2 moc thoi gian |
| `detect_id_params()` | Tim params giong object reference |

---

## 4. Luong Du Lieu (Data Flow)

### Full Scan Mode
```
1. Load config.yaml
2. Khoi tao: HttpEngine, SessionManager, ScopeManager, StateManager
3. Login tat ca accounts
4. RECON:
   - Import Burp/HAR (neu co)
   - Tim Swagger/OpenAPI spec
   - Scrape JS endpoints
   - Label params (exploitable?)
5. Loc theo scope
6. HORIZONTAL IDOR: Baseline vs Target -> compare_responses()
7. VERTICAL BAC: Low-priv -> High-priv endpoint, role injection
8. BYPASS: 13 ky thuat cho blocked endpoints
9. CHAINING: Noi cac finding thanh attack chain
10. REPORT: Dedup -> Score -> PoC -> Markdown/JSON
11. Save state
```

### Passive Mode (`--passive`)
```
1. Load Burp/HAR export
2. Phan tich static: PII, sequential IDs, missing auth, sensitive params
3. Tao report (KHONG gui request)
```

---

## 5. Cau Truc Config (config.yaml)

| Section | Muc dich |
|---|---|
| `target` | Base URL, login endpoint, method, content-type |
| `accounts` | Test accounts (>=2), id_field, uuid_field |
| `auth` | Auth type (cookie/bearer/header/hook), token extraction |
| `http` | Rate limit, delay, timeout, retries, proxy, SSL verify |
| `scope` | Allowed/blocked domains (wildcard), paths |
| `scan` | ID range, modules, endpoints, role wordlist, burp file |
| `output` | Report format, log level, confidence threshold, state save |

---

## 6. Cac Data Class Quan Trong

| Class | File | Muc dich |
|---|---|---|
| `Account` | session_manager.py | Phien xac thuc |
| `RequestRecord` | http_engine.py | Luu request/response |
| `AnalysisResult` | response_analyzer.py | Ket qua so sanh response |
| `IDORFinding` | horizontal.py | Finding IDOR ngang |
| `BACFinding` | vertical.py | Finding leo quyen |
| `BypassFinding` | bypass.py | Finding bypass |
| `ChainResult` | chainer.py | Chuoi tan cong |
| `PassiveFinding` | passive_analyzer.py | Finding passive |
| `ParsedRequest` | burp_importer.py | Request da parse |
| `LabeledParam` | param_labeler.py | Param da phan loai |
| `APIEndpoint` | swagger_parser.py | Endpoint tu API spec |

---

## 7. CLI Commands

```bash
python main.py                          # Full scan
python main.py -c custom_config.yaml    # Custom config
python main.py --modules horizontal     # Chi module cu the
python main.py --burp export.xml        # Import tu Burp
python main.py --passive export.xml     # Passive mode
python main.py --resume                 # Tiep tuc scan
python main.py --verbose                # Debug output
```

---

## 8. Quan He Giua Cac Module

```
SessionManager <-> HttpEngine       : SM dung HE gui request, HE tra ve RequestRecord
HorizontalIDOR <-> ResponseAnalyzer : HI gui 2 request, RA so sanh phat hien leak
VerticalBAC    <-> SessionManager   : VB dung SM replay voi account thap quyen
BypassEngine   <-> SessionManager   : BE sua request (method/header/path) roi replay
ChainingEngine <-> All Findings     : CE noi output finding nay vao input finding kia
ReportGenerator<-> All Findings     : RG tong hop, dedup, score, tao PoC + report
```
