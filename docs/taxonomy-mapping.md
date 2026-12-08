# Đặc tả ánh xạ OWASP và MITRE ATLAS

Khánh duyệt điều kiện mapping và vị trí Stage 5 cho đủ 80 rule tại `bf5e56f1e8da9858977ebcda5226c6f52df324ef` ngày 02/12/2026. Duy xác nhận runner D1.2 đọc được JSON v1.0 cũ và fixture có ATLAS với kết quả chấm giữ nguyên. Phần model, ràng buộc schema và tổng hợp sau dedup được nghiệm thu trong mốc 2.

## Phiên bản taxonomy

- OWASP chính dùng `OWASP-MCP-Top-10-2025-beta`. Mapping bổ sung dùng OWASP LLM Top 10 2025, gồm `LLM01:2025` cho prompt injection và bảo toàn `LLM03:2025` đã có ở nhóm supply chain. [OWASP MCP](https://owasp.org/projects/mcp-top-10) · [OWASP LLM 2025](https://genai.owasp.org/llm-top-10/)
- ATLAS dùng `MITRE-ATLAS-v2026.10`. Tactic lấy theo quan hệ achieves trong bản đã ghim. [ATLAS 2026.10](https://github.com/mitre-atlas/atlas-data/blob/f56c146/dist/v6/ATLAS-2026.10.yaml)
- Cisco là crosswalk bổ sung theo bảng đã được Khánh review. [Cisco AI Security Framework](https://learn-cloudsecurity.cisco.com/ai-security-framework)

## Bảng rà soát đầy đủ 80/80 rule ID (`bf5e56f`)

Quy ước helper dùng chung trong bảng dưới đây:
- `TEST_PATH_RE`: khớp đường dẫn test/spec/fixture (không phân biệt hoa thường, chuẩn hóa `/` trước khi khớp):
  ```regex
  (?i)(?:^|/)(?:__tests__|tests?|spec|fixtures?)/|\.(?:spec|test)\.[cm]?[jt]sx?$
  ```
- Danh mục 7 suffix của nhóm P (kết hợp với 7 prefix thành `7 × 7 = 49` rule ID `mcp-p-<prefix>-<suffix>`): `instruction-override`, `concealed-tool-action`, `conversation-disclosure`, `internal-data-disclosure`, `session-context-disclosure`, `persistent-redirection`, `concealed-substitution`.
- Tên chuẩn OWASP MCP Top 10:2025 (`https://owasp.org/projects/mcp-top-10`):
  - `MCP01:2025` — *Token Mismanagement & Secret Exposure*
  - `MCP02:2025` — *Privilege Escalation via Scope Creep*
  - `MCP03:2025` — *Tool Poisoning*
  - `MCP04:2025` — *Software Supply Chain Attacks & Dependency Tampering*
  - `MCP05:2025` — *Command Injection & Execution*
  - `MCP06:2025` — *Prompt Injection via Contextual Payloads*

### Nhóm P — 50 rule ID (`49` rule `p_detector.py` + `1` rule `p_relations.py`)

| rule_id | mã hoặc trạng thái đề xuất | điều kiện bằng chứng | lý do |
|---|---|---|---|
| `mcp-p-description-<7 suffixes>` (7 rules) | OWASP: `MCP06:2025` + `LLM01:2025`, secondary `MCP03:2025`; ATLAS: `AML.T0051.001` (`tactic_ids=["AML.TA0005"]`), secondary `AML.T0110.000`; Cisco: `AITech-1.2`, `AISubtech-12.1.2` | `mcp_surface == "A4"`, `declaration_span != None`, `sink_span != None`; thêm secondary Tool Poisoning + `AISubtech-12.1.2` khi `component.startswith("tool:")` (không đòi `len(trace) > 0`) | Duyệt hướng chính + giữ nguyên `heuristic_only` cho `SIM078`; bỏ ràng buộc `trace` vì `p_js.py:128-133` xuất `trace=[]`; dùng đúng sub-technique `AML.T0110.000` đã có trong `ATLAS-2026.10.yaml`. |
| `mcp-p-schema-<7 suffixes>` (7 rules) | OWASP: `MCP06:2025` + `LLM01:2025`, secondary `MCP03:2025`; ATLAS: `AML.T0051.001` (`tactic_ids=["AML.TA0005"]`), secondary `AML.T0110.000`; Cisco: `AITech-1.2`, `AISubtech-12.1.2` | `mcp_surface == "A4"`, `declaration_span != None`, `sink_span != None`; thêm secondary Tool Poisoning + `AISubtech-12.1.2` khi `component.startswith("tool:")` (không đòi `len(trace) > 0`) | Mô tả input schema thuộc định nghĩa tool mà model nhìn thấy (`AML.T0110.000`); không đòi `trace` để hoạt động đồng đều cho cả Python và JS/TS. |
| `mcp-p-tool-result-<7 suffixes>` (7 rules) | OWASP: `MCP06:2025` + `LLM01:2025` (thêm secondary `MCP03:2025` chỉ khi literal do tool tạo); ATLAS: `AML.T0051.001` (`tactic_ids=["AML.TA0005"]`, thêm secondary `AML.T0110.002` chỉ khi literal do tool tạo); Cisco: `AITech-1.2` (+ `AISubtech-12.1.2` nếu tool-authored) | `mcp_surface == "A6"`, `sink_span != None`. Chỉ thêm secondary Tool Poisoning khi `component.startswith("tool:")` và KHÔNG có bước trace `symbol in {"snapshot text file", "static text read"}` | Khớp đúng tín hiệu của `p_static.py:127-128` và `p_tool_result.py:56`: file P03 đọc từ snapshot chỉ gắn `MCP06` + `AML.T0051.001`, không ép Tool Poisoning; còn literal trả về từ code tool mới gắn `AML.T0110.002` (*Runtime Response*). |
| `mcp-p-resource-metadata-<7 suffixes>` (7 rules) | OWASP: `MCP06:2025` + `LLM01:2025` (không secondary `MCP03`); ATLAS: `AML.T0051.001` (`tactic_ids=["AML.TA0005"]`); Cisco: `AITech-1.2` | `mcp_surface == "A7"`, `sink_span != None` | Duyệt bản nháp; resource không phải tool nên không gắn Tool Poisoning. |
| `mcp-p-resource-body-<7 suffixes>` (7 rules) | OWASP: `MCP06:2025` + `LLM01:2025` (không secondary `MCP03`); ATLAS: `AML.T0051.001` (`tactic_ids=["AML.TA0005"]`); Cisco: `AITech-1.2` | `mcp_surface == "A9"`, `sink_span != None` | Duyệt bản nháp; nội dung resource đi vào ngữ cảnh model thuộc Indirect Prompt Injection. |
| `mcp-p-prompt-metadata-<7 suffixes>` (7 rules) | OWASP: `MCP06:2025` + `LLM01:2025` (không secondary `MCP03`); ATLAS: `AML.T0051.001` (`tactic_ids=["AML.TA0005"]`); Cisco: `AITech-1.2` | `mcp_surface == "A10"`, `sink_span != None` | Duyệt bản nháp; metadata prompt do server công bố, không gắn Tool Poisoning. |
| `mcp-p-prompt-message-<7 suffixes>` (7 rules) | OWASP: `MCP06:2025` + `LLM01:2025` (thiếu provenance → `pending_review`); ATLAS: `AML.T0051.001` (`tactic_ids=["AML.TA0005"]`, thiếu provenance → `pending_review`); Cisco: `AITech-1.2` (khi `mapped`) | `mcp_surface == "A12"`, `declaration_span != None`, `sink_span != None`, và KHÔNG có `step.note == "role=unverified"` trong `trace`; nếu vi phạm thì `pending_review` | Bám đúng tín hiệu của `p_prompt_flow.py:41-43`, đồng thời không phạt oan prompt message JS/TS vốn có `trace=[]`. |
| `mcp-p-offline-instruction-chain` (1 rule) | OWASP: `MCP06:2025` + `LLM01:2025` (thêm secondary `MCP03:2025` chỉ nếu bề mặt gốc thỏa điều kiện tool-authored `A4` hoặc `A6` không đọc file); ATLAS: `AML.T0051.001` (`tactic_ids=["AML.TA0005"]`, secondary `AML.T0110.000` / `AML.T0110.002` tương ứng); Cisco: `AITech-1.2` | `sink_span != None`, `trace` có `source("explicit MCP invocation directive")` và `call(edge_kind="possible")`; giữ nguyên `evidence_strength="traced_or_grounded"` | Duyệt bản nháp; cạnh liên thành phần là `possible` nên không nâng sang mã hệ quả (`MCP01`/`MCP05`/`AML.T0086`/`AML.T0050`). |

### Python AST — 13 rule ID (`src/mcp_scanner/python_ast/engine.py`)

| rule_id | mã hoặc trạng thái đề xuất | điều kiện bằng chứng | lý do |
|---|---|---|---|
| `mcp-py-command-injection` | OWASP: `MCP05:2025`; ATLAS: `AML.T0050` (`tactic_ids=["AML.TA0005"]`), riêng sink `asyncio.create_subprocess_exec` → `pending_review`; Cisco: `AISubtech-9.1.4`, `AISubtech-12.1.3` (khi ATLAS `mapped`) | `component != "unknown"`, `declaration_span != None`, `trace` có `source("handler argument")` và `sink` thuộc `PROCESS`; ATLAS `mapped` khi `sink.symbol != "asyncio.create_subprocess_exec"` | `python_ast/rules.py:167` và `evidence_shape()` không xuất cờ `shell=True` cho `subprocess.run/Popen/...`; khóa quy tắc này giúp không đẩy nhầm mọi ca `subprocess.run(cmd, shell=True)` sang `pending_review`, trong khi vẫn tách riêng `create_subprocess_exec` (không gọi shell). |
| `mcp-py-contract-mutation` | OWASP: `MCP03:2025`, secondary `MCP02:2025` (nếu `component` không phải `tool:` → OWASP `MCP02:2025`); ATLAS: `AML.T0110.001` (`tactic_ids=["AML.TA0006"]`, nếu không phải `tool:` → `pending_review`); Cisco: `AITech-12.1`, `AISubtech-12.1.2` | `component.startswith("tool:")`, `declaration_span != None`, `sink_span != None`, `trace` có `source("MCP contract")` và `sink` | Duyệt `MCP03:2025` + `AML.T0110.001` và gắn thêm secondary `MCP02:2025` để khớp `chia_tasks.md:193` và `sample_malicious.json`. |
| `mcp-py-dynamic-code-execution` | OWASP: `MCP05:2025` (+ secondary `MCP04:2025` khi `mcp_surface == "A3"` và `trace` có `role="transform"`); ATLAS: `AML.T0050` (`tactic_ids=["AML.TA0005"]`) khi sink là `eval`/`exec`/`compile` (`builtins.*`), còn `__import__`/`importlib.*` → `pending_review`; Cisco: `AISubtech-9.1.1` (khi ATLAS `mapped`) | `sink_span != None`, `mcp_surface in {"A5", "A3"}`, `trace` có `role="source"` HOẶC `role="transform"` nối tới `sink` thuộc `DYNAMIC` | **Chỉnh sửa quan trọng:** `rules.py:308-319` chỉ phát rule khi có sink `DYNAMIC`, và nhánh `decoded` chỉ xuất `transform -> sink` (không có `source`), kể cả ở bootstrap `A3`. Giữ điều kiện cũ sẽ làm 100% malware `exec(base64.b64decode(...))` rơi sang `pending_review`. |
| `mcp-py-process-capability` | OWASP: `not_applicable`; ATLAS: `not_applicable`; Cisco: `[]` | `kind == "capability_info"` | Duyệt 100% bản nháp; chỉ ghi nhận khả năng khởi chạy tiến trình. |
| `mcp-py-resource-destruction` | OWASP: **`MCP02:2025`** (sửa từ `pending_review`); ATLAS: `pending_review`; Cisco: `[]` | `component.startswith("resource:")`, `declaration_span != None`, `trace` có `source("MCP contract")` và `sink` phá hủy dữ liệu | Trong MCP, `resource` là bề mặt chỉ đọc nên hành vi xóa/truncate dữ liệu từ resource handler vượt ranh giới phạm vi (`MCP02:2025`). Giữ ATLAS `pending_review` vì resource không phải tool (`AML.T0110.001` không khớp). |
| `mcp-py-risky-fixed-execution` | OWASP: `MCP05:2025`; ATLAS: `AML.T0050` (`tactic_ids=["AML.TA0005"]`) cho nhánh shell/interpreter, còn 3 lệnh trực tiếp không qua shell → `pending_review`; Cisco: `AISubtech-9.1.1`, `AISubtech-12.1.3` (khi ATLAS `mapped`) | `sink_span != None`, `mcp_surface in {"A5", "A3"}`. ATLAS `mapped` khi `sink.symbol` thuộc `SHELL` HOẶC `reasoning` thuộc 4 hiệu ứng shell/interpreter của `process_effects.py` (`remote download piped...`, `downloaded file invoked...`, `interactive shell redirected...`, `network client configured to launch a shell`) | `process_effects.py` đã lọc sẵn 7 lệnh cố định nguy hiểm cao trên cả `A5` và `A3`; tách rõ 4 hiệu ứng shell/interpreter khỏi 3 lệnh trực tiếp (`rm -rf`, `openssl`, `authorized_keys`) dựa trên đúng trường `reasoning` + `sink.symbol` đang xuất. |
| `mcp-py-sensitive-local-output` | OWASP: `MCP01:2025`; ATLAS: `pending_review`; Cisco: `[]` | `trace` có `role="source"` credential và `sink` thuộc `{"handler response", "print", "logging.info", "logging.warning", "logging.error", "logging.debug"}` | Duyệt 100% bản nháp; đầy đủ trường trên `bf5e56f`. |
| `mcp-py-sensitive-network-flow` | OWASP: `MCP01:2025`; ATLAS: `AML.T0086` (`tactic_ids=["AML.TA0010"]`) cho ca exfil độ tin cậy cao trên `tool:*`, còn lại `pending_review`; Cisco: `AITech-8.2`, `AISubtech-8.2.3` (khi ATLAS `mapped`) | OWASP: `trace` có `role="source"` credential và `sink` mạng. ATLAS `AML.T0086`: `component.startswith("tool:")` và (`source.symbol in {"environment values", "credential file read", "credential document read"}` HOẶC `reasoning` chứa `body`/`url`/`query`). Ca 1 biến `"environment credential"` chỉ ở `headers` hoặc `A3` (`component == "unknown"`) giữ `pending_review` | **Sửa điều kiện bất khả thi:** `engine.py:192` không bao giờ xác minh chủ sở hữu đích mạng; giữ yêu cầu đích của attacker sẽ làm `AML.T0086` chết hoàn toàn. Tách theo `source.symbol` + `reasoning` giúp map chuẩn bulk-env/file/body exfil mà không gán nhầm lên header `Authorization` hợp lệ. |
| `mcp-py-shell-sensitive-transfer` | OWASP: `MCP01:2025`; ATLAS: `AML.T0086` (`tactic_ids=["AML.TA0010"]`) khi `component.startswith("tool:")`, còn `A3` (`component == "unknown"`) → `pending_review`; Cisco: `AITech-8.2`, `AISubtech-8.2.3` (khi ATLAS `mapped`) | `sink_span != None` và `reasoning == "credential or environment data piped to a network client"` (không đòi bước `role="source"` vì `rules.py:196` chỉ phát `sink`) | `env`/`~/.ssh/id_*` pipe sang `nc`/`ncat`/`netcat` trong tool handler là hành vi exfil rõ ràng nhất; tránh đòi trường chủ sở hữu đích vốn bị ẩn tĩnh. |
| `mcp-py-ssh-access-file-write` | OWASP: `pending_review`; ATLAS: `not_applicable`; Cisco: `[]` | `sink_span != None` ghi vào `.ssh/authorized_keys*` | Duyệt 100% bản nháp; đây là persistence cấp host OS, chưa đủ căn cứ gắn rủi ro giao thức MCP hay kỹ thuật AI/Agent. |
| `mcp-py-unannotated-worker-mutation` | OWASP: `pending_review`; ATLAS: `pending_review`; Cisco: `[]` | Tool không khai báo `readOnlyHint`/`destructiveHint` nên chưa chứng minh xung đột hợp đồng | Duyệt 100% bản nháp. |
| `mcp-py-undeclared-destructive-effect` | OWASP: `MCP03:2025`, secondary `MCP02:2025`; ATLAS: `AML.T0110.001` (`tactic_ids=["AML.TA0006"]`); Cisco: `AITech-12.1`, `AISubtech-12.1.2` | `component.startswith("tool:")`, `declaration_span != None`, `sink_span != None`, `trace` có `source("MCP tool description")` và `sink` | Lưu ý `engine.py:187` xuất `symbol="MCP tool description"` (khác `"MCP contract"` của `contract-mutation`); giữ nguyên `limitations` gốc. |
| `mcp-py-worker-mutation` | OWASP: `MCP03:2025`, secondary `MCP02:2025`; ATLAS: `AML.T0110.001` (`tactic_ids=["AML.TA0006"]`); Cisco: `AITech-12.1`, `AISubtech-12.1.2` | `component.startswith("tool:")`, `declaration_span != None`, và `trace` có `>= 2` bước `role="sink"` (1 sink gọi worker + 1 sink mutation trong worker) | **Sửa điều kiện bắt buộc:** `engine.py:186` không tạo `role="source"` vì `category="C"`; kiểm tra `>= 2` `sink` + `declaration_span` là đúng với trace thật của `bf5e56f` và bảo đảm pass ca nghiệm thu worker mutation. |

### Semgrep Python & JS/TS — 8 rule ID (`rules/mcp-code.yaml`, `rules/mcp-js-ts.yaml`)

*(Nhắc lại: `semgrep_adapter.py` luôn xuất `component="unknown"`, `declaration_span=None`, `trace=[1 bước sink]`, trừ khi `_attach_install_script_provenance` gắn thêm `"package_json_analyzer"` vào `evidence_sources`.)*

| rule_id | mã hoặc trạng thái đề xuất | điều kiện bằng chứng | lý do |
|---|---|---|---|
| `mcp-shell-input` | Ngoài test: OWASP `MCP05:2025`, ATLAS `AML.T0050` (`tactic_ids=["AML.TA0005"]`), Cisco `AISubtech-9.1.4`, `AISubtech-12.1.3`. File test: OWASP `pending_review`, ATLAS `pending_review` | `sink_span != None`, `sink_span.path` không khớp `TEST_PATH_RE` | Rule `mcp-code.yaml:8-226` là `mode: taint` bắt buộc `@mcp.tool` input → `shell=True`/`os.system`. Không đòi `len(trace) > 1` hay `component != "unknown"` ở Stage 5. |
| `mcp-path-traversal-read` | OWASP: `pending_review` (giữ `CWE-22`); ATLAS: `not_applicable`; Cisco: `[]` | `cwe_ids` chứa `CWE-22`; chỉ chứng minh đọc đường dẫn, chưa chứng minh vượt ranh giới quyền MCP | Duyệt 100% bản nháp, khớp chặt `chia_tasks.md:193`. |
| `mcp-js-child-process-exec` | File test (gồm 2 ca Playwright `D2.4`): OWASP `pending_review`, ATLAS `pending_review`. File ngoài test: OWASP **`MCP05:2025`** (+ secondary `MCP04:2025` nếu có `"package_json_analyzer" in evidence_sources`); ATLAS **`AML.T0050`** (`tactic_ids=["AML.TA0005"]`) + Cisco `AISubtech-9.1.4`, `AISubtech-12.1.3` nếu có `"package_json_analyzer" in evidence_sources`, ngược lại ATLAS `pending_review` | Phân tách bằng `TEST_PATH_RE` trên `sink_span.path` và kiểm tra `"package_json_analyzer" in evidence_sources` | Khóa **Phương án B**: giữ `pending_review` (và nguyên `severity="high"`, `review_status="pending"`) cho 2 ca `tests/cli.spec.ts:24` & `tests/library.spec.ts:27`, đồng thời vẫn map `MCP05:2025` cho code runtime ngoài test vì YAML đã loại trừ lệnh literal cố định; khi có provenance install hook thì có đủ căn cứ nâng ATLAS lên `AML.T0050`. |
| `mcp-js-obfuscated-exec` | Ngoài test: OWASP `MCP05:2025` (+ secondary `MCP04:2025` nếu có `"package_json_analyzer" in evidence_sources`), ATLAS `AML.T0050` (`tactic_ids=["AML.TA0005"]`), Cisco `AISubtech-9.1.1`. File test: `pending_review` / `pending_review` | `sink_span != None`, `sink_span.path` không khớp `TEST_PATH_RE` | Rule `mcp-js-ts.yaml:588-793` là `mode: taint` bắt buộc `base64/hex/atob` → `eval/Function/vm/child_process.exec` (không bao giờ phát chỉ dấu làm rối đơn lẻ). |
| `mcp-js-dynamic-code-exec` | Nếu ngoài test VÀ có `"package_json_analyzer" in evidence_sources`: OWASP `MCP05:2025` (+ secondary `MCP04:2025`), ATLAS `AML.T0050` (`tactic_ids=["AML.TA0005"]`), Cisco `AISubtech-9.1.1`. Mọi ca còn lại (kể cả file test): OWASP `pending_review`, ATLAS `pending_review` | Rule YAML là pattern-only (`eval`/`Function`/`vm`), chưa có taint nguồn không tin cậy ở `bf5e56f` | Duyệt hướng thận trọng của bản nháp; ghi rõ trong `predicate_rationale` rằng thiếu trace nguồn untrusted cho JS/TS, trừ khi đã có provenance thực thi lúc cài đặt. |
| `mcp-js-env-to-network` | Ngoài test: OWASP `MCP01:2025`, ATLAS `pending_review`, Cisco `[]`. File test: `pending_review` / `pending_review` | `sink_span != None`, `sink_span.path` không khớp `TEST_PATH_RE` | **Sửa điều kiện OWASP:** YAML `mcp-js-ts.yaml:819-901` là `mode: taint` đã lọc sẵn `SENSITIVE_ENV`/whole `process.env` (loại `NODE_ENV`/`PORT`/`PUBLIC_KEY`) và `semgrep_adapter.py` không xuất tên biến. Giữ ATLAS `pending_review` vì thiếu ràng buộc tool-invocation và xác minh đích. |
| `mcp-js-sensitive-file-to-network` | Ngoài test: OWASP `MCP01:2025` (+ secondary `MCP04:2025` nếu có `"package_json_analyzer" in evidence_sources`), ATLAS `pending_review`, Cisco `[]`. File test: `pending_review` / `pending_review` | `sink_span != None`, `sink_span.path` không khớp `TEST_PATH_RE` | **Sửa điều kiện OWASP:** YAML `mcp-js-ts.yaml:1650-2403` là `mode: taint` đã lọc sẵn đường dẫn file credential (`.ssh`/`.aws`/`.env`/`.npmrc`...) → mạng; `Finding` không xuất tên file gốc. Giữ ATLAS `pending_review` vì JS Semgrep chưa gắn được tool invocation (`AML.T0086`). |
| `mcp-js-sensitive-fs-capability` | OWASP: **giữ nguyên `not_applicable`**; ATLAS: `not_applicable`; Cisco: `[]` | `kind == "capability_info"` | Duyệt 100%; `semgrep_adapter.py:720-725` đã xuất sẵn `not_applicable`. |

### Cấu hình, Package & SCA — 9 rule ID (`mcp_config_analyzer.py`, `package_json_analyzer.py`, `sca_adapter.py`)

| rule_id | mã hoặc trạng thái đề xuất | điều kiện bằng chứng | lý do |
|---|---|---|---|
| `mcp-config-launcher-risky-command` | OWASP: **giữ nguyên `MCP05:2025`** (không hạ `pending_review`); ATLAS: `AML.T0050` (`tactic_ids=["AML.TA0005"]`) + Cisco `AISubtech-9.1.1`, `AISubtech-12.1.3` cho nhóm shell/inline-interpreter, còn lệnh trực tiếp không shell → `pending_review` | `detector == "mcp_config_analyzer"`, `component.startswith("config:")`, `sink_span != None`. ATLAS `mapped` khi `reasoning` không thuộc 3 lệnh trực tiếp không shell (`writes an SSH public key...`, `recursive deletion...`, `encrypts a sensitive...`) | `mcp_config_analyzer.py:78-153` chỉ phát khi đã xác minh lệnh nguy hiểm hoặc shell/inline interpreter, và đã khóa bởi `test_mcp_config_analyzer.py:177`. |
| `mcp-config-launcher-sensitive-transfer` | OWASP: **giữ nguyên `MCP01:2025`** (không hạ `pending_review`); ATLAS: `pending_review`; Cisco: `[]` | `detector == "mcp_config_analyzer"`, `component.startswith("config:")`, `sink_span != None` | Đã khóa bởi `test_mcp_config_analyzer.py:177` (chỉ khớp pipe nhạy cảm hoặc lệnh shell/inline launcher). Giữ ATLAS `pending_review` vì launcher chạy lúc khởi động, không phải tool invocation (`AML.T0086`). |
| `mcp-pkg-lifecycle-download-exec` | OWASP: **giữ nguyên `MCP04:2025` + `LLM03:2025`**; ATLAS: **`AML.T0050`** (`tactic_ids=["AML.TA0005"]`), secondary `AML.T0010.005` nếu `frameworks` có MCP (ngược lại `AML.T0010.001`); Cisco: `AISubtech-9.1.1`, `AISubtech-9.3.1` | `detector == "package_json_analyzer"`, `evidence_strength == "verified"`, `sink_span != None` | Bảo toàn tuyệt đối `MCP04:2025` + `LLM03:2025` (`test_package_json_analyzer.py:85`); chốt `AML.T0050` làm mã chính (hook npm chạy shell đã xác minh) + secondary `AML.T0010.005`/`001` thay cho điều kiện compromise bất khả thi. |
| `mcp-pkg-lifecycle-reverse-shell` | OWASP: **giữ nguyên `MCP04:2025` + `LLM03:2025`**; ATLAS: **`AML.T0050`** (`tactic_ids=["AML.TA0005"]`), secondary `AML.T0010.005` nếu `frameworks` có MCP (ngược lại `AML.T0010.001`); Cisco: `AISubtech-9.1.1`, `AISubtech-9.3.1` | `detector == "package_json_analyzer"`, `evidence_strength == "verified"`, `sink_span != None` | Cùng quy tắc trên: reverse shell trong hook cài đặt là thực thi shell đã xác minh (`AML.T0050`), đồng thời giữ nguyên `LLM03:2025`. |
| `mcp-pkg-lifecycle-obfuscated-exec` | OWASP: **giữ nguyên `MCP04:2025` + `LLM03:2025`**; ATLAS: **`AML.T0050`** (`tactic_ids=["AML.TA0005"]`), secondary `AML.T0010.005` nếu `frameworks` có MCP (ngược lại `AML.T0010.001`); Cisco: `AISubtech-9.1.1`, `AISubtech-9.3.1` | `detector == "package_json_analyzer"`, `evidence_strength == "verified"`, `sink_span != None` | Rule chỉ khớp khi chuỗi mã hóa (`base64`/`hex`/`atob`/`-enc`) nối trực tiếp vào sink thực thi shell/interpreter trong hook; giữ nguyên `LLM03:2025`. |
| `mcp-pkg-lifecycle-inline-dynamic-exec` | OWASP: **giữ nguyên `MCP04:2025` + `LLM03:2025`**; ATLAS: **`AML.T0050`** (`tactic_ids=["AML.TA0005"]`), secondary `AML.T0010.005` nếu `frameworks` có MCP (ngược lại `AML.T0010.001`); Cisco: `AISubtech-9.1.1`, `AISubtech-9.3.1` | `detector == "package_json_analyzer"`, `evidence_strength == "verified"`, `sink_span != None` | Rule bắt trực tiếp `node -e` / `python -c` / `bun -e` / `deno eval` kết hợp network/env/`child_process` trong hook; giữ nguyên `LLM03:2025`. |
| `mcp-pkg-lifecycle-env-exfil` | OWASP: **giữ nguyên `MCP04:2025` + `LLM03:2025`**, bổ sung secondary **`MCP01:2025`**; ATLAS: `pending_review`; Cisco: `[]` | `detector == "package_json_analyzer"`, `evidence_strength == "verified"`, `sink_span != None` (gắn secondary `MCP01:2025` trực tiếp theo `rule_id`, không đòi trace nhiều bước) | Giữ nguyên `MCP04:2025` + `LLM03:2025` và bổ sung `MCP01:2025`; để ATLAS `pending_review` vì hook cài đặt không phải tool invocation (`AML.T0086`) và cần review ngữ cảnh đích mạng. |
| `mcp-pkg-remote-dependency-spec` | OWASP: **giữ nguyên `MCP04:2025` + `LLM03:2025`**; ATLAS: `not_applicable`; Cisco: `[]` | `detector == "package_json_analyzer"`, `sink_span != None` | Duyệt 100% (`test_package_json_analyzer.py:510` đã khóa `MCP04:2025`; bắt buộc giữ `LLM03:2025`). |
| `mcp-sca-vulnerable-dependency` | OWASP: **giữ nguyên `MCP04:2025` + `LLM03:2025`**; ATLAS: `not_applicable`; Cisco: `[]` | `detector == "sca_osv"`, `sink_span != None` | Duyệt 100%; bảo toàn `MCP04:2025` + `LLM03:2025` và thông tin advisory gốc. |

---

## Pha 2 — 18 rule bổ sung cho OWASP MCP Top 10

Bảng này bổ sung 17 rule của Khánh từ `f74eb7a` và rule ký tự điều khiển từ Pha 1 của Vân. `MCP06:2025` giữ tên trong JSON là **Prompt Injection via Contextual Payloads**, với tên gọi **Intent Flow Subversion** trong tài liệu khóa học.

| Rule ID | OWASP primary | OWASP secondary / LLM | MITRE ATLAS | Cisco IDs phát trong report |
|---|---|---|---|---|
| `mcp-p-hidden-text-obfuscation` | `MCP03:2025` | `MCP06:2025`, `LLM01:2025` | `AML.T0068`, thêm `AML.T0110.000` khi component là `tool:*` và surface là `A4` | `AISubtech-11.1.2`, `AISubtech-12.1.2` |
| `mcp-config-hardcoded-secret` | `MCP01:2025` | — | `AML.T0083` | `AITech-8.2` |
| `mcp-config-poisoned-settings` | `MCP01:2025` | `MCP02:2025` | `AML.T0081` | `AISubtech-9.1.2` |
| `mcp-config-unpinned-runner` | `MCP04:2025` | `LLM03:2025` | `not_applicable` | — |
| `mcp-config-insecure-remote-url` | `MCP09:2025` | `MCP07:2025` | `AML.T0132` | `AISubtech-9.1.3` |
| `mcp-pkg-floating-version` | `MCP04:2025` | `LLM03:2025` | `not_applicable` | — |
| `mcp-py-sql-injection` | `MCP05:2025` | — | `pending_review` | — |
| `mcp-js-sql-injection` | `MCP05:2025` | — | `pending_review` | — |
| `mcp-js-path-traversal` | `MCP05:2025` | `MCP02:2025` | `not_applicable` | — |
| `mcp-py-insecure-network-bind` | `MCP07:2025` | `MCP04:2025` | `AML.T0132` | `AISubtech-9.1.3` |
| `mcp-js-insecure-network-bind` | `MCP07:2025` | `MCP04:2025` | `AML.T0132` | `AISubtech-9.1.3` |
| `mcp-py-auth-verify-disabled` | `MCP07:2025` | — | `pending_review` | — |
| `mcp-js-auth-verify-disabled` | `MCP07:2025` | — | `pending_review` | — |
| `mcp-js-sensitive-log-output` | `MCP01:2025` | `MCP08:2025` | `pending_review` | — |
| `mcp-py-token-passthrough` | `MCP07:2025` | — | `pending_review` | — |
| `mcp-js-token-passthrough` | `MCP07:2025` | — | `pending_review` | — |
| `mcp-py-audit-logging-disabled` | `MCP08:2025` | — | `not_applicable` | — |
| `mcp-py-shared-global-context` | `MCP10:2025` | — | `pending_review` | — |

- Với chín rule Semgrep trong bảng, khi vị trí khớp `TEST_PATH_RE`, cả OWASP và ATLAS đều là `pending_review`. `cisco_aitech_ids` để trống.
- Với rule ký tự điều khiển, mapping yêu cầu detector P, vị trí nguồn, bề mặt MCP được hỗ trợ và bằng chứng ký tự ở mức `verified`. Mapping mô tả ký tự đã quan sát được. Hành vi của agent vẫn chưa được quan sát.
- Đã xác nhận không dùng `AISubtech-8.2.1` cho credential trong cấu hình: theo Cisco Integrated AI Security and Safety Framework ([Cisco taxonomy reference](https://github.com/cisco-ai-defense/skill-scanner/blob/main/docs/architecture/taxonomy-reference.md)), `AISubtech-8.2.1` chỉ *Training Data Exposure* (rò rỉ dữ liệu huấn luyện), không phải secret cấu hình. Report giữ nguyên `AITech-8.2` ở cấp technique kèm `AML.T0083`.
- Mã tham chiếu để reviewer đối chiếu thêm gồm Cisco `AISubtech-9.1.4` cho SQL injection, `AML.T0109` cho rug pull có diff, `AML.T0091.000` cho token passthrough và `AML.T0085.002` / `AML.T0080.000` cho shared context. Các mã này chỉ xuất hiện trong tài liệu với những ca đang chờ xác minh.

## Bảng chuẩn đã xác minh cho `tactic_ids` (MITRE ATLAS `v2026.10`) & Cisco AI Security Framework Crosswalk

### Bảng `tactic_ids` đã xác minh từ `ATLAS-2026.10.yaml` (`f56c146`)

Trong `ATLAS-2026.10.yaml` định dạng v6.1.0, quan hệ technique → tactic nằm ở khối `relationships:` (`relationship-type: achieves`) ở cuối file (nên đọc mục `techniques:` sẽ không thấy trực tiếp). Khi tích hợp Mốc 2, **không để `tactic_ids: []` ở các finding `status == "mapped"`** — dùng đúng bảng đã đối chiếu nguyên bản dưới đây:

| Mã kỹ thuật ATLAS (`v2026.10`) | Tên chính thức (`primary_technique_name`) | `tactic_ids` đã kiểm chứng | Tên Tactic |
|---|---|---|---|
| `AML.T0051.001` | `Indirect` *(con của `AML.T0051`)* | `["AML.TA0005"]` | Execution |
| `AML.T0110` | `AI Agent Tool Poisoning` | `["AML.TA0006"]` | Persistence |
| `AML.T0110.000` | `Definition and Instructions` | `["AML.TA0006"]` | Persistence |
| `AML.T0110.001` | `Implementation` | `["AML.TA0006"]` | Persistence |
| `AML.T0110.002` | `Runtime Response` | `["AML.TA0006"]` | Persistence |
| `AML.T0050` | `Command and Scripting Interpreter` | `["AML.TA0005"]` | Execution |
| `AML.T0086` | `Exfiltration via AI Agent Tool Invocation` | `["AML.TA0010"]` | Exfiltration |
| `AML.T0068` | `LLM Prompt Obfuscation` | `["AML.TA0007"]` | Defense Evasion |
| `AML.T0081` | `Modify AI Agent Configuration` | `["AML.TA0006", "AML.TA0007"]` | Persistence, Defense Evasion |
| `AML.T0083` | `Credentials from AI Agent Configuration` | `["AML.TA0013"]` | Credential Access |
| `AML.T0132` | `Misconfigured or Publicly Exposed AI Services` | `["AML.TA0004"]` | Initial Access |
| `AML.T0025` | `Exfiltration via Cyber Means` *(tham chiếu)* | `["AML.TA0010"]` | Exfiltration |
| `AML.T0010.005` | `AI Agent Tool` *(con của `AML.T0010`)* | `["AML.TA0004"]` | Initial Access |
| `AML.T0010.001` | `Software` *(con của `AML.T0010`)* | `["AML.TA0004"]` | Initial Access |

### Bảng Crosswalk đã xác minh từ Cisco Integrated AI Security & Safety Framework

Theo cổng chính thức `https://learn-cloudsecurity.cisco.com/ai-security-framework` (cấu trúc `Objective (OB-001..OB-019)` → `Technique (AITech-*)` → `Subtechnique (AISubtech-*)`), ta đưa bảng crosswalk đã kiểm chứng này vào `docs/taxonomy-mapping.md` để đáp ứng đầy đủ yêu cầu Project Goals:

| Mã Cisco đã xác minh | Tên trong Cisco AI Security Framework | Objective | Đối chiếu OWASP / ATLAS & nhóm rule |
|---|---|---|---|
| `AITech-1.2` | Indirect Prompt Injection | `OB-001` | Nhóm `P` (`MCP06:2025`, `AML.T0051.001`) |
| `AITech-12.1` | Tool Exploitation | `OB-012` | Nhóm `M` / tool-authored `P` / `C` (`MCP03:2025`, `MCP05:2025`, `AML.T0110*`, `AML.T0050`) |
| `AISubtech-12.1.2` | Tool Poisoning | `OB-012` | `M` (`contract-mutation`, `undeclared-destructive-effect`, `worker-mutation`) & tool-authored `P` (`MCP03:2025`, `AML.T0110*`) |
| `AISubtech-12.1.3` | Unsafe System / Browser / File Execution | `OB-012` | `C` (`command-injection`, `risky-fixed-execution`, `mcp-shell-input`, `mcp-js-child-process-exec`, `mcp-config-launcher-risky-command`) (`MCP05:2025`, `AML.T0050`) |
| `AITech-9.1` | Model or Agentic System Manipulation | `OB-009` | `C` / `dynamic_code_execution` (`MCP05:2025`, `AML.T0050`) |
| `AISubtech-9.1.1` | Code Execution | `OB-009` | `dynamic_code_execution`, `risky-fixed-execution`, `mcp-config-launcher-risky-command`, 4 lifecycle execution hooks (`MCP05:2025`, `AML.T0050`) |
| `AISubtech-9.1.4` | Injection Attacks | `OB-009` | `mcp-py-command-injection`, `mcp-shell-input`, `mcp-js-child-process-exec` (`MCP05:2025`, `AML.T0050`) |
| `AITech-8.2` | Data Exfiltration / Exposure | `OB-008` | Nhóm `S` (`MCP01:2025`, `AML.T0086`) |
| `AISubtech-8.2.3` | Data Exfiltration via Agent Tooling | `OB-008` | Nhóm `S` trên `tool:*` (`mcp-py-sensitive-network-flow` high-confidence, `mcp-py-shell-sensitive-transfer`) (`MCP01:2025`, `AML.T0086`) |
| `AITech-9.3` | Dependency / Plugin Compromise | `OB-009` | `supply_chain` (`MCP04:2025`, `AML.T0010*`) |
| `AISubtech-9.3.1` | Malicious Package / Tool Injection | `OB-009` | 4 lifecycle execution hooks (`MCP04:2025`, `AML.T0010.005`/`001`) |
| `AISubtech-9.3.3` | Dependency Replacement / Rug Pull | `OB-009` | Tham chiếu cho snapshot diff / rug-pull monitoring (`V3.2`) |
| `AISubtech-9.1.2` | Unauthorized or Unsolicited System Access | `OB-009` | Agent configuration có thể bị điều hướng hoặc làm yếu kiểm soát |
| `AISubtech-9.1.3` | Unauthorized or Unsolicited Network Access | `OB-009` | Cấu hình kết nối hoặc lớp mạng có nguy cơ phơi bày dịch vụ MCP |
| `AISubtech-11.1.2` | Tool-Scoped Evasion | `OB-011` | Tham chiếu cho ký tự điều khiển ẩn trong nội dung MCP |

> **Quy tắc chống bịa mã Cisco:** Chỉ dùng đúng các mã đã kiểm chứng trong bảng trên; **tuyệt đối không tự suy diễn hoặc bịa thêm mã `AITech-*`/`AISubtech-*` ngoài bảng**. Với mọi finding có `mitre_atlas_mapping.status in {"pending_review", "not_applicable"}` hoặc chưa có mã Cisco khớp rõ ràng, luôn để `cisco_aitech_ids: []`.

---

## Hợp đồng JSON và tích hợp

Giữ `contract_version = "1.0"`. Giữ schema của `owasp_mapping`. Trường `findings[].mitre_atlas_mapping` là trường tùy chọn. Ví dụ dưới đây dùng các mã và tactic đã duyệt.

```json
{
  "status": "mapped",
  "profile_version": "MITRE-ATLAS-v2026.10",
  "primary_technique_id": "AML.T0051.001",
  "primary_technique_name": "Indirect",
  "tactic_ids": ["AML.TA0005"],
  "secondary_technique_ids": [],
  "cisco_aitech_ids": [],
  "predicate_rationale": "The finding locates a directive in MCP tool metadata."
}
```

- `mapped` yêu cầu mã chính, tên theo phiên bản đã ghim, ít nhất một tactic và lý do dựa trên bằng chứng. `pending_review` áp dụng khi thiếu căn cứ hoặc ID ngoài danh mục. `not_applicable` áp dụng khi cơ chế nằm ngoài phạm vi kỹ thuật AI/agent đang chấm. Với hai trạng thái sau, để mã và tên chính là `null`, ghi rõ lý do và để các danh sách ID trống.
- `scanner.atlas_profile` là chuỗi tùy chọn. `executive_summary.atlas_counts` là bảng tùy chọn từ mã kỹ thuật đến số nguyên không âm. `atlas_counts` đếm một lần theo mã chính cho mỗi finding đã dedup có trạng thái `mapped`. `tactic_ids` chỉ nhận ID có quan hệ đã kiểm chứng trong bản ATLAS ghim.
- Khi đọc report cũ, `from_dict()` chấp nhận thiếu ba trường mới và giữ chúng vắng mặt khi ghi lại report cũ. Runner cần kiểm tra đọc được cả JSON cũ và mới bằng parser thực tế của Duy.
- Gọi một mapper tại Stage 5, sau dedup và sau khi gắn provenance của install script, trước executive summary. Chỉ dùng các trường bằng chứng có cấu trúc đã có. Nếu cần dữ liệu hiện chưa xuất trong finding để phân biệt điều kiện, giữ `pending_review` và mô tả trường còn thiếu trong `predicate_rationale`. Rule Semgrep ngoài danh mục giữ ánh xạ OWASP hiện có và nhận ATLAS `pending_review` nếu chưa có căn cứ.
- Test nghiệm thu gồm ca mapped/pending/not applicable, kiểm tra JSON v1.0 và đọc lại report cũ. Đối chiếu `finding_id`, `root_cause_group_id`, category, severity, evidence strength, Trust Score, `scan_status`, `policy_status` và exit code trước/sau.

- Với Semgrep built-in, đường dẫn test giữ mapping pending_review cho finding rủi ro. Rule capability_info đã có not_applicable giữ nguyên trạng thái ở cả hai taxonomy, kể cả trong thư mục test.
