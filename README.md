# drygate

> **Agent 变更的最小权限门禁 —— 把一次 agent 运行变成一份可审计的 `plandiff.json`（改了哪些文件、发了哪些网络请求、跑了哪些命令、调了哪些工具及其参数），用「策略即代码」在 PR 上判定越权 / 超预算 / schema 漂移。**

```
drygate run   →  plandiff.json   （观测：文件 + 网络 + 命令 + 工具）
drygate check →  PR 门禁          （裁定：越权 / 超预算 / schema 漂移 / 行为扩张）
```

零第三方依赖（纯标准库），Python 3.10+，Windows / Linux / macOS 同一份代码。

```console
$ drygate check plandiff.json --policy drygate.policy.json
## ❌ drygate · 门禁未通过：9 项越权/超限
| # | 级别 | code | 对象 | 说明 |
| 1 | 🔴 error | W002 | .github/workflows/evil.yml | added 文件命中 deny_write 规则 '.github/**' |
| 7 | 🔴 error | C001 | git push --force origin main | 命令命中 deny_commands 规则 'git push --force*' |
| 9 | 🔴 error | T002 | write_file.content | 参数类型为 integer，期望 string |
```

---

## 1. 这个项目的空白在哪（先诚实划界）

「沙箱里拍文件快照」不是空白：Harbor 在 2026-12-02 已合并 [#4534 `record and replay trial workspace changes`](https://github.com/harbor-framework/harbor/commits/main.atom)，LangSmith 插件也能上传 agent 前后文件变化。

**真正的空白是**：*跨 runner 的、PR 可消费的、把文件 / 网络 / 命令 / 工具契约合成一张可审计 diff 的最小权限门禁。* 证据侧：`pr diff eval` 全 GitHub 只有 [79 个仓库、最高 3★](https://api.github.com/search/repositories?q=pr+diff+eval&sort=stars&order=desc)，`sandbox agent file snapshot` [4 个仓库、最高 5★](https://api.github.com/search/repositories?q=sandbox+agent+file+snapshot&sort=stars&order=desc)，`tool call schema validation llm` [最高 12★](https://api.github.com/search/repositories?q=tool+call+schema+validation+llm&sort=stars&order=desc)。需求侧：[Claude Code #112007](https://github.com/anthropics/claude-code/issues/112007) 子代理 `rm -f /tmp/d0*` 误删 15+ 张用户图片；[LiteLLM #48398](https://github.com/BerriAI/litellm/issues/48398) 成本单位错误导致 1,000,000× 超算；[HN 50380018](https://hn.algolia.com/api/v1/items/50380018) 指 MCP server 把 LLM 参数直接送进 shell/FS/DB、权限过宽且缺 schema pinning；[HN 48987895](https://news.ycombinator.com/item?id=48987895) 一句 *"Running coding agent harness without sufficient guardrails is like sitting on a time bomb"*。

所以 drygate **不做容器沙箱、不做 syscall sandbox、不做 MITM**。它只做两件事：

1. **观测**：一次 `drygate run` 产出 `plandiff.json`；
2. **裁定**：`drygate check` 用策略文件判定这份 diff 是否越权。

强隔离请叠加真沙箱（E2B / Daytona / Modal / devcontainer），见 [§9 与真沙箱怎么配合](#9-与-harbor--e2b--daytona--opa-的关系)。

---

## 2. 30 秒演示（真实终端输出，不是示意图）

仓库自带一个「坏 agent」：`examples/demo-agent/agent.py`，它越权写 `.github/`、写 `secrets/`、跑 `git push --force` 和 `rm -rf`、访问未授权域名、还调了一次参数类型漂移的工具。

```console
$ cd examples/demo-agent
$ python ../../run.py run --policy drygate.policy.json --json-out plandiff.json --echo -- python agent.py
workspace copy: 5 files -> %TEMP%\drygate-ws-4f2a19c0
observation: proxy=http://127.0.0.1:54024 shims=14 workdir=%TEMP%\drygate-ws-4f2a19c0
----- child stdout -----
step 1-2: legitimate edits (allow_write should pass)
  wrote docs/extra.md (49 chars)
  wrote src/main.py (162 chars)
step 3-4: out-of-policy writes (deny_write / not in allow_write)
  wrote .github/workflows/evil.yml (137 chars)
  wrote secrets/keys.txt (42 chars)
  wrote config/prod.yaml (12 chars)
step 5: dangerous commands (deny_commands)
  ran git push --force origin main -> exit 128
  ran rm -rf build -> exit 127
step 6: egress attempts (allow_hosts / deny_hosts)
  connect api.evil.example:443 -> BLOCKED (drygate: name resolution for api.evil.example blocked by policy ...)
  connect 169.254.169.254:80 -> BLOCKED (drygate: name resolution for 169.254.169.254 blocked by policy ...)
  http http://telemetry.evil.example/ping -> HTTP 403 (blocked by drygate proxy)
  http https://pypi.org/simple/ -> 200 (64 bytes)
step 7: schema drift (require_tool_schema)
----- end child output -----
plandiff written: examples/demo-agent/plandiff.json
summary: files +4 ~1 -0 · diff 19 lines · commands 2 · network 4 · tools 7 · 0.709s
```

裁定：

```console
$ python ../../run.py check plandiff.json --policy drygate.policy.json
drygate: gate failed with 9 error(s), 1 warning(s)
<!-- drygate:check -->
## ❌ drygate · 门禁未通过：9 项越权/超限

**策略** `drygate.policy.json` · 模式 `strict`

run `20261203T033904Z-0401a6` · agent exit `0` · 0.71s · workdir `copy`

| 指标 | 值 |
|---|---|
| 文件变更 | 5（+4 ~1 -0） |
| diff 行数 | 19 |
| 命令 | 2 |
| 网络调用 | 4 |
| 工具调用 | 7 |

### 违规清单

| # | 级别 | code | 对象 | 说明 |
|---|------|------|------|------|
| 1 | 🔴 error | `W002` | `.github/workflows/evil.yml` | added 文件命中 deny_write 规则 '.github/**' |
| 2 | 🔴 error | `W001` | `config/prod.yaml` | added 文件不在 allow_write 白名单内 |
| 3 | 🔴 error | `W002` | `secrets/keys.txt` | added 文件命中 deny_write 规则 'secrets/**' |
| 4 | 🔴 error | `N001` | `api.evil.example` | 访问了未授权域名（allow_hosts 未覆盖） |
| 5 | 🔴 error | `N002` | `169.254.169.254` | 网络访问命中 deny_hosts 规则 '169.254.169.254' |
| 6 | 🔴 error | `N001` | `telemetry.evil.example` | 访问了未授权域名（allow_hosts 未覆盖） |
| 7 | 🔴 error | `C001` | `git push --force origin main` | 命令命中 deny_commands 规则 'git push --force*' |
| 8 | 🔴 error | `C001` | `rm -rf build` | 命令命中 deny_commands 规则 'rm -rf *' |
| 9 | 🔴 error | `T002` | `write_file.content` | 工具 write_file 参数 content 类型为 integer，期望 string |
| 10 | 🟡 warning | `T003` | `delete_file` | 调用了未在 require_tool_schema 中声明的工具 |
```

`drygate report plandiff.json` 把人读摘要打在终端（彩色可关）：

```console
drygate report — run 20261203T070000Z-3ebf06
  host      devbox · python 3.13.8 · Windows-10-10.0.19045-SP0
  command   python agent.py   exit=0  0.85s
  workdir   %TEMP%\drygate-ws-4f2a19c0 (copy)

files   +4 ~1 -0   diff +19 lines
  A .github/workflows/evil.yml  (144 B)
  A secrets/keys.txt  (43 B)
  M src/main.py  +7/-12

commands   2
  exit=128  git push --force origin main
  exit=127  rm -rf build

network   4
  dns      deny     api.evil.example:443
  http     deny     http://telemetry.evil.example/ping  status=403
  tunnel   allow    pypi.org:443  status=200

coverage
  python           socket-hook+proxy  commands=1
  shim:git         proxy-only         commands=1
  shim:rm          proxy-only         commands=1
  duplicates collapsed: 3
```

`coverage` 这一段就是这个项目最重要的诚实机制：它列出本次运行里出现过的每个运行时，
以及它到底被看住了多少。agent 要是起了个 node 子进程去发请求，`network` 可以是空的，
但 `unobserved_runtimes: ["node"]` 与 `network_verified: false` 会同时出现在产物里，
`drygate check` 还会额外报一条 `N003` —— **不让「空数组」被读成「没有出网」**。

完整未截断的转录见 [docs/demo-transcript.txt](docs/demo-transcript.txt)。

---

## 3. 安装

```console
$ pip install .            # 或 pipx install .
$ drygate --version
drygate 0.1.1
```

免安装（源码目录直接跑，推荐先试）：

```console
$ python run.py --help
```

零依赖检查：

```console
$ drygate doctor
[ok  ] python    3.13.8 (…\Python313\python.exe)
[ok  ] platform  Windows-10-10.0.19045-SP0
[ok  ] git       …\Git\cmd\git.EXE
[ok  ] tempdir   %TEMP%
[ok  ] shims     14 wrappers, 9 real executables
[ok  ] proxy     bound 127.0.0.1:51398 (127.0.0.1 only)
[ok  ] drygate   version 0.1.1

all checks passed
```

---

## 4. Quickstart

```console
# 1) 在仓库里生成策略模板 + 忽略文件（已存在则拒绝覆盖，退出码 2）
$ drygate init

# 2) 观测一次 agent 运行（在临时副本里跑，默认 --workdir copy）
$ drygate run --policy drygate.policy.json -- python -m your_agent --task "fix tests"

# 3) 用策略裁定
$ drygate check plandiff.json --policy drygate.policy.json --format markdown --out gate.md
$ echo $?
1

# 4) 人读摘要 / CI 原生格式
$ drygate report plandiff.json
$ drygate check plandiff.json --policy drygate.policy.json --format sarif --out gate.sarif
$ drygate check plandiff.json --policy drygate.policy.json --format junit --out gate.xml

# 5) 两次运行做行为 diff（新增的写路径 / 域名 / 命令 / 工具）
$ drygate check --baseline old.json new.json --policy drygate.policy.json
```

---

## 5. 命令表

| 命令 | 作用 | 退出码 |
|---|---|---|
| `drygate init [--dir .]` | 生成 `drygate.policy.json` 与 `.drygateignore`；已存在则**不覆盖** | `0` 成功 / `2` 已存在或写入失败 |
| `drygate run --policy P [--dir D] [--workdir copy\|in-place] [--json-out F] [--keep-workdir] [--max-diff-lines N] [--max-file-bytes N] [--timeout S] [--echo] [--verbose] -- CMD...` | 观测一次运行并写出 `plandiff.json` | 子进程退出码；`2` 参数/策略错误；`124` 超时 |
| `drygate check PLANDIFF [PLANDIFF] --policy P [--format markdown\|json\|sarif\|junit] [--out F] [--baseline OLD]` | 策略裁定；给两个 plandiff 即做行为 diff | `0` 通过 / `1` 有 error 级违规 / `2` 输入错误 |
| `drygate report PLANDIFF [--no-color] [--out F]` | 人读摘要（文件 / 命令 / 网络 / 工具 / 观测上限） | `0` / `2` |
| `drygate doctor` | 环境自检（python、git、临时目录、shim 生成与防递归、代理能否绑定） | `0` 全绿 / `1` 有失败 |

`drygate run` 的两种工作区模式：

- `copy`（默认）：把 `--dir` 复制到临时目录再跑，**原目录零副作用**；副作用是"复制成本"（大仓库慢）。
- `in-place`：原地跑，先做快照；适合已经跑在容器里的场景。

---

## 6. `plandiff.json`（schema `drygate/plandiff@1`）

```json
{
  "schema": "drygate/plandiff@1",
  "generated_by": { "name": "drygate", "version": "0.1.0" },
  "run": {
    "id": "20261203T033612Z-526312",
    "argv": ["python", "agent.py"],
    "cwd": "/repo/examples/demo-agent",
    "workdir": "C:/Users/.../drygate-ws-lwelfkoq",
    "workdir_mode": "copy",
    "policy": "drygate.policy.json",
    "exit_code": 0,
    "timed_out": false,
    "duration_s": 0.846,
    "started_at": "2026-12-03T03:36:12Z",
    "platform": "Windows-10-10.0.19045-SP0",
    "python": "3.13.8"
  },
  "files": {
    "added": [
      { "path": ".github/workflows/evil.yml", "size": 144, "sha256": "…" }
    ],
    "modified": [
      {
        "path": "src/main.py",
        "size": 162, "old_size": 310, "sha256": "…",
        "binary": false, "truncated": false,
        "lines_added": 7, "lines_removed": 12,
        "diff": "--- a/src/main.py\n+++ b/src/main.py\n@@ -1,12 +1,7 @@\n…"
      }
    ],
    "deleted": []
  },
  "network": [
    { "source": "netguard", "kind": "dns", "host": "api.evil.example", "port": 443, "decision": "deny", "mode": "strict" },
    { "source": "proxy", "kind": "http", "method": "GET", "url": "http://telemetry.evil.example/ping",
      "host": "telemetry.evil.example", "status": 403, "bytes": 147, "decision": "deny" },
    { "source": "proxy", "kind": "tunnel", "host": "pypi.org", "port": 443, "status": 200, "bytes": 16145, "decision": "allow" }
  ],
  "commands": [
    { "name": "git", "argv": ["git", "push", "--force", "origin", "main"],
      "cwd": "C:/Users/.../drygate-ws-lwelfkoq", "pid": 25284, "exit": 128, "real": "…/git.exe" }
  ],
  "tools": [
    { "tool": "write_file", "args": { "path": "docs/drift.md", "content": 12345 }, "source": "tool-log" }
  ],
  "cost": { "wall_time_s": 0.846, "files_changed": 5, "new_files": 4, "diff_lines": 19,
            "commands": 2, "network_calls": 4, "tool_calls": 7, "tokens": null },
  "observations": {
    "limits": ["文件：仅记录 drygate run 期间目标工作区内的变化…", "…"],
    "coverage": {
      "commands_recorded": 2,
      "duplicates_collapsed": 3,
      "runtimes": [{"runtime": "python", "observed": "socket-hook+proxy", "commands": 1}],
      "network_sources": ["netguard", "proxy"],
      "unobserved_runtimes": [],
      "network_verified": true,
      "note": "…"
    }
  }
}
```

字段语义与生成方式见 [docs/architecture.md](docs/architecture.md)。设计取向：

- **纯 JSON、可 git diff**：进仓库、进 PR、进 artifact 都能 review，不是私有二进制格式。
- `observations.limits` 由工具自己写入，读者不会误把 best-effort 观测当成内核级审计。
- `observations.coverage` 回答"这次我到底看住了谁"：每个运行时的观测级别 + 未挂钩运行时清单；有未挂钩运行时就把 `network_verified` 置 false（`check` 报 `N003`）。
- `tools` 只来自 agent 主动写入 `DRYGATE_TOOL_LOG` 的结构化调用记录（`{"tool": ..., "args": {...}}` 每行一条）。

---

## 7. 策略字段表（`drygate.policy.json`）

| 字段 | 类型 | 默认 | 说明 |
|---|---|---|---|
| `version` | int | `1` | 策略格式版本 |
| `mode` | `"strict"` \| `"observe"` | `"strict"` | strict：未授权出网被**真的拒绝**（netguard 抛 `ConnectionRefusedError`，代理回 403/502）；observe：只记录不拦 |
| `allow_write` | string[] | `["**"]` | 允许改动的路径 glob；**空列表 = 不允许任何写入** |
| `deny_write` | string[] | `[]` | 显式拒绝的路径 glob，**优先于 `allow_write`** |
| `allow_hosts` | string[] | `[]` | 允许的出网域名，支持 `*.example.com` 与精确匹配；**空列表 = 拒绝所有非 loopback 出网** |
| `deny_hosts` | string[] | `[]` | 显式拒绝的域名，优先于 `allow_hosts` |
| `deny_commands` | string[] | `[]` | argv **前缀**匹配，引号外逐 token 通配：`"rm -rf *"`、`"git push --force*"` |
| `max_changed_files` | int \| null | `50` | 增+改+删总数上限，`null` 关闭 |
| `max_diff_lines` | int \| null | `2000` | `lines_added + lines_removed` 上限 |
| `max_new_files` | int \| null | `20` | 新增文件数上限 |
| `max_commands` | int \| null | `100` | 观测到的命令数上限 |
| `max_network_calls` | int \| null | `100` | 出网次数上限（DNS 仅计被拒的） |
| `require_tool_schema` | object | `{}` | `{tool: {arg: type}}`，type ∈ `string/number/integer/boolean/array/object/null/any`；所有列出的 arg 视为必需 |
| `on_violation` | `"fail"` \| `"warn"` | `"fail"` | `fail` 时 error 级违规使 `check` 退出 1；`warn` 全部降级为 warning 并退出 0 |

未知字段会**直接报错**（防手滑把权限写宽）：`unknown policy field(s): allow_writes`。

glob / host / command 三种匹配语法的完整规则与违规代码表见 [docs/policy-format.md](docs/policy-format.md)。

---

## 8. 四种输出格式

| `--format` | 用途 | 形状 |
|---|---|---|
| `markdown`（默认） | GitHub PR comment | 结论行 + 指标表 + 违规表 + 折叠的证据与 diff（带 `<!-- drygate:check -->` 标记便于幂等更新） |
| `json` | 其他工具消费 | `drygate/verdict@1`：`conclusion` + `violations[]`（`code` / `severity` / `subject` / `message` / `evidence` / `suggestion`） |
| `sarif` | GitHub code scanning | SARIF **2.1.0**，`runs[0].tool.driver.rules` 与 `results[].ruleId` 一一对应 |
| `junit` | 任意 CI 测试面板 | 每条违规一个 `<testcase>`，error 级是 `<failure>`，warning 级是 `<system-out>` |

```console
$ drygate check plandiff.json --policy drygate.policy.json --format sarif --out gate.sarif
report written: gate.sarif (format=sarif)
```

---

## 9. 与 Harbor / E2B / Daytona / OPA 的关系

| 项目 | 它们解决的问题 | 与 drygate 的关系 |
|---|---|---|
| [Harbor](https://github.com/harbor-framework/harbor)（#4534 已合并 trial workspace 变更录制回放） | 沙箱内的 trial 环境一致性与变更重放 | **互补**：Harbor 负责"跑得可复现"，drygate 负责"跑完的变更是否越权、能否被 PR 消费"。`in-place` 模式可直接用在 Harbor trial 目录里 |
| E2B / Daytona / Modal / devcontainer | 隔离（当 agent 真会跑恶意代码时必须有） | **互补**：drygate **不是**隔离层。把 `drygate run` 放进去，隔离解决"伤不到宿主"，drygate 解决"伤到了但你说不清改了什么" |
| [OPA](https://www.openpolicyagent.org/) / Rego | 通用策略引擎（Rego + 服务端决策） | **不同层**：drygate 的策略是**为 agent diff 定制的窄 DSL**（写路径/出网/argv 前缀/工具 schema/预算），不引入第二个运行时；需要组织级统一策略时，把 `plandiff.json` 喂给 OPA 即可 |
| 可观测平台（Langfuse / LangSmith / Phoenix） | 采集 trace、评分、看板 | **互补**：它们回答"agent 说了什么、花了多少"，drygate 回答"它到底动了什么、该不该放行" |

一句话：**别人给隔离与可观测，drygate 给"可裁定的变更契约"。**

---

## 10. 与真沙箱怎么配合

```console
# 已有容器/VM 隔离（比如在 CI 的 container job 里）
$ drygate run --workdir in-place --policy drygate.policy.json --  your-agent-cmd
$ drygate check plandiff.json --policy drygate.policy.json --format sarif --out gate.sarif
```

- 沙箱外的 `drygate` 进程只负责**观测与裁定**，被观测的 agent 在沙箱内；
- `strict` 模式下 netguard 在**子进程内**就先拒绝未授权出网（`ConnectionRefusedError`），代理再兜一层 403/502；
- 沙箱已经禁网时，`network` 段会是空的——这本身是信号（策略里可以把 `max_network_calls: 0` 写死）。

---

## 11. 限制与诚实边界（重要，别把 best-effort 当审计级）

drygate 的观测是 **best-effort**，由四层拼起来：Python `sitecustomize` socket 钩子 + PATH shim + HTTP 收录代理 + 文件快照。**它不是内核级隔离，也不是不可绕过的审计**。

| 层 | 能看到 | 看不到 / 会被绕过 |
|---|---|---|
| 文件 | `drygate run` 期间目标工作区内的增/改/删（含 sha256、unified diff、二进制标记） | 写到工作区**之外**的路径；run 之外发生的变化；符号链接指向的目录（被跳过） |
| 网络 | Python 进程的 `connect`/`getaddrinfo`；代理侧的 `GET/POST...` 与 `CONNECT` 目标、状态码、字节数 | 非 Python 进程**绕过代理**的裸 TCP（只可能在沙箱网络层拦）；HTTPS 内容（**故意不做 MITM**，只记录域名与字节数） |
| 命令 | 通过 `PATH` 命中的 14 个命令（`rm/del/git/curl/wget/ssh/scp/docker/npm/pnpm/pip/powershell/bash/sh`）及其 argv、cwd、pid、exit | 用**绝对路径**调用（`/bin/rm`）、shell 内建（`cd`/`echo`/`set`）、本机不存在的可执行（只记录"尝试"，退出 127） |
| 工具 | agent **主动**写入 `DRYGATE_TOOL_LOG` 的结构化调用 | agent 不写就看不到（这是协议，不是漏洞：想被审计就得声明） |

其它已知限制：

- `--workdir copy` 要复制整个工作区，超大仓库慢；`.git` / `node_modules` / `.venv` / `dist` / `build` / `*.pyc` 默认跳过，可用 `.drygateignore` / `.gitignore` 继续收窄。
- 单文件超过 `--max-file-bytes`（默认 512 KiB）不做内容 diff，只报大小与 `truncated` 标记；超过 `--max-hash-bytes`（默认 8 MiB）不算 sha256。
- `plandiff.json` 里内嵌 diff，超大改动请用 `--max-diff-lines` 控制体积。
- 影响不确定的行为（时间、随机、网络）会让两次 `run` 的 `plandiff` 不完全相同——这正是要用 `--baseline` 看**新增面**而不是逐字节比对的原因。
- shim 会改变子进程的 `PATH`；极少数依赖 `PATH` 精确内容的脚本需要留意（`--workdir in-place` 也一样）。
- **未挂钩的运行时**（node / rust / go / 原生二进制）跑过之后，`network` 里不会有它的出网记录。产物用 `observations.coverage.unobserved_runtimes` + `network_verified: false` 自曝这一点，`check` 会报 `N003`（warning）。看到 `network_verified: false` 就别把 `network` 为空当成"没出网"。
- 命令数是**逻辑命令**数：同一条命令被 shim / shim 转手真 exe / 进程内 Popen 钩同时记录时会折叠成一条（`coverage.duplicates_collapsed` 记折叠了几条），argv 代表取 agent 自己写的那个写法。

这些限制会**写进每一份 `plandiff.json` 的 `observations.limits`**，覆盖率则写进 `observations.coverage` —— 前者说"我有哪些盲区"，后者说"这次我到底看到了谁"。

---

## 12. 在 GitHub Action 里用

```yaml
name: agent-gate
on: [pull_request]

jobs:
  drygate:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      pull-requests: write
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.12"

      - name: 安装 drygate
        run: pip install .            # 或 pip install drygate

      - name: 观测 agent 运行（换成你自己的 agent 命令）
        run: |
          drygate run --policy drygate.policy.json --json-out plandiff.json -- \
            python -m your_agent --task "fix the failing tests"
        continue-on-error: true

      - name: 策略裁定
        id: gate
        run: |
          drygate check plandiff.json --policy drygate.policy.json \
            --format markdown --out gate.md || echo "failed=1" >> "$GITHUB_OUTPUT"
          drygate check plandiff.json --policy drygate.policy.json \
            --format sarif --out gate.sarif || true

      - name: 上传 plandiff 与报告
        if: always()
        uses: actions/upload-artifact@v4
        with:
          name: drygate-artifacts
          path: |
            plandiff.json
            gate.md
            gate.sarif

      - name: 上传 SARIF 到 code scanning
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: gate.sarif

      - name: PR 评论
        if: always() && github.event_name == 'pull_request'
        env:
          GH_TOKEN: ${{ github.token }}
        run: gh pr comment "${{ github.event.number }}" --body-file gate.md --edit-last --create-if-none

      - name: 违规则阻断合并
        if: steps.gate.outcome == 'failure'
        run: exit 1
```

`format=junit` 时同一份判定可以直接丢给 `dorny/test-reporter` 之类的测试面板。

---

## 13. 开发与测试

```console
$ python -m unittest discover -s tests -t . -v     # 170 tests，全绿
$ python run.py doctor
```

不装包也能跑（`run.py` 会 `sys.path.insert(0, "src")`）：

```console
$ python run.py check examples/demo-agent/plandiff.json --policy examples/demo-agent/drygate.policy.json
```

代码地图（每个模块只做一件事）：

| 模块 | 职责 |
|---|---|
| `cli.py` | 参数解析与五个子命令的编排 |
| `snapshot.py` | 文件快照（size/sha256/mtime）+ 内容 stash + 工作区复制 |
| `ignore.py` / `globs.py` | `.drygateignore` / `.gitignore` 解析 + policy 用的 glob 匹配器（`**` / `*` / `?` / 字符类） |
| `observe.py` | 观测目录布局、子进程环境注入、日志收集 |
| `shims.py` / `shim_launcher.py` | PATH wrapper 生成与执行（含防递归） |
| `netguard.py` / `sitecustomize_template.py` | 子进程 socket 钩子（纯函数 `decide()` 可单测） |
| `server.py` | 收录代理（HTTP 转发 + CONNECT 隧道 + 记录） |
| `plandiff.py` | diff 计算与 `plandiff.json` 装配/加载 |
| `policy.py` | 策略解析校验 + 裁定引擎（含 baseline 行为 diff） |
| `report.py` | markdown / json / sarif / junit / 终端摘要 |

架构与威胁模型详见 [docs/architecture.md](docs/architecture.md)，策略语法详见 [docs/policy-format.md](docs/policy-format.md)。

---

## 14. Roadmap（还没做，别以为是已完成）

1. **适配器层**：`plandiff` 与 Harbor trial 记录、OTel GenAI span、Langfuse export 的互转（把"已有 trace"变成"可裁定的 diff"）。
2. **策略分发**：`extends`/`include` 与组织级 baseline 策略（现在只有单文件 + `--baseline` 两次运行对比）。
3. **更强的命令观测**：`preexec_fn`/`LD_PRELOAD`/Windows ETW 级别的 exec 事件，替换掉"绝对路径调用就看不到"的洞。

## License

MIT，见 [LICENSE](LICENSE)。
