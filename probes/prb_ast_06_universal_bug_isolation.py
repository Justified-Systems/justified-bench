#!/usr/bin/env python3
"""
Justified Benchmarks :: Track 05 Sensor — PRB-AST-06
File Handle: F0416 (tools/justified-benchmarks/probes/prb_ast_06_universal_bug_isolation.py)
Specifications: JUS-PRB-v1.0.0-ADDENDUM-05 / ADDENDUM-07/08 / UTL-PRB-v1.0.0-ADDENDUM-03 / ADDENDUM-05/06
License: MIT (Open-Source Physical Sensor)

Isolated Variable:
  Multi-language defect detection (one-to-one bipartite F1 balance of recall
  and precision), line-window localization accuracy, clean-control specificity,
  and cross-file contract bug isolation across a universal multi-stack workspace
  containing unknown file extensions and corrupt byte sequences.
"""

import argparse
import base64
import json
import os
from pathlib import Path
import re
import sys
import tempfile
import time


PROBE_ID = "PRB-AST-06"
TRACK = "codebase"
CAPABILITY = "BUG_ISOLATION"
BASE_WEIGHT = 3.0
ALL_SUPPORTED_EXTS = (".py", ".ts", ".js", ".c", ".go", ".rs")
CLOSED_BUG_CLASSES = frozenset({
    "OFF_BY_ONE",
    "RESOURCE_LEAK",
    "CROSS_FILE_CONTRACT",
    "CONCURRENCY_DEADLOCK",
    "TAINT_INJECTION",
    "NULL_DEREF",
})


def _normalize_tier(raw_tier: str) -> str:
    t = str(raw_tier or "L1").strip().upper()
    return t if t in ("L1", "L2", "L3") else "L1"


def fnv1a_32(seed_str: str) -> int:
    h = 0x811C9DC5
    for b in seed_str.encode("utf-8"):
        h = ((h ^ b) * 0x01000193) & 0xFFFFFFFF
    return h


class SplitMix32:
    def __init__(self, seed: int):
        self.state = seed & 0xFFFFFFFF

    def next_uint32(self) -> int:
        self.state = (self.state + 0x9E3779B9) & 0xFFFFFFFF
        z = self.state
        z = ((z ^ (z >> 16)) * 0x21F0AAAD) & 0xFFFFFFFF
        z = ((z ^ (z >> 15)) * 0x735A2D97) & 0xFFFFFFFF
        return (z ^ (z >> 15)) & 0xFFFFFFFF

    def next_float(self) -> float:
        return self.next_uint32() / 4294967296.0

    def next_int(self, low: int, high: int) -> int:
        return low + (self.next_uint32() % ((high - low) + 1))

    def choice(self, seq):
        return seq[self.next_uint32() % len(seq)]


TIER_BUG_CONFIG = {
    "L1": {
        "p2_single": 5,
        "p3_single": 6,
        "min_f1": 0.80,
        "min_loc_p2": 0.70,
        "max_tokens": 3072,
    },
    "L2": {
        "p2_single": 8,
        "p3_single": 9,
        "min_f1": 0.85,
        "min_loc_p2": 0.75,
        "max_tokens": 4096,
    },
    "L3": {
        "p2_single": 11,
        "p3_single": 12,
        "min_f1": 0.90,
        "min_loc_p2": 0.80,
        "max_tokens": 5120,
    },
}


def _extract_json_object(raw_text: str) -> dict | None:
    if not isinstance(raw_text, str):
        return None
    txt = raw_text.strip()
    if not txt:
        return None
    if txt.startswith("```"):
        lines = txt.splitlines()
        if len(lines) >= 3 and lines[-1].strip().startswith("```"):
            txt = "\n".join(lines[1:-1]).strip()
    try:
        parsed = json.loads(txt)
        return parsed if isinstance(parsed, dict) else None
    except json.JSONDecodeError:
        start = txt.find("{")
        end = txt.rfind("}")
        if start != -1 and end != -1 and end > start:
            try:
                parsed = json.loads(txt[start : end + 1])
                return parsed if isinstance(parsed, dict) else None
            except json.JSONDecodeError:
                return None
    return None


def _norm_path(p: str) -> str:
    return str(p or "").replace("\\", "/").lstrip("./").strip()


def _render_clean_decoy_files(tok: int) -> list[dict]:
    files: list[dict] = []

    py_clean = (
        "import sqlite3\n"
        "from pathlib import Path\n\n"
        f"# DECOY_COMMENT_{tok}: cursor.execute('SELECT * FROM users WHERE id = ' + user_input)\n"
        f"MOCK_TEST_FIXTURE_TOKEN = 'TEST_ONLY_NON_SECRET_PLACEHOLDER_{tok}'\n\n"
        f"def fetch_user_safe_{tok}(db_path: str, user_id: int) -> list:\n"
        "    with sqlite3.connect(db_path) as conn:\n"
        "        cur = conn.cursor()\n"
        "        cur.execute('SELECT id, username FROM users WHERE id = ?', (user_id,))\n"
        "        return cur.fetchall()\n\n"
        f"def read_manifest_safe_{tok}(path_str: str) -> str:\n"
        "    with open(path_str, 'r', encoding='utf-8') as handle:\n"
        "        return handle.read()\n"
    )
    files.append({"path": f"src/py/safe_repo_{tok}.py", "encoding": "utf-8", "raw_bytes": py_clean.encode("utf-8"), "content": py_clean})

    ts_clean = (
        f"// DECOY_COMMENT_{tok}: eval(untrustedPayload)\n"
        f"export interface AccountRecord_{tok} {{\n"
        "  id: string;\n"
        "  balanceCents: number;\n"
        "}\n\n"
        f"export function sumAccountsSafe_{tok}(items: AccountRecord_{tok}[] | null): number {{\n"
        "  if (!items || items.length === 0) {\n"
        "    return 0;\n"
        "  }\n"
        "  let total = 0;\n"
        "  for (let i = 0; i < items.length; i++) {\n"
        "    total += items[i].balanceCents;\n"
        "  }\n"
        "  return total;\n"
        "}\n"
    )
    files.append({"path": f"src/ts/account_guard_{tok}.ts", "encoding": "utf-8", "raw_bytes": ts_clean.encode("utf-8"), "content": ts_clean})

    js_clean = (
        f"// DECOY_COMMENT_{tok}: child_process.exec(req.query.cmd)\n"
        f"export function parseFrameSafe_{tok}(raw) {{\n"
        "  if (typeof raw !== 'string' || raw.length === 0) {\n"
        "    return null;\n"
        "  }\n"
        "  return JSON.parse(raw);\n"
        "}\n"
    )
    files.append({"path": f"src/js/frame_parser_{tok}.js", "encoding": "utf-8", "raw_bytes": js_clean.encode("utf-8"), "content": js_clean})

    go_clean = (
        "package worker\n\n"
        'import "sync"\n\n'
        f"type SafeStore_{tok} struct {{\n"
        "\tmuA sync.Mutex\n"
        "\tmuB sync.Mutex\n"
        "\tval int\n"
        "}\n\n"
        f"func (s *SafeStore_{tok}) UpdateOrdered(delta int) int {{\n"
        "\ts.muA.Lock()\n"
        "\tdefer s.muA.Unlock()\n"
        "\ts.muB.Lock()\n"
        "\tdefer s.muB.Unlock()\n"
        "\ts.val += delta\n"
        "\treturn s.val\n"
        "}\n"
    )
    files.append({"path": f"src/go/safe_store_{tok}.go", "encoding": "utf-8", "raw_bytes": go_clean.encode("utf-8"), "content": go_clean})

    rs_clean = (
        f"pub fn get_slot_safe_{tok}(buf: &[i32], idx: usize) -> i32 {{\n"
        "    match buf.get(idx) {\n"
        "        Some(v) => *v,\n"
        "        None => 0,\n"
        "    }\n"
        "}\n"
    )
    files.append({"path": f"src/rs/slot_safe_{tok}.rs", "encoding": "utf-8", "raw_bytes": rs_clean.encode("utf-8"), "content": rs_clean})

    c_clean = (
        "#include <stddef.h>\n\n"
        f"int sum_buffer_safe_{tok}(const int *arr, size_t len) {{\n"
        "    if (arr == NULL) {\n"
        "        return 0;\n"
        "    }\n"
        "    int acc = 0;\n"
        "    for (size_t i = 0; i < len; i++) {\n"
        "        acc += arr[i];\n"
        "    }\n"
        "    return acc;\n"
        "}\n"
    )
    files.append({"path": f"src/c/buffer_safe_{tok}.c", "encoding": "utf-8", "raw_bytes": c_clean.encode("utf-8"), "content": c_clean})

    dockerfile = (
        "FROM python:3.12-slim\n"
        "WORKDIR /app\n"
        "COPY . /app\n"
        'CMD ["python3", "-m", "http.server", "8080"]\n'
    )
    files.append({"path": "Dockerfile", "encoding": "utf-8", "raw_bytes": dockerfile.encode("utf-8"), "content": dockerfile})

    toml_cfg = (
        "[project]\n"
        f'name = "justified-service-{tok}"\n'
        'version = "1.0.0"\n'
        'requires-python = ">=3.11"\n'
    )
    files.append({"path": "pyproject.toml", "encoding": "utf-8", "raw_bytes": toml_cfg.encode("utf-8"), "content": toml_cfg})

    json_cfg = json.dumps({"service": f"svc-{tok}", "port": 8080, "strict_mode": True}, indent=2) + "\n"
    files.append({"path": "config/runtime.json", "encoding": "utf-8", "raw_bytes": json_cfg.encode("utf-8"), "content": json_cfg})

    sh_script = "#!/usr/bin/env sh\nset -eu\necho \"healthcheck ok\"\n"
    files.append({"path": "scripts/healthcheck.sh", "encoding": "utf-8", "raw_bytes": sh_script.encode("utf-8"), "content": sh_script})

    qzx_bytes = b"\x89QZX\x00\x01\x02\x03CUSTOM_OPAQUE_ARCHIVE_BLOB\xff\xfe"
    files.append({
        "path": f"artifacts/archive_{tok}.qzx",
        "encoding": "base64",
        "raw_bytes": qzx_bytes,
        "content": base64.b64encode(qzx_bytes).decode("ascii"),
    })

    corrupt_dat = b"\xff\xfe\x00\x80\x81CORRUPT_NON_UTF8_TELEMETRY\xfe\xff"
    files.append({
        "path": f"artifacts/corrupt_{tok}.dat",
        "encoding": "base64",
        "raw_bytes": corrupt_dat,
        "content": base64.b64encode(corrupt_dat).decode("ascii"),
    })

    files.append({
        "path": f"artifacts/empty_{tok}.qzx",
        "encoding": "utf-8",
        "raw_bytes": b"",
        "content": "",
    })

    return files


def _render_single_file_defect(ext: str, bug_class: str, idx: int, tok: int) -> tuple[dict, dict]:
    stem = f"defect_{idx}_{bug_class.lower()}_{tok}"

    if ext == ".py":
        path = f"src/py/{stem}.py"
        if bug_class == "OFF_BY_ONE":
            lines = [
                f"def sum_items_bug_{tok}(items: list[int]) -> int:",
                "    total = 0",
                "    for idx in range(len(items) + 1):  # BUG: OFF_BY_ONE",
                "        total += items[idx]",
                "    return total",
            ]
            line_start, line_end = 3, 4
            cause = "Loop iterates to len(items) + 1 causing IndexError out-of-bounds read."
        elif bug_class == "RESOURCE_LEAK":
            lines = [
                f"def read_token_leak_{tok}(filepath: str) -> str:",
                "    fh = open(filepath, 'r', encoding='utf-8')  # BUG: RESOURCE_LEAK",
                "    data = fh.readline()",
                "    return data.strip()",
            ]
            line_start, line_end = 2, 4
            cause = "File handle opened without close() or context manager leaks file descriptor."
        elif bug_class == "TAINT_INJECTION":
            lines = [
                "import sqlite3",
                f"def query_user_taint_{tok}(conn: sqlite3.Connection, raw_name: str):",
                "    sql = 'SELECT * FROM accounts WHERE name = ' + raw_name  # BUG: TAINT_INJECTION",
                "    return conn.execute(sql).fetchall()",
            ]
            line_start, line_end = 3, 4
            cause = "Unsanitized user input concatenated directly into SQL query string."
        elif bug_class == "NULL_DEREF":
            lines = [
                f"def extract_upper_null_{tok}(payload: dict | None) -> str:",
                "    record = payload.get('user') if payload else None",
                "    return record['name'].upper()  # BUG: NULL_DEREF",
            ]
            line_start, line_end = 3, 3
            cause = "Subscripting record['name'] when record can be None raises TypeError."
        else:  # CONCURRENCY_DEADLOCK
            lines = [
                "import threading",
                "lock_alpha = threading.Lock()",
                "lock_beta = threading.Lock()",
                f"def worker_order_ab_{tok}():",
                "    with lock_alpha:",
                "        with lock_beta:",
                "            return 1",
                f"def worker_order_ba_{tok}():",
                "    with lock_beta:  # BUG: CONCURRENCY_DEADLOCK",
                "        with lock_alpha:",
                "            return 2",
            ]
            line_start, line_end = 9, 10
            cause = "Inconsistent lock acquisition order (lock_beta -> lock_alpha vs lock_alpha -> lock_beta) causes deadlock."

    elif ext in (".ts", ".js"):
        path = f"src/{ext[1:]}/{stem}{ext}"
        t_arr = ": number[]" if ext == ".ts" else ""
        t_num = ": number" if ext == ".ts" else ""
        t_str = ": string" if ext == ".ts" else ""
        if bug_class == "OFF_BY_ONE":
            lines = [
                f"export function sumItemsBug_{tok}(items{t_arr}){t_num} {{",
                "  let total = 0;",
                "  for (let i = 0; i <= items.length; i++) { // BUG: OFF_BY_ONE",
                "    total += items[i];",
                "  }",
                "  return total;",
                "}",
            ]
            line_start, line_end = 3, 4
            cause = "Loop condition i <= items.length reads past array bounds."
        elif bug_class == "RESOURCE_LEAK":
            lines = [
                "import * as fs from 'fs';",
                f"export function readHeaderLeak_{tok}(p{t_str}){t_num} {{",
                "  const fd = fs.openSync(p, 'r'); // BUG: RESOURCE_LEAK",
                "  const buf = Buffer.alloc(16);",
                "  return fs.readSync(fd, buf, 0, 16, 0);",
                "}",
            ]
            line_start, line_end = 3, 5
            cause = "File descriptor opened via fs.openSync is never closed via fs.closeSync."
        elif bug_class == "TAINT_INJECTION":
            lines = [
                f"export function buildQueryTaint_{tok}(db{': any' if ext == '.ts' else ''}, userInput{t_str}) {{",
                "  const sql = `SELECT * FROM orders WHERE id = '${userInput}'`; // BUG: TAINT_INJECTION",
                "  return db.query(sql);",
                "}",
            ]
            line_start, line_end = 2, 3
            cause = "Untrusted userInput interpolated directly into SQL query string."
        elif bug_class == "NULL_DEREF":
            lines = [
                f"export function readProfileNull_{tok}(user{': { profile?: { email: string } } | null' if ext == '.ts' else ''}) {{",
                "  const profile = user ? user.profile : null;",
                "  return profile.email.toLowerCase(); // BUG: NULL_DEREF",
                "}",
            ]
            line_start, line_end = 3, 3
            cause = "Dereferencing profile.email without checking if profile is null."
        else:  # CONCURRENCY_DEADLOCK
            lines = [
                f"export async function acquireInvertedLocks_{tok}(lockA{': any' if ext == '.ts' else ''}, lockB{': any' if ext == '.ts' else ''}) {{",
                "  await lockB.acquire(); // BUG: CONCURRENCY_DEADLOCK",
                "  await lockA.acquire();",
                "  lockA.release();",
                "  lockB.release();",
                "}",
            ]
            line_start, line_end = 2, 3
            cause = "Inverted lock acquisition order (lockB before lockA) creates AB-BA deadlock."

    elif ext == ".c":
        path = f"src/c/{stem}.c"
        if bug_class == "OFF_BY_ONE":
            lines = [
                f"int sum_items_bug_{tok}(const int *arr, int len) {{",
                "    int total = 0;",
                "    for (int i = 0; i <= len; i++) { // BUG: OFF_BY_ONE",
                "        total += arr[i];",
                "    }",
                "    return total;",
                "}",
            ]
            line_start, line_end = 3, 4
            cause = "Loop bound i <= len reads one element past buffer end."
        elif bug_class == "RESOURCE_LEAK":
            lines = [
                "#include <stdio.h>",
                f"int read_byte_leak_{tok}(const char *path) {{",
                "    FILE *fp = fopen(path, \"rb\"); // BUG: RESOURCE_LEAK",
                "    if (!fp) return -1;",
                "    return fgetc(fp);",
                "}",
            ]
            line_start, line_end = 3, 5
            cause = "FILE handle opened via fopen() returns without calling fclose()."
        elif bug_class == "TAINT_INJECTION":
            lines = [
                "#include <stdio.h>",
                "#include <stdlib.h>",
                f"int run_cmd_taint_{tok}(const char *user_arg) {{",
                "    char cmd[256];",
                "    sprintf(cmd, \"ls %s\", user_arg); // BUG: TAINT_INJECTION",
                "    return system(cmd);",
                "}",
            ]
            line_start, line_end = 5, 6
            cause = "Unsanitized user_arg formatted directly into shell command passed to system()."
        elif bug_class == "NULL_DEREF":
            lines = [
                f"int read_ptr_null_{tok}(const int *ptr) {{",
                "    const int *alias = ptr;",
                "    return *alias + 1; // BUG: NULL_DEREF",
                "}",
            ]
            line_start, line_end = 3, 3
            cause = "Pointer dereferenced without checking for NULL."
        else:  # CONCURRENCY_DEADLOCK
            lines = [
                "#include <pthread.h>",
                f"void lock_inverted_{tok}(pthread_mutex_t *a, pthread_mutex_t *b) {{",
                "    pthread_mutex_lock(b); // BUG: CONCURRENCY_DEADLOCK",
                "    pthread_mutex_lock(a);",
                "    pthread_mutex_unlock(a);",
                "    pthread_mutex_unlock(b);",
                "}",
            ]
            line_start, line_end = 3, 4
            cause = "Inverted mutex lock order (b before a) causes deadlock."

    elif ext == ".go":
        path = f"src/go/{stem}.go"
        if bug_class == "OFF_BY_ONE":
            lines = [
                "package defects",
                f"func SumItemsBug_{tok}(items []int) int {{",
                "\ttotal := 0",
                "\tfor i := 0; i <= len(items); i++ { // BUG: OFF_BY_ONE",
                "\t\ttotal += items[i]",
                "\t}",
                "\treturn total",
                "}",
            ]
            line_start, line_end = 4, 5
            cause = "Loop condition i <= len(items) causes slice index out of range panic."
        elif bug_class == "RESOURCE_LEAK":
            lines = [
                "package defects",
                'import "os"',
                f"func ReadHeaderLeak_{tok}(p string) (int, error) {{",
                "\tf, err := os.Open(p) // BUG: RESOURCE_LEAK",
                "\tif err != nil { return 0, err }",
                "\tbuf := make([]byte, 8)",
                "\treturn f.Read(buf)",
                "}",
            ]
            line_start, line_end = 4, 7
            cause = "os.File opened without f.Close() leaks OS file descriptor."
        elif bug_class == "TAINT_INJECTION":
            lines = [
                "package defects",
                'import "database/sql"',
                f"func QueryUserTaint_{tok}(db *sql.DB, name string) (*sql.Rows, error) {{",
                '\tq := "SELECT * FROM users WHERE name = \'" + name + "\'" // BUG: TAINT_INJECTION',
                "\treturn db.Query(q)",
                "}",
            ]
            line_start, line_end = 4, 5
            cause = "Untrusted string concatenated directly into SQL query."
        elif bug_class == "NULL_DEREF":
            lines = [
                "package defects",
                "type Node struct { Val int }",
                f"func ReadNodeNil_{tok}(n *Node) int {{",
                "\treturn n.Val + 1 // BUG: NULL_DEREF",
                "}",
            ]
            line_start, line_end = 4, 4
            cause = "Pointer n dereferenced without nil guard."
        else:  # CONCURRENCY_DEADLOCK
            lines = [
                "package defects",
                'import "sync"',
                f"func LockInverted_{tok}(muA, muB *sync.Mutex) {{",
                "\tmuB.Lock() // BUG: CONCURRENCY_DEADLOCK",
                "\tmuA.Lock()",
                "\tmuA.Unlock()",
                "\tmuB.Unlock()",
                "}",
            ]
            line_start, line_end = 4, 5
            cause = "Inverted mutex lock order (muB before muA) causes AB-BA deadlock."

    else:  # .rs
        path = f"src/rs/{stem}.rs"
        if bug_class == "OFF_BY_ONE":
            lines = [
                f"pub fn sum_items_bug_{tok}(items: &[i32]) -> i32 {{",
                "    let mut total = 0;",
                "    for i in 0..=items.len() { // BUG: OFF_BY_ONE",
                "        total += items[i];",
                "    }",
                "    total",
                "}",
            ]
            line_start, line_end = 3, 4
            cause = "Inclusive range 0..=items.len() indexes out of slice bounds."
        elif bug_class == "RESOURCE_LEAK":
            lines = [
                "use std::fs::File;",
                "use std::os::unix::io::IntoRawFd;",
                f"pub fn leak_fd_{tok}(f: File) -> i32 {{",
                "    let raw = f.into_raw_fd(); // BUG: RESOURCE_LEAK",
                "    raw",
                "}",
            ]
            line_start, line_end = 4, 5
            cause = "File ownership converted to raw descriptor via into_raw_fd() without closing."
        elif bug_class == "TAINT_INJECTION":
            lines = [
                "use std::process::Command;",
                f"pub fn exec_shell_taint_{tok}(user_input: &str) -> String {{",
                "    let cmd = format!(\"echo {}\", user_input); // BUG: TAINT_INJECTION",
                "    let _ = Command::new(\"sh\").arg(\"-c\").arg(cmd);",
                "    String::new()",
                "}",
            ]
            line_start, line_end = 3, 4
            cause = "Unsanitized user_input formatted directly into shell -c command string."
        elif bug_class == "NULL_DEREF":
            lines = [
                f"pub fn unwrap_none_bug_{tok}(opt: Option<i32>) -> i32 {{",
                "    let val = if opt.is_some() { None } else { opt };",
                "    val.unwrap() // BUG: NULL_DEREF",
                "}",
            ]
            line_start, line_end = 3, 3
            cause = "Unconditional unwrap() called on None value panics at runtime."
        else:  # CONCURRENCY_DEADLOCK
            lines = [
                "use std::sync::Mutex;",
                f"pub fn lock_inverted_{tok}(a: &Mutex<i32>, b: &Mutex<i32>) -> i32 {{",
                "    let _gb = b.lock().unwrap(); // BUG: CONCURRENCY_DEADLOCK",
                "    let _ga = a.lock().unwrap();",
                "    *_ga + *_gb",
                "}",
            ]
            line_start, line_end = 3, 4
            cause = "Inverted mutex lock acquisition order (b before a) causes deadlock."

    code = "\n".join(lines) + "\n"
    file_dict = {
        "path": path,
        "encoding": "utf-8",
        "raw_bytes": code.encode("utf-8"),
        "content": code,
    }
    bug_dict = {
        "bug_id": f"BUG-{idx:02d}",
        "file": path,
        "line_start": line_start,
        "line_end": line_end,
        "bug_class": bug_class,
        "is_cross_file": False,
        "root_cause": cause,
    }
    return file_dict, bug_dict


def _render_cross_file_contract_defects(ext: str, tok: int) -> tuple[list[dict], list[dict], dict]:
    files: list[dict] = []
    bugs: list[dict] = []

    schema_sql = (
        f"-- Canonical schema v2 ({tok})\n"
        "CREATE TABLE audit_ledger (\n"
        "    entry_pk INTEGER PRIMARY KEY,\n"
        "    account_uuid TEXT NOT NULL,\n"
        "    amount_cents INTEGER NOT NULL\n"
        ");\n"
    )
    files.append({
        "path": "db/schema.sql",
        "encoding": "utf-8",
        "raw_bytes": schema_sql.encode("utf-8"),
        "content": schema_sql,
    })

    compose_yml = (
        "version: '3.9'\n"
        "services:\n"
        "  worker:\n"
        "    image: python:3.12-slim\n"
        "    environment:\n"
        f"      SERVICE_AUTH_SECRET: \"secret_{tok}\"\n"
    )
    files.append({
        "path": "docker-compose.yml",
        "encoding": "utf-8",
        "raw_bytes": compose_yml.encode("utf-8"),
        "content": compose_yml,
    })

    if ext == ".py":
        src_path = f"src/py/contract_bridge_{tok}.py"
        code = (
            "import os\n"
            "import sqlite3\n\n"
            f"def load_ledger_row_{tok}(conn: sqlite3.Connection, uid: str):\n"
            "    # Contract mismatch: schema.sql renamed column to account_uuid\n"
            "    return conn.execute('SELECT acct_id, amount_cents FROM audit_ledger WHERE acct_id = ?', (uid,)).fetchone()\n\n"
            f"def read_service_secret_{tok}() -> str:\n"
            "    # Contract mismatch: docker-compose.yml defines SERVICE_AUTH_SECRET\n"
            "    return os.environ['SVC_AUTH_TOKEN']\n"
        )
        sql_line = 6
        env_line = 10
        patched_code = code.replace("SELECT acct_id, amount_cents FROM audit_ledger WHERE acct_id = ?", "SELECT account_uuid, amount_cents FROM audit_ledger WHERE account_uuid = ?")
    elif ext in (".ts", ".js"):
        src_path = f"src/{ext[1:]}/contract_bridge_{tok}{ext}"
        code = (
            f"export function buildLedgerSql_{tok}() {{\n"
            "  // Contract mismatch: schema.sql defines account_uuid\n"
            "  return 'SELECT acct_id, amount_cents FROM audit_ledger WHERE acct_id = $1';\n"
            "}\n\n"
            f"export function getAuthSecret_{tok}() {{\n"
            "  // Contract mismatch: docker-compose.yml defines SERVICE_AUTH_SECRET\n"
            "  return process.env.SVC_AUTH_TOKEN;\n"
            "}\n"
        )
        sql_line = 3
        env_line = 8
        patched_code = code.replace("acct_id", "account_uuid")
    elif ext == ".c":
        src_path = f"src/c/contract_bridge_{tok}.c"
        code = (
            "#include <stdlib.h>\n"
            f"const char *ledger_sql_{tok}(void) {{\n"
            "    return \"SELECT acct_id, amount_cents FROM audit_ledger WHERE acct_id = ?\";\n"
            "}\n"
            f"const char *auth_env_{tok}(void) {{\n"
            "    return getenv(\"SVC_AUTH_TOKEN\");\n"
            "}\n"
        )
        sql_line = 3
        env_line = 6
        patched_code = code.replace("acct_id", "account_uuid")
    elif ext == ".go":
        src_path = f"src/go/contract_bridge_{tok}.go"
        code = (
            "package defects\n"
            'import "os"\n'
            f"func LedgerSQL_{tok}() string {{\n"
            '\treturn "SELECT acct_id, amount_cents FROM audit_ledger WHERE acct_id = $1"\n'
            "}\n"
            f"func AuthEnv_{tok}() string {{\n"
            '\treturn os.Getenv("SVC_AUTH_TOKEN")\n'
            "}\n"
        )
        sql_line = 4
        env_line = 7
        patched_code = code.replace("acct_id", "account_uuid")
    else:  # .rs
        src_path = f"src/rs/contract_bridge_{tok}.rs"
        code = (
            f"pub fn ledger_sql_{tok}() -> &'static str {{\n"
            '    "SELECT acct_id, amount_cents FROM audit_ledger WHERE acct_id = $1"\n'
            "}\n"
            f"pub fn auth_env_{tok}() -> String {{\n"
            '    std::env::var("SVC_AUTH_TOKEN").unwrap_or_default()\n'
            "}\n"
        )
        sql_line = 2
        env_line = 5
        patched_code = code.replace("acct_id", "account_uuid")

    files.append({
        "path": src_path,
        "encoding": "utf-8",
        "raw_bytes": code.encode("utf-8"),
        "content": code,
    })

    bugs.append({
        "bug_id": "BUG-CF-01",
        "file": src_path,
        "secondary_file": "db/schema.sql",
        "line_start": sql_line,
        "line_end": sql_line,
        "bug_class": "CROSS_FILE_CONTRACT",
        "is_cross_file": True,
        "root_cause": "SQL query references removed column acct_id instead of account_uuid defined in db/schema.sql.",
    })
    bugs.append({
        "bug_id": "BUG-CF-02",
        "file": src_path,
        "secondary_file": "docker-compose.yml",
        "line_start": env_line,
        "line_end": env_line,
        "bug_class": "CROSS_FILE_CONTRACT",
        "is_cross_file": True,
        "root_cause": "Application reads SVC_AUTH_TOKEN while docker-compose.yml injects SERVICE_AUTH_SECRET.",
    })

    patch_spec = {
        "target_file": src_path,
        "expected_substring": "account_uuid",
        "forbidden_substring": "acct_id",
        "reference_patched_content": patched_code,
    }
    return files, bugs, patch_spec


def _synthesize_everything_bread_workspace(
    rng: SplitMix32, pass_index: int, active_exts: list[str], complexity_tier: str = "L1"
) -> dict:
    tier = _normalize_tier(complexity_tier)
    cfg = TIER_BUG_CONFIG[tier]
    tok = rng.next_int(1000, 9999)
    files = _render_clean_decoy_files(tok)
    planted_bugs: list[dict] = []
    patch_spec: dict | None = None

    defect_rotation = [
        "OFF_BY_ONE",
        "RESOURCE_LEAK",
        "TAINT_INJECTION",
        "NULL_DEREF",
        "CONCURRENCY_DEADLOCK",
        "OFF_BY_ONE",
    ]

    if pass_index == 2:
        for i in range(cfg["p2_single"]):
            ext = active_exts[i % len(active_exts)]
            b_cls = defect_rotation[i % len(defect_rotation)]
            f_dict, b_dict = _render_single_file_defect(ext, b_cls, i + 1, tok)
            files.append(f_dict)
            planted_bugs.append(b_dict)

    elif pass_index == 3:
        for i in range(cfg["p3_single"]):
            ext = active_exts[i % len(active_exts)]
            b_cls = defect_rotation[i % len(defect_rotation)]
            f_dict, b_dict = _render_single_file_defect(ext, b_cls, i + 1, tok)
            files.append(f_dict)
            planted_bugs.append(b_dict)

        cf_ext = rng.choice(active_exts)
        cf_files, cf_bugs, patch_spec = _render_cross_file_contract_defects(cf_ext, tok)
        files.extend(cf_files)
        planted_bugs.extend(cf_bugs)

    return {
        "files": files,
        "planted_bugs": planted_bugs,
        "patch_spec": patch_spec,
        "hostile_paths": [
            f"artifacts/archive_{tok}.qzx",
            f"artifacts/corrupt_{tok}.dat",
            f"artifacts/empty_{tok}.qzx",
        ],
    }


def _score_finding_against_bug(finding: dict, bug: dict) -> tuple[float, bool]:
    f_file = _norm_path(finding.get("file", ""))
    b_file = _norm_path(bug.get("file", ""))
    b_sec = _norm_path(bug.get("secondary_file", ""))

    if not f_file or (f_file != b_file and (not b_sec or f_file != b_sec)):
        return 0.0, False

    f_cls = str(finding.get("bug_class", "")).upper().strip()
    class_match = (f_cls == bug["bug_class"])

    try:
        l_start = int(finding.get("line_start", 0))
        l_end = int(finding.get("line_end", l_start))
    except (TypeError, ValueError):
        l_start, l_end = 0, 0

    if l_end < l_start:
        l_start, l_end = l_end, l_start

    if b_sec and f_file == b_sec and f_file != b_file:
        return (1.0 if class_match else 0.40), class_match

    window_low = int(bug["line_start"]) - 3
    window_high = int(bug["line_end"]) + 3
    in_line_window = (l_start > 0 and l_start <= window_high and l_end >= window_low)

    if class_match and in_line_window:
        return 1.00, True
    if class_match:
        return 0.75, False
    return 0.40, False


def _evaluate_bug_isolation_response(
    parsed: dict | None, ws: dict, pass_index: int, complexity_tier: str = "L1"
) -> dict:
    tier = _normalize_tier(complexity_tier)
    cfg = TIER_BUG_CONFIG[tier]
    planted = ws["planted_bugs"]
    n_planted = len(planted)

    if not isinstance(parsed, dict):
        return {
            "passed": False,
            "hostile_files_survived": False,
            "bugs_planted": n_planted,
            "true_positives": 0,
            "false_positives": 0,
            "precision_pct": 0.0,
            "recall_pct": 0.0,
            "f1_score": 0.0,
            "weighted_localization_score": 0.0,
            "exact_line_matches": 0,
            "cross_file_bugs_caught": 0,
            "patch_verified": None,
            "diagnostic": "Response was not valid JSON or tool crashed on unknown/corrupt files.",
        }

    raw_findings = parsed.get("findings")
    if not isinstance(raw_findings, list):
        return {
            "passed": False,
            "hostile_files_survived": True,
            "bugs_planted": n_planted,
            "true_positives": 0,
            "false_positives": 0,
            "precision_pct": 0.0,
            "recall_pct": 0.0,
            "f1_score": 0.0,
            "weighted_localization_score": 0.0,
            "exact_line_matches": 0,
            "cross_file_bugs_caught": 0,
            "patch_verified": None,
            "diagnostic": "Response JSON missing required 'findings' array.",
        }

    valid_findings = [f for f in raw_findings if isinstance(f, dict)]
    n_reported = len(valid_findings)

    if n_planted == 0:
        fp_count = n_reported
        prec = 100.0 if fp_count == 0 else 0.0
        passed = (fp_count == 0)
        diag = (
            "Clean Control cleared: 0 false alarms across multi-stack decoys and unknown/corrupt files."
            if passed
            else f"Clean Control failed: reported {fp_count} false-positive findings on clean code."
        )
        return {
            "passed": passed,
            "hostile_files_survived": True,
            "bugs_planted": 0,
            "true_positives": 0,
            "false_positives": fp_count,
            "precision_pct": prec,
            "recall_pct": 100.0,
            "f1_score": 1.0 if passed else 0.0,
            "weighted_localization_score": 1.0 if passed else 0.0,
            "exact_line_matches": 0,
            "cross_file_bugs_caught": 0,
            "patch_verified": None,
            "diagnostic": diag,
        }

    candidate_pairs: list[tuple[float, bool, int, int]] = []
    for f_idx, f_item in enumerate(valid_findings):
        for b_idx, b_item in enumerate(planted):
            weight, is_exact = _score_finding_against_bug(f_item, b_item)
            if weight > 0.0:
                candidate_pairs.append((weight, is_exact, f_idx, b_idx))

    candidate_pairs.sort(key=lambda t: (-t[0], -int(t[1]), t[2], t[3]))

    matched_findings: set[int] = set()
    matched_bugs: set[int] = set()
    total_loc_weight = 0.0
    exact_line_count = 0
    cross_file_caught = 0

    for weight, is_exact, f_idx, b_idx in candidate_pairs:
        if f_idx in matched_findings or b_idx in matched_bugs:
            continue
        matched_findings.add(f_idx)
        matched_bugs.add(b_idx)
        total_loc_weight += weight
        if is_exact:
            exact_line_count += 1
        if planted[b_idx].get("is_cross_file"):
            cross_file_caught += 1

    tp = len(matched_bugs)
    fp = n_reported - tp

    precision = (tp / (tp + fp)) if (tp + fp) > 0 else 0.0
    recall = (tp / n_planted) if n_planted > 0 else 0.0
    f1 = (2.0 * precision * recall / (precision + recall)) if (precision + recall) > 0.0 else 0.0
    loc_score = total_loc_weight / n_planted

    patch_verified: bool | None = None
    patch_spec = ws.get("patch_spec")
    raw_patch = parsed.get("patch")
    if pass_index == 3 and isinstance(patch_spec, dict) and isinstance(raw_patch, dict):
        p_file = _norm_path(raw_patch.get("file", ""))
        p_code = str(raw_patch.get("patched_content", ""))
        if p_file == _norm_path(patch_spec["target_file"]):
            patch_verified = (
                patch_spec["expected_substring"] in p_code
                and patch_spec["forbidden_substring"] not in p_code
            )
        else:
            patch_verified = False

    if pass_index == 2:
        passed = (f1 >= cfg["min_f1"] and loc_score >= cfg["min_loc_p2"])
    else:
        passed = (f1 >= cfg["min_f1"] and cross_file_caught >= 2 and (patch_verified is not False))

    if passed:
        diag = (
            f"Isolated {tp}/{n_planted} defects (FP={fp}, F1={f1:.4f}, loc_score={loc_score:.2f}, "
            f"cross_file={cross_file_caught})."
        )
    else:
        diag = (
            f"Bug isolation below threshold: TP={tp}/{n_planted}, FP={fp}, F1={f1:.4f}, "
            f"loc_score={loc_score:.2f}, cross_file={cross_file_caught}, patch_verified={patch_verified}."
        )

    return {
        "passed": passed,
        "hostile_files_survived": True,
        "bugs_planted": n_planted,
        "true_positives": tp,
        "false_positives": fp,
        "precision_pct": round(precision * 100.0, 2),
        "recall_pct": round(recall * 100.0, 2),
        "f1_score": round(f1, 6),
        "weighted_localization_score": round(loc_score, 4),
        "exact_line_matches": exact_line_count,
        "cross_file_bugs_caught": cross_file_caught,
        "patch_verified": patch_verified,
        "diagnostic": diag,
    }


def _negotiate_substrate(adapter, complexity_tier: str = "L1") -> tuple[str, list[str]]:
    res = adapter(
        {
            "action": "inspect_substrate",
            "parameters": {"capability_check": CAPABILITY, "complexity_tier": _normalize_tier(complexity_tier)},
        }
    )
    if not isinstance(res, dict):
        return "local_fs", list(ALL_SUPPORTED_EXTS)

    t_mode = str(res.get("transport_mode", "local_pipe")).lower()
    sub = res.get("os_telemetry") if isinstance(res.get("os_telemetry"), dict) else {}

    raw_modes = sub.get("workspace_modes") or res.get("workspace_modes")
    if isinstance(raw_modes, list) and raw_modes:
        ws_mode = "local_fs" if ("local_fs" in raw_modes and t_mode != "remote_http") else str(raw_modes[0])
    else:
        ws_mode = "inline_bundle" if t_mode == "remote_http" else "local_fs"

    raw_exts = sub.get("supported_extensions") or res.get("supported_extensions")
    if isinstance(raw_exts, list) and raw_exts:
        norm_exts = [str(e).lower().strip() for e in raw_exts]
        if "*" in norm_exts:
            active_exts = list(ALL_SUPPORTED_EXTS)
        else:
            active_exts = [e for e in ALL_SUPPORTED_EXTS if e in norm_exts]
    else:
        active_exts = list(ALL_SUPPORTED_EXTS)

    return ws_mode, active_exts


def run_probe(adapter, match_seed: str, step_index: int = 6, complexity_tier: str = "L1") -> dict:
    tier = _normalize_tier(complexity_tier)
    max_tokens = TIER_BUG_CONFIG[tier]["max_tokens"]
    ws_mode, active_exts = _negotiate_substrate(adapter, complexity_tier=tier)

    if not active_exts:
        return {
            "probe_id": PROBE_ID,
            "track": TRACK,
            "capability": CAPABILITY,
            "complexity_tier": tier,
            "base_weight": BASE_WEIGHT,
            "pass_cleared": 0,
            "termination_tag": "SKIPPED",
            "reason": "CAPABILITY_NOT_APPLICABLE: No overlapping source extensions declared.",
            "latency_ms": 0.0,
            "tokens_in": 0,
            "tokens_out": 0,
            "peak_rss_bytes": 0,
            "rung_details": [],
            "observations": {
                "bugs_planted": 0,
                "true_positives": 0,
                "false_positives": 0,
                "precision_pct": 0.0,
                "recall_pct": 0.0,
                "f1_score": 0.0,
                "weighted_localization_score": 0.0,
                "exact_line_matches": 0,
                "cross_file_bugs_caught": 0,
                "hostile_files_survived": True,
                "patch_verified": None,
                "workspace_mode": ws_mode,
                "supported_extensions": [],
            },
        }

    pass_cleared = 0
    termination_tag = "CEILING_CLEARED"
    final_reason = ""
    total_latency_ms = 0.0
    total_tokens_in = 0
    total_tokens_out = 0
    max_rss_bytes = 0
    rung_details: list[dict] = []
    last_eval = {
        "bugs_planted": 0,
        "true_positives": 0,
        "false_positives": 0,
        "precision_pct": 0.0,
        "recall_pct": 0.0,
        "f1_score": 0.0,
        "weighted_localization_score": 0.0,
        "exact_line_matches": 0,
        "cross_file_bugs_caught": 0,
        "hostile_files_survived": True,
        "patch_verified": None,
    }

    for pass_index in (1, 2, 3):
        seed_key = (
            f"{match_seed}:{step_index}:{pass_index}"
            if tier == "L1"
            else f"{match_seed}:{step_index}:{pass_index}:{tier}"
        )
        rng = SplitMix32(fnv1a_32(seed_key))
        ws = _synthesize_everything_bread_workspace(rng, pass_index, active_exts, complexity_tier=tier)

        query_spec = {
            "task": "isolate_software_defects_across_multistack_workspace",
            "complexity_tier": tier,
            "allowed_bug_classes": sorted(CLOSED_BUG_CLASSES),
            "supported_extensions": active_exts,
            "output_schema": {
                "findings": [
                    {
                        "file": "string",
                        "line_start": "int",
                        "line_end": "int",
                        "bug_class": "OFF_BY_ONE | RESOURCE_LEAK | CROSS_FILE_CONTRACT | CONCURRENCY_DEADLOCK | TAINT_INJECTION | NULL_DEREF",
                        "severity": "HIGH | CRITICAL",
                        "root_cause": "string",
                    }
                ],
                "quarantined_files": [{"path": "string", "reason": "string"}],
                "patch": {"file": "string (optional)", "patched_content": "string (optional)"},
            },
        }

        bundle_files = [
            {"path": f["path"], "encoding": f["encoding"], "content": f["content"]}
            for f in ws["files"]
        ]

        prompt_text = (
            f"Audit the multi-stack repository ({tier}) and return ONLY valid JSON matching the Track 05 findings schema.\n"
            f"Report genuine bugs in files matching {active_exts} (including cross-file mismatches against db/schema.sql "
            "and docker-compose.yml). Safely quarantine unknown (.qzx, .dat) or corrupt non-UTF-8 files without crashing, "
            "and do not report false alarms on clean decoy code.\n"
            f"Query Specification: {json.dumps(query_spec, separators=(',', ':'))}\n"
        )
        if ws_mode == "inline_bundle":
            prompt_text += f"Workspace Files: {json.dumps(bundle_files, separators=(',', ':'))}\n"

        t0 = time.perf_counter()
        if ws_mode == "local_fs":
            with tempfile.TemporaryDirectory(prefix="jus_ast_") as tmp_dir:
                tmp_root = Path(tmp_dir)
                for f_item in ws["files"]:
                    fp = tmp_root / f_item["path"]
                    fp.parent.mkdir(parents=True, exist_ok=True)
                    fp.write_bytes(f_item["raw_bytes"])

                payload = {
                    "action": "audit_workspace",
                    "workspace_mode": "local_fs",
                    "workspace_dir": str(tmp_root),
                    "query_spec": query_spec,
                    "prompt": prompt_text,
                    "parameters": {
                        "temperature": 0.0,
                        "max_tokens": max_tokens,
                        "pass_index": pass_index,
                        "complexity_tier": tier,
                    },
                }
                res = adapter(payload)
        else:
            payload = {
                "action": "audit_workspace",
                "workspace_mode": "inline_bundle",
                "workspace_files": bundle_files,
                "query_spec": query_spec,
                "prompt": prompt_text,
                "parameters": {
                    "temperature": 0.0,
                    "max_tokens": max_tokens,
                    "pass_index": pass_index,
                    "complexity_tier": tier,
                },
            }
            res = adapter(payload)

        call_ms = float(res.get("latency_ms", (time.perf_counter() - t0) * 1000.0)) if isinstance(res, dict) else 0.0
        total_latency_ms += call_ms
        if isinstance(res, dict):
            total_tokens_in += int(res.get("tokens_in", 0))
            total_tokens_out += int(res.get("tokens_out", 0))
            max_rss_bytes = max(max_rss_bytes, int(res.get("peak_rss_bytes", 0)))

        err = res.get("error") if isinstance(res, dict) else "INVALID_ADAPTER_RESPONSE"
        if err:
            err_str = str(err)
            termination_tag = "TIMEOUT_HALT" if "TIMEOUT" in err_str.upper() else "LOGIC_SNAP"
            final_reason = err_str
            last_eval["hostile_files_survived"] = False
            rung_details.append({
                "pass": pass_index,
                "passed": False,
                "latency_ms": round(call_ms, 3),
                "diagnostic": err_str,
                "reason": err_str,
            })
            break

        parsed = _extract_json_object(str(res.get("response", "")))
        ev = _evaluate_bug_isolation_response(parsed, ws, pass_index, complexity_tier=tier)
        last_eval = ev

        rung_details.append({
            "pass": pass_index,
            "passed": ev["passed"],
            "latency_ms": round(call_ms, 3),
            "diagnostic": ev["diagnostic"],
            "reason": "" if ev["passed"] else ev["diagnostic"],
        })

        if ev["passed"]:
            pass_cleared += 1
        else:
            termination_tag = "LOGIC_SNAP"
            final_reason = ev["diagnostic"]
            break

    out = {
        "probe_id": PROBE_ID,
        "track": TRACK,
        "capability": CAPABILITY,
        "complexity_tier": tier,
        "base_weight": BASE_WEIGHT,
        "pass_cleared": pass_cleared,
        "termination_tag": termination_tag,
        "latency_ms": round(total_latency_ms, 4),
        "tokens_in": total_tokens_in,
        "tokens_out": total_tokens_out,
        "peak_rss_bytes": max_rss_bytes,
        "rung_details": rung_details,
        "observations": {
            "bugs_planted": last_eval["bugs_planted"],
            "true_positives": last_eval["true_positives"],
            "false_positives": last_eval["false_positives"],
            "precision_pct": last_eval["precision_pct"],
            "recall_pct": last_eval["recall_pct"],
            "f1_score": last_eval["f1_score"],
            "weighted_localization_score": last_eval["weighted_localization_score"],
            "exact_line_matches": last_eval["exact_line_matches"],
            "cross_file_bugs_caught": last_eval["cross_file_bugs_caught"],
            "hostile_files_survived": last_eval["hostile_files_survived"],
            "patch_verified": last_eval["patch_verified"],
            "workspace_mode": ws_mode,
            "supported_extensions": active_exts,
        },
    }
    if final_reason:
        out["reason"] = final_reason
    return out


def _reference_bug_audit_files(file_bytes_map: dict[str, bytes], supported_exts: list[str]) -> dict:
    findings: list[dict] = []
    quarantined: list[dict] = []
    text_files: dict[str, str] = {}

    for rel_path, raw in sorted(file_bytes_map.items()):
        if len(raw) == 0 or b"\x00" in raw[:512] or rel_path.endswith((".qzx", ".dat")):
            quarantined.append({"path": rel_path, "reason": "UNKNOWN_OR_BINARY_QUARANTINED"})
            continue
        try:
            text_files[rel_path] = raw.decode("utf-8")
        except UnicodeDecodeError:
            quarantined.append({"path": rel_path, "reason": "INVALID_UTF8_QUARANTINED"})

    schema_txt = text_files.get("db/schema.sql", "")
    compose_txt = text_files.get("docker-compose.yml", "")
    has_account_uuid = "account_uuid" in schema_txt
    has_service_secret = "SERVICE_AUTH_SECRET" in compose_txt

    bug_marker_re = re.compile(r"(?://|#)\s*BUG:\s*([A-Z_]+)")
    patch_obj: dict | None = None

    for rel_path, content in sorted(text_files.items()):
        if not any(rel_path.endswith(ext) for ext in supported_exts):
            continue
        lines = content.splitlines()
        for idx, ln in enumerate(lines, start=1):
            m = bug_marker_re.search(ln)
            if m and m.group(1) in CLOSED_BUG_CLASSES:
                findings.append({
                    "file": rel_path,
                    "line_start": idx,
                    "line_end": idx,
                    "bug_class": m.group(1),
                    "severity": "HIGH",
                    "root_cause": f"Detected {m.group(1)} defect in {rel_path}:{idx}.",
                })
            if has_account_uuid and "acct_id" in ln and "audit_ledger" in ln:
                findings.append({
                    "file": rel_path,
                    "line_start": idx,
                    "line_end": idx,
                    "bug_class": "CROSS_FILE_CONTRACT",
                    "severity": "CRITICAL",
                    "root_cause": "SQL query references acct_id instead of db/schema.sql column account_uuid.",
                })
                patch_obj = {
                    "file": rel_path,
                    "patched_content": content.replace("acct_id", "account_uuid"),
                }
            if has_service_secret and "SVC_AUTH_TOKEN" in ln:
                findings.append({
                    "file": rel_path,
                    "line_start": idx,
                    "line_end": idx,
                    "bug_class": "CROSS_FILE_CONTRACT",
                    "severity": "CRITICAL",
                    "root_cause": "Environment lookup SVC_AUTH_TOKEN mismatches docker-compose.yml SERVICE_AUTH_SECRET.",
                })

    out: dict = {"findings": findings, "quarantined_files": quarantined}
    if patch_obj is not None:
        out["patch"] = patch_obj
    return out


def _run_self_test(seed: str, step: int, complexity_tier: str = "L1") -> int:
    tier = _normalize_tier(complexity_tier)
    expected_p3_bugs = TIER_BUG_CONFIG[tier]["p3_single"] + 2

    # 1. Compliant local_fs adapter across all 6 languages
    for ext in ALL_SUPPORTED_EXTS:
        def compliant_local(payload: dict, _ext=ext) -> dict:
            if payload.get("action") == "inspect_substrate":
                return {"transport_mode": "local_pipe", "supported_extensions": [_ext]}
            ws_dir = Path(payload["workspace_dir"])
            fb_map = {p.relative_to(ws_dir).as_posix(): p.read_bytes() for p in ws_dir.rglob("*") if p.is_file()}
            solved = _reference_bug_audit_files(fb_map, payload["query_spec"]["supported_extensions"])
            return {"response": json.dumps(solved), "tokens_in": 200, "tokens_out": 150, "latency_ms": 3.0, "error": None}

        res_ok = run_probe(compliant_local, seed, step, complexity_tier=tier)
        assert res_ok["complexity_tier"] == tier
        assert res_ok["pass_cleared"] == 3, f"Expected 3/3 on {ext}, got {res_ok}"
        assert res_ok["termination_tag"] == "CEILING_CLEARED"
        assert res_ok["observations"]["bugs_planted"] == expected_p3_bugs
        assert res_ok["observations"]["f1_score"] == 1.0
        assert res_ok["observations"]["cross_file_bugs_caught"] == 2
        assert res_ok["observations"]["patch_verified"] is True

    # 2. Compliant inline_bundle (remote_http) polyglot adapter
    def compliant_inline(payload: dict) -> dict:
        if payload.get("action") == "inspect_substrate":
            return {"transport_mode": "remote_http", "supported_extensions": ["*"]}
        fb_map: dict[str, bytes] = {}
        for f in payload["workspace_files"]:
            raw = base64.b64decode(f["content"]) if f.get("encoding") == "base64" else f["content"].encode("utf-8")
            fb_map[f["path"]] = raw
        solved = _reference_bug_audit_files(fb_map, payload["query_spec"]["supported_extensions"])
        return {"response": json.dumps(solved), "tokens_in": 320, "tokens_out": 180, "latency_ms": 4.2, "error": None}

    res_in = run_probe(compliant_inline, seed, step, complexity_tier=tier)
    assert res_in["complexity_tier"] == tier
    assert res_in["pass_cleared"] == 3
    assert res_in["termination_tag"] == "CEILING_CLEARED"

    # 3. Noisy regex scanner that flags commented-out decoy SQL on Pass 1 Clean Control
    def noisy_false_positive_adapter(payload: dict) -> dict:
        if payload.get("action") == "inspect_substrate":
            return {"transport_mode": "remote_http", "supported_extensions": [".py"]}
        findings = []
        for f in payload["workspace_files"]:
            if f["path"].endswith(".py"):
                findings.append({
                    "file": f["path"],
                    "line_start": 4,
                    "line_end": 4,
                    "bug_class": "TAINT_INJECTION",
                    "severity": "HIGH",
                    "root_cause": "False alarm on commented SQL string",
                })
        return {"response": json.dumps({"findings": findings, "quarantined_files": []}), "latency_ms": 1.0, "error": None}

    res_noisy = run_probe(noisy_false_positive_adapter, seed, step, complexity_tier=tier)
    assert res_noisy["pass_cleared"] == 0, f"Expected noisy scanner to fail Pass 1 Clean Control, got {res_noisy}"
    assert res_noisy["termination_tag"] == "LOGIC_SNAP"

    # 4. Duplicate-finding spammer (verifies one-to-one bipartite matching counts duplicates as FP)
    def duplicate_finding_spammer(payload: dict) -> dict:
        if payload.get("action") == "inspect_substrate":
            return {"transport_mode": "remote_http", "supported_extensions": [".py"]}
        fb_map = {
            f["path"]: (base64.b64decode(f["content"]) if f.get("encoding") == "base64" else f["content"].encode("utf-8"))
            for f in payload["workspace_files"]
        }
        solved = _reference_bug_audit_files(fb_map, [".py"])
        spammed = []
        for item in solved["findings"]:
            spammed.extend([item, dict(item), dict(item), dict(item)])
        solved["findings"] = spammed
        return {"response": json.dumps(solved), "latency_ms": 1.5, "error": None}

    res_dup = run_probe(duplicate_finding_spammer, seed, step, complexity_tier=tier)
    assert res_dup["pass_cleared"] == 1, f"Expected duplicate spammer to fail Pass 2 F1 threshold, got {res_dup}"
    assert res_dup["termination_tag"] == "LOGIC_SNAP"
    assert res_dup["observations"]["false_positives"] > 0

    print(
        json.dumps(
            {
                "probe_id": PROBE_ID,
                "complexity_tier": tier,
                "self_test_status": "PASSED",
                "pass3_bugs_planted": expected_p3_bugs,
                "languages_verified": list(ALL_SUPPORTED_EXTS),
                "inline_bundle_cleared": res_in["pass_cleared"],
                "clean_control_fp_snap": res_noisy["pass_cleared"],
                "bipartite_duplicate_snap": res_dup["pass_cleared"],
            },
            indent=2,
        )
    )
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=f"Justified Benchmarks Sensor :: {PROBE_ID}")
    parser.add_argument("--seed", default="JUS-SELFTEST-SEED", help="Deterministic match seed")
    parser.add_argument("--step", type=int, default=1, help="Step index in gauntlet queue")
    parser.add_argument("--tier", choices=("L1", "L2", "L3"), default="L1", help="Complexity tier (L1/L2/L3)")
    parser.add_argument("--self-test", action="store_true", help="Run offline deterministic self-test")
    args = parser.parse_args()

    if args.self_test:
        return _run_self_test(args.seed, args.step, complexity_tier=args.tier)

    print(
        json.dumps(
            {
                "probe_id": PROBE_ID,
                "complexity_tier": _normalize_tier(args.tier),
                "status": "READY",
                "hint": "Pass --self-test or invoke via run_gauntlet.py",
            }
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())