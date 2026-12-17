# client-version-gate-classifier

A tiny, shell‑only Python utility that decides why an HTTP 403 response was returned.  
It distinguishes between three concrete causes:

* **client‑identifier version gate** – the client version is lower than the server‑enforced minimum,
* **account‑binding restriction** – the account must be linked to an external identity,
* **plain permission denial** – the request is syntactically valid but the account lacks the required rights.

The classifier works purely from supplied evidence (status code, error message, and optional probe results) and never makes network calls.

## Where the idea comes from

A relay‑style API began returning HTTP 403. The first hypothesis was that the user’s account needed to be bound to an external forum account. After adding a probe that retries the request with only the client‑version bumped, the same account succeeded, revealing that the real blocker was the client identifier version being below a server‑side minimum. The episode taught that a 403 is a *shape* of failure, not a diagnosis; run the two one‑variable probes (newer version, different account) before assuming binding issues or bans.

## Design notes

* **Pure core** – All decision logic lives in `src/core.py` as pure functions; no I/O, no side effects.
* **CLI wrapper** – `src/cli.py` handles argument parsing, prints JSON or human‑readable verdicts, and exits with the appropriate code.
* **Evidence fields** – `status_code`, `error_message`, `client_version`, `min_version`, `retry_with_newer_version` and `retry_with_other_account` (each `"ok"` / `"still_403"` / `"not_tried"`).
* **Ordered rules** – The classifier evaluates evidence in a fixed order:
  1. `status_code` ≠ 403 → `not_403`.
  2. Retry with only the version identifier bumped passed → `version_gate` (high confidence).
  3. Another account passed at the same version while a newer version did not help → `account_binding` (high).
  4. Client version below the stated minimum and the message points at the client/version → `version_gate` (medium).
  5. Message points at account binding/verification → `account_binding` (medium).
  6. Message points at permission/scope → `permission_denied` (medium).
  7. Otherwise → `inconclusive`, with the missing one-variable probes listed in order.
* **Verdicts** – `version_gate`, `account_binding`, `permission_denied`, `not_403`, `inconclusive`.
* **Shell‑only** – No external HTTP client, no third‑party libraries; the tool is intended to be invoked from scripts that already have the raw API response.

## Usage

```sh
python3 src/cli.py \
    --status 403 \
    --message "client version too old" \
    --client-version 0.120.0 \
    --min-version 0.165.0 \
    --json
```

* `--retry-newer ok` – indicates that a retry with a newer client version succeeded.  
* `--retry-other-account ok` – indicates that a retry using a different account succeeded.  

**Exit codes**

| Code | Meaning                     |
|------|-----------------------------|
| 0    | Classified (any of the three concrete verdicts) |
| 1    | Inconclusive (cannot decide) |
| 2    | Not a 403 response (`not_403`) |

## Tests

```sh
python3 -m unittest discover -s test -v
```

The test suite covers every rule branch, verifies JSON output, and checks exit‑code handling.

## License

MIT License – see the LICENSE file for details.
