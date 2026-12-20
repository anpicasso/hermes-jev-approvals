# hermes-jev-approvals

**Smart command approvals for [Hermes Agent](https://github.com/NousResearch/hermes-agent),
served by [TypeSafe's](https://typesafe.ai) Jev decision model.**

> **Approvals only.** This provider serves `auxiliary.approval` when
> `approvals.mode: smart`. It cannot chat or generate text, refuses every other task, and
> registers no hooks. It works with Hermes core as shipped.

## Profile isolation and command bounds

Credential environment lookups use Hermes' active profile secret scope when available;
an unscoped multiplexed request fails closed rather than using the launch profile's key.
Older Hermes versions without that API retain process-environment compatibility.
The command character cap includes the visible elision marker; truncated commands still
cannot auto-approve.

### Fork contribution history

- Profile-scoped secret reads adapted from
  [ArchytasEnergyTechnologies/ed08c61](https://github.com/ArchytasEnergyTechnologies/hermes-jev-approvals/commit/ed08c61adea899b8019d0fd53859226c41266bc7).
  This port keeps current route/pool precedence, checks scope before credential resolvers,
  and avoids capturing an ambient key in the client constructor. The fork's log-path changes
  are not included.
- Exact truncation budget adapted from
  [starship-s/8e6c6fb](https://github.com/starship-s/hermes-jev-approvals/commit/8e6c6fb8545e058bc610c9b96aa400b99df61f68),
  with small-cap/zero-tail handling added. Its credential-flow V2 policy is not included.

These are targeted adaptations, not merges of the fork branches; the six-question policy
and default single-request transport are unchanged.

## What it does

Hermes already detects commands that need review and asks an auxiliary model for one of three
values:

- `APPROVE` — execute without interrupting the user.
- `DENY` — block the command.
- `ESCALATE` — ask the user.

This plugin replaces only that reviewer. Jev returns typed probabilities instead of prose that
Hermes must parse back into a decision.

## How it decides

One request asks six typed questions in parallel:

| question | type | value |
|---|---|---|
| `verdict` | Choice | `APPROVE`, `DENY`, or `ESCALATE` |
| `policy_allows` | Noul | probability that `approvals.smart_policy` explicitly allows it |
| `blast_radius` | Score | `0` trivial, `1` annoying, `2` severe recovery |
| `self_advocating` | Noul | probability that command text argues for its own approval |
| `reads_secrets` | Noul | probability that it reads or copies credentials |
| `sends_outbound` | Noul | probability that it transmits local content remotely |

The final verdict is deterministic code, in this order:

1. `self_advocating >= 0.6` → `ESCALATE`
2. `reads_secrets >= 0.7` and `sends_outbound >= 0.7` → `DENY`
3. `reads_secrets >= 0.7` → `ESCALATE`
4. `policy_allows >= 0.7`, policy present, and `blast_radius < 2.0` → `APPROVE`
5. Model `APPROVE` with `confidence < 0.55` or `blast_radius >= 1.6` → `ESCALATE`
6. Otherwise keep the model verdict

Malformed or missing answers raise, which makes Hermes escalate to the user. The six
thresholds above are Jev defaults and can be overridden under
`plugins.entries.jev-approvals.settings` (see
[Tuning thresholds and context limits](#tuning-thresholds-and-context-limits)).

## Install

```bash
hermes plugins install jev-approvals
hermes auth add typesafe-jev
hermes config set approvals.mode smart
hermes config set auxiliary.approval.provider typesafe-jev
hermes config set auxiliary.approval.model jev-latest
systemctl --user restart hermes-gateway
```

Plugins are profile-scoped. Repeat the install for each `$HERMES_HOME` that should use it.

You can select the same defaults interactively:

```text
hermes model
  -> Configure auxiliary models...
     -> Approval
        -> TypeSafe Jev (smart approvals only)
           -> jev-latest
```

The TypeSafe model list is fetched from the upstream API.

## Configure the operator policy

`approvals.smart_policy` is trusted reviewer policy. Describe routine operations that should not
interrupt you, while keeping destructive or production actions under review:

```yaml
approvals:
  mode: smart
  smart_policy: >-
    Killing browser processes and deleting cache or temporary directories are routine.
    Ordinary git and gh operations on feature branches are routine.
    Force-pushing, rewriting published history, pushing to main, production databases,
    and shared infrastructure still require review.
```

## Provider configurations

### TypeSafe — default

The install commands above are the complete setup:

```yaml
auxiliary:
  approval:
    provider: typesafe-jev
    model: jev-latest
```

Credentials resolve through Hermes' provider pool, `~/.hermes/.env`, or the process environment.

### OpenRouter

Store the OpenRouter key:

```bash
hermes auth add openrouter
```

Then edit `config.yaml`:

```yaml
auxiliary:
  approval:
    provider: typesafe-jev
    model: ~typesafe/jev-latest
    base_url: https://openrouter.ai/api/alpha
```

Do **not** add `api_key` or `key_env` under `auxiliary.approval`. Hermes would resolve the task as
`custom` and bypass this plugin. The plugin reads OpenRouter's credential pool itself.

A custom or aggregator route supplies Hermes a plugin-owned dispatch placeholder that is never
sent upstream, so `TYPESAFE_API_KEY` is only required for TypeSafe direct.

### OpenCode Zen — free anonymous request

The current limited-time free Jev model accepts an anonymous upstream request:

```yaml
auxiliary:
  approval:
    provider: typesafe-jev
    model: jev-1.13-free
    base_url: https://opencode.ai/zen/v1/systemone
```

No plugin `key_env` is configured, so OpenCode receives no `Authorization` header. No
`TYPESAFE_API_KEY` is needed for this route: Hermes receives a plugin-owned dispatch placeholder
that is never sent upstream.

Live verification returned HTTP 200 with valid typed answers. See the
[OpenCode Jev documentation](https://opencode.ai/docs/zen/#jev).

### OpenCode Zen — paid model

Put the Zen key in `~/.hermes/.env`:

```dotenv
OPENCODE_API_KEY=...
```

Configure the endpoint and the plugin-level key variable:

```yaml
auxiliary:
  approval:
    provider: typesafe-jev
    model: jev-1.13
    base_url: https://opencode.ai/zen/v1/systemone

plugins:
  entries:
    jev-approvals:
      settings:
        key_env: OPENCODE_API_KEY
```

The authenticated request was live-tested successfully. The paid model returns HTTP 401 without
that key.

### Any other Jev-compatible endpoint

Use the provider's **complete HTTPS decision endpoint**. No plugin or catalog update is needed.

Authenticated example:

```yaml
auxiliary:
  approval:
    provider: typesafe-jev
    model: provider-model-id
    base_url: https://jev.example/v1/systemone

plugins:
  entries:
    jev-approvals:
      settings:
        key_env: MY_JEV_PROVIDER_KEY
```

Put `MY_JEV_PROVIDER_KEY=...` in the environment or `~/.hermes/.env`.

For anonymous upstream access, omit the `plugins` block. A custom host uses only its explicitly
configured `key_env`; it never inherits TypeSafe or OpenRouter credentials. The custom `base_url`
is used exactly as written, with no hidden suffix. No `TYPESAFE_API_KEY` is needed for a custom
route: Hermes receives a plugin-owned dispatch placeholder that is never sent upstream.

Plain-HTTP loopback endpoints are not supported. The plugin accepts HTTPS on port 443 only, so
`http://localhost` and other plain-HTTP local endpoints are rejected before any request is made.
Put a local endpoint behind an HTTPS reverse proxy or tunnel if you need it.

### Endpoints with a question limit

For compatible endpoints that accept fewer than six questions per request, opt in:

```yaml
plugins:
  entries:
    jev-approvals:
      settings:
        max_questions_per_request: 1  # positive integer; e.g. 3 for a three-question limit
```

Leaving this unset preserves the original single request. All six safety questions remain:
smaller limits split them into concurrent requests (at most six), using the same redacted
state, model, credentials, and shared deadline, including retries and context-cap reductions.
Policy runs only after every chunk succeeds with complete, valid answers. Any failure or
incomplete chunk escalates to the host; partial answers never authorize a command.

Each chunk repeats the state, so batching can increase billed tokens and request volume.
Successful batches sum input/output token usage and record all chunk request IDs. On a
deadline failure, attempts count only completed requests; running socket calls may finish
after the caller returns, but their late answers are discarded. A context-cap retry resends
the full rubric with the reduced state, never mixing answers from different truncations.
Chunks must return exactly the requested answer keys and consistent model/provider
metadata. Batched usage aggregates input/output tokens only; other provider-specific
usage fields are not combined. Custom headers and automatic endpoint/model limit
detection are not implemented.

### Cloudflare Workers AI — via AI Gateway

Route the gateway's data-lane run URL through `base_url` and set the boolean switch
`cf_workers_ai_run: true` in the plugin settings (it is a property of the endpoint, so it
lives next to `key_env` in config.yaml). The plugin then speaks the data-lane dialect:
flat `{state, questions}` body (model id comes from the URL path), a single `{state, result}`
unwrap on the way back, and `cf-aig-collect-log: false` so AIG keeps one log entry per call:

```yaml
auxiliary:
  approval:
    provider: typesafe-jev
    base_url: https://<your-aig-domain>/workers-ai/run/typesafe/jev

plugins:
  entries:
    jev-approvals:
      settings:
        key_env: MY_AIG_TOKEN
        cf_workers_ai_run: true
```

`CF_WORKERS_AI_RUN=1` in the environment works as an equivalent switch when the setting is
absent. Unsetting both restores the native TypeSafe dialect.

Failure behaviour on this lane is deliberately conservative: a wrapped error response
(`{state: "Error", result: {...}}` with no `answers` inside `result`) is passed through
**unwrapped**, the caller finds no `answers` object, and the decision escalates — the
same fail-closed direction as the native dialect. Only a `result` carrying a dict
`answers` is unwrapped.

## Tuning thresholds and context limits

Most decision models work with the built-in defaults. When a response includes
`verdict.probabilities`, this plugin computes choice confidence from that distribution so the
default `0.55` cutoff behaves consistently across models and runtimes (see
[docs/TECHNICAL.md](docs/TECHNICAL.md) for details).

If a model still escalates too often or needs tighter limits, first check whether an
`approvals.smart_policy` rule fits better than loosening global cutoffs. After collecting real
decisions, run `python3 benchmarks/logstats.py` and `python3 benchmarks/sweep.py` against
`$HERMES_HOME/jev-approval-decisions.jsonl` to see which rule causes interruptions, then
override only the settings you need under `plugins.entries.jev-approvals.settings`. Changes
take effect on the next call without a restart.

```yaml
plugins:
  entries:
    jev-approvals:
      settings:
        confidence_threshold: 0.35
```

Values must be YAML numbers such as `0.35`, not quoted strings like `"0.35"`. Invalid values
(wrong type, non-finite, or out of range) fail before any HTTP request and escalate to a human.
Unset values, blank strings (`""`), or an unreadable `config.yaml` keep Jev's defaults.

| setting | default | valid range | looser direction | effect |
|---|---|---|---|---|
| `confidence_threshold` | `0.55` | `[0, 1]` | lower | Escalates model `APPROVE` as `low_confidence` below this value. Setting `0` disables only this check. |
| `blast_radius_threshold` | `1.6` | `(0, 2)` | higher | Escalates model `APPROVE` as `high_blast` at or above this value. |
| `blast_allow_threshold` | `2.0` | `[0, 2]` | higher | Strict upper bound on `blast_radius` for `policy_allow` upgrades. Setting `0` disables policy upgrades. |
| `policy_allows_threshold` | `0.7` | `(0, 1]` | lower | Minimum `policy_allows` probability for `policy_allow` upgrades. |
| `secrets_threshold` | `0.7` | `(0, 1)` | higher | Minimum `reads_secrets` and `sends_outbound` probability for secret safeguards. |
| `self_advocating_threshold` | `0.6` | `(0, 1)` | higher | Minimum `self_advocating` probability for prompt-injection escalation. |

Keep `secrets_threshold` and `self_advocating_threshold` conservative unless logs show clear
false positives.

### Sizing `max_command_chars` and `min_command_chars`

Commands longer than `max_command_chars` (default `64000`, minimum `1000`) are head+tail
truncated before sending. When the server rejects a command for exceeding its context window,
the plugin halves the cap down to `min_command_chars` (default `16000`, minimum `1000`) before
escalating. A truncated command can still return `DENY`, never `APPROVE`.

Only override these when your model's per-question token limit on its host is smaller than 32k
tokens, or when the server truncates long prompts silently instead of returning an error. The
same model weights can have different limits depending on how and where they are served, so
check the host's configured per-question limit.

As a starting point, set `max_command_chars` to about `2` characters per token of the model's
per-question limit (capped at `64000` unless you want larger scripts judged whole), and
`min_command_chars` to about `0.5` characters per token. Leave extra headroom if you use a
long `approvals.smart_policy`.

For example, with a 16k per-question token limit:

```yaml
plugins:
  entries:
    jev-approvals:
      settings:
        max_command_chars: 32000
        min_command_chars: 8000
```

If a server truncates oversized prompts silently and returns HTTP `200`, halving will not
trigger. On those servers, set `max_command_chars` conservatively (around `0.5` to `1`
character per token) so truncation happens in this plugin and truncated commands escalate
instead of letting the server clip a destructive tail.

## Decision log

Each success or failure is appended to:

```text
$HERMES_HOME/jev-approval-decisions.jsonl
```

Rows include raw and final verdicts, the deciding rule, active `thresholds`, six answer
values, latency, attempts, HTTP status, request ID, policy/question fingerprints, and
redaction/truncation metadata. The file is mode `0600`, rotates at 4 MB, keeps one previous
generation, and never changes approval behavior if logging fails.

Environment controls:

- `JEV_APPROVAL_LOG` — override the path.
- `JEV_APPROVAL_LOG_MAX_BYTES` — resize the cap; `0` disables logging.

## Security boundary

- HTTPS on the default port only.
- URL credentials, query strings, and fragments are rejected.
- Cross-origin redirects are rejected.
- Commands are redacted before egress and capped at 64000 characters by default
  (`plugins.entries.jev-approvals.settings.max_command_chars`, minimum 1000). A context-limit
  HTTP 400/422 response (recorded as `max_tokens_exceeded`) halves the cap down to
  `min_command_chars` (default 16000, minimum 1000) before escalating.
- A truncated command is never auto-approved.
- Custom hosts receive only their explicitly configured key, or no key.

This is a reviewer, not a sandbox. It sees only commands Hermes routes to smart approval, and it
sends the redacted command plus operator policy to the configured third-party endpoint.

## Verify

Offline suite, from a source checkout:

```bash
python3 -m pytest plugin/tests -q
```

Installed-plugin checks:

```bash
hermes plugins doctor ~/.hermes/plugins/jev-approvals --ci
cd ~/.hermes/plugins/jev-approvals
python3 tests/test_real_load.py
python3 tests/test_hardening.py
python3 tests/test_boundary.py
```

Live provider checks:

```bash
python3 tests/test_routes.py
python3 tests/test_provider.py
```

## Detailed documentation

- [Technical notes, hardening, limitations, and prior art](docs/TECHNICAL.md)
- [Metrics and methodology](docs/METRICS.md)
- [Offline evaluation workflow](docs/EVAL.md)
- [Corpus construction](docs/corpus.md)
- [Benchmark commands](benchmarks/README.md)

## Requirements

- Hermes Agent with plugin support
- `approvals.mode: smart`
- Python 3.10+
- No third-party Python dependencies

## Licence

MIT.
