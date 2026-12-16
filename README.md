# catbus

**Purpose:** CLI tool for multi-model context handoffs — store compact, content-addressed handoff packets so you can transfer exact context between LLMs without recompute. Built on [ket](https://github.com/nickjoven/ket).

---

## Why
If you work with multiple models, you pay a tax every time you re-explain context.
`catbus` stores compact, content-addressed handoff packets so you can reuse the
exact same context across models without recompute.

## What You Get
- Immutable handoff packets with provenance (linked in the ket DAG)
- Model-agnostic context transfer via CIDs
- Optional CDOM symbol summaries to reduce prompt size

## Quickstart
```sh
cargo run -- init
cargo run -- pack --summary "handoff summary" --file path/to/file.rs
cargo run -- list
cargo run -- show <node-cid>
cargo run -- unpack <node-cid> --out-dir ./out
cargo run -- diff <node-cid> <node-cid>
cargo run -- stats <node-cid>      # bytes + est. tokens: handoff vs. full artifacts
```

For the full story — context, tokens, retrieval, generation, with real output —
see [the ket + catbus demo](https://github.com/nickjoven/ket/blob/main/docs/DEMO.md).

## Example Workflow
1. Model A explores and summarizes the task.
1. Store the handoff once, rehydrate it anywhere.
1. Model B continues with exact context, no re-upload.

```sh
# Model A: initial analysis
cargo run -- pack \
  --summary "API surface stabilized, next: implement X" \
  --file src/main.rs \
  --cdom

# Model B: retrieve handoff
cargo run -- show <node-cid>
cargo run -- unpack <node-cid> --out-dir ./handoff
```

## How Much It Saves
`catbus stats` prints bytes and an estimated token count (~4 bytes/token) for the
handoff block, the packet JSON, the CDOM bundle (if any), every artifact and the
artifacts total, plus the ratio. The ratio is artifacts total ÷ handoff block:
what re-sending the artifacts would cost relative to the handoff that points at
them. The CDOM bundle is listed but not counted in the ratio, since the handoff
references it rather than replacing it. A packet with no artifacts gets
`no artifacts to compare against` (`"savings_ratio": null` with `--json`).
The handoff block also lists the packet's parent CIDs, so the consuming model can
walk lineage (`ket dag lineage`) without being told anything else.

```sh
cargo run -- stats <node-cid>
#                               bytes  est. tokens
# handoff block                   502          126
# packet json                     503          126
# cdom bundle                   11176         2794
#   artifact dag.rs             33614         8404
# artifacts total               33614         8404
# handoff is 67.0x smaller than re-sending the artifacts (~4 bytes/token)
```

## Enforce Handoffs
Use `catbus validate` to ensure packets meet requirements, and `catbus handoff`
to emit a prompt-friendly block. To gate an agent on a handoff, wrap its
execution with `catbus guard` or `scripts/catbus-guard.sh`.

```sh
cargo run -- validate <node-cid> --require-artifacts
cargo run -- handoff <node-cid>
catbus guard --cid <node-cid> --require-artifacts -- your-agent-command
CATBUS_CID=<node-cid> ./scripts/catbus-guard.sh -- your-agent-command
```

A bare `validate` checks that the node is a catbus packet with a summary, that
its CDOM format is known, and that every CID it references (parents, artifacts,
CDOM bundle) exists in the store. Pass `--require-artifacts` / `--require-cdom`
to also demand that those be present at all.

Both guards validate, print the block, then run the command with the context in
its environment, not just on your terminal. They differ in what they enforce:

| | `catbus guard` | `scripts/catbus-guard.sh` |
|---|---|---|
| validation | bare `validate`; `--require-artifacts` / `--require-cdom` are opt-in | always `validate --require-artifacts` (reasons go to stderr) |
| `CATBUS_CID` | set | set |
| `CATBUS_HANDOFF_FILE` | always: a private temp file (0600), removed after the command exits | always: a `mktemp` file, removed on exit |
| `CATBUS_HANDOFF` (the block) | only when the block is under 64 KiB | only when the block is under 64 KiB |
| exit status | the command's (128 + signal if it was killed) | the command's |

The 64 KiB cutoff keeps a large packet from failing at exec with "Argument list
too long" (Linux caps one environment string at 128 KiB); read
`CATBUS_HANDOFF_FILE` when `CATBUS_HANDOFF` is unset. The script needs `catbus`
on `PATH`.

## Warrant-Aware Projection & Rewind (`catbus project`)
Compile a deterministic, prefix-stable working context (`catbus.projection/v1`)
from a `ket.audit/v1` report, ket's two-axis audit of each node's structural
standing and evaluation warrant.

**What this needs from ket.** A `ket.audit/v1` report is produced by
`ket dag audit`, the evaluation-warrant audit. That subcommand is not in any
tagged ket release: ket v0.3.0, the latest tag when this was written and the one
`Cargo.toml` pins for the ket crates, rejects it as an unrecognized subcommand.
You need a ket build that includes the evaluation-warrant audit to produce a
report at all. Its interface is unreleased and may still change.

There are two ways to feed a report in.

From a saved report. catbus reads the file and the store and never runs ket, so
this works with any ket on `PATH`, or none:

```sh
catbus project --audit-json audit.json --fail-on-clash
catbus project --audit-json audit.json --pack
catbus guard --audit-json audit.json --fail-on-clash -- your-agent-command
```

Live. catbus runs
`ket --home <ket-home> --json dag audit --policy <policy> (--all | <root-cid>...)`
itself (`--ket <path>` or `KET_BIN` selects the binary), so these three need a
ket build with the audit. With a ket that lacks it they exit 1 with an error
that names this requirement, project nothing, and `guard` does not launch the
command:

```sh
catbus project --all --policy mechanical --fail-on-clash
catbus project <root-cid> --policy mechanical --pack
catbus guard --policy mechanical --project-all --fail-on-clash -- your-agent-command
```

A saved report already fixes its policy and scope, so `--audit-json` cannot be
combined with roots, `--all` / `--project-all` / `--project-root`, `--policy`,
`--support` or `--required-context`.

The report is untrusted input either way. catbus accepts schema `ket.audit/v1`
version 1 with a `ket.warrant-policy/v1` policy, requires every CID it reads
(policy, roots, node, payload, and the support / attacker / failure lists) to
be 64 lowercase hex chars, requires known `standing` and `warrant` values,
refuses a node listed twice, and refuses line breaks in the fields ket fills
from a closed set (scope, kind, verifier class, verdict, status). Anything else
exits 1 with an error naming the field. Free text (agent names, verifier ids,
evaluator summaries) is accepted and escaped: a value that is not a plain token
is printed quoted, with control and invisible characters as escapes. Payloads
are only ever looked up in the store by content id; a path in place of a CID is
rejected, not opened, and a blob whose bytes do not hash to its CID exits 1.

These checks make a report safe to parse and print. They do not make it true: a
saved report can state any standing or warrant it likes, and it is projected
over the store as it is now, not as it was when the report was written.

Nodes are partitioned into five sections:
- **Verified facts**: `standing=in` with `warrant=verified_mechanical|verified_human`.
- **Unverified working assumptions**: `standing=in` with any other warrant
  (`model_only`, `unverified`, `stale`, `failed`).
- **Context clashes**: `standing=contested`, with attacker and unsettled refs.
- **Rewound / invalidated**: `standing=out`, a one-line tombstone with the
  reason. The node's payload is not read.
- **Evidence gaps**: `standing=unknown`, with the missing support refs. The
  payload is not inlined.

The first three sections inline a node's payload when it is in the store, is
UTF-8, is at most `--max-inline-bytes` (default 4096) and is not itself a
projection; otherwise the entry carries a one-line note saying why not.
Contested payloads are inlined. Inlined text is indented, and stays indented
for readers that end lines on a bare CR, a form feed or U+2028.

What "rewound payloads are dropped" covers:
- An `out` node contributes its tombstone and nothing else.
- A stored projection (below) is never inlined into a later projection,
  whatever the report says about its node. It is a copy of other nodes'
  payloads as they stood when it was stored, and its own standing does not
  follow theirs: it has no edge to the contested nodes it covered, and under
  `--support any` it outlives a rewound parent. It is recognised by its bytes
  (the stored JSON, `--json project` output, or a rendered block) and listed as
  a reference.
- Not covered: content is not tracked across nodes. If a node that stands
  carries the same bytes as a rewound one, they are inlined under the standing
  node (ket's claim-level rule: a claim is `in` while any derivation of it
  is). The same goes for a node of any other kind that quotes a rewound
  payload inside its own.

`--fail-on-clash` makes `project` exit 1, and stops `guard` before it launches
the command, when any node is contested. It looks at contested nodes only: an
incomplete audit (`complete: false`) and evidence gaps are shown in the
projection but do not fail the gate.

`project --pack` stores the projection as a blob plus a `context` node whose
parents are the `standing=in` nodes it covered. It does so before the gate is
evaluated, so `--pack --fail-on-clash` on a contested report stores the node
and still exits 1. The stored blob is a snapshot: it keeps the payloads that
were inlined when it was stored, so reading that blob directly (`ket get`)
shows them whatever has happened to their nodes since. Later projections list
the stored node but never inline it.

`catbus guard` builds a projection when given any of `--policy`,
`--audit-json`, `--project-all`, `--project-root` or `--fail-on-clash` (live
unless `--audit-json`; over the whole store when `--project-all` is given or no
`--project-root` is). The child then
receives `CATBUS_PROJECTION_FILE` (always) and `CATBUS_PROJECTION` (when under
64 KiB). In that mode `--cid` is optional; without a CID there is no handoff
packet, so the `CATBUS_HANDOFF*` variables are not set and `--require-artifacts`
/ `--require-cdom` are refused.

## Paste Into Agent Instructions
```text
You MUST consume the provided catbus handoff CID before starting work.
Do not recompute or re-derive context already in the handoff.
If required information is missing, request an updated handoff packet.
At the end of your work, produce a new catbus handoff packet.
```

## CDOM (optional)
Use `--cdom` to generate a minimal CDOM bundle from provided files/dirs.
The bundle is stored as a separate CAS blob and referenced from the packet.

```sh
cargo run -- pack --summary "handoff summary" --file src/main.rs --cdom
cargo run -- pack --summary "handoff summary" --cdom-path src/
```

## GitHub Pages Example
The example workflow is also published on GitHub Pages:
```text
https://nickjoven.github.io/catbus/
```

## ket dependency
`Cargo.toml` pins ket by tag (see ket's STACK.md for the bump ritual):
```toml
ket-cas  = { git = "https://github.com/nickjoven/ket.git", tag = "v0.3.0", package = "ket-cas" }
ket-dag  = { git = "https://github.com/nickjoven/ket.git", tag = "v0.3.0", package = "ket-dag" }
ket-sql  = { git = "https://github.com/nickjoven/ket.git", tag = "v0.3.0", package = "ket-sql" }
ket-cdom = { git = "https://github.com/nickjoven/ket.git", tag = "v0.3.0", package = "ket-cdom" }
```
