# A2CN — Agent-to-Agent Commercial Negotiation Protocol

**The missing protocol layer for machine-to-machine B2B commerce.**

A2CN defines neutral infrastructure for agent-to-agent commercial negotiation.

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)
[![Wire](https://img.shields.io/badge/Wire-0.3%20draft-green.svg)](spec/a2cn-spec-v0.2.0.md)
[![PyPI](https://img.shields.io/pypi/v/a2cn.svg)](https://pypi.org/project/a2cn/)
[![npm](https://img.shields.io/npm/v/@a2cn/a2cn.svg)](https://www.npmjs.com/package/@a2cn/a2cn)
[![Tests](https://img.shields.io/badge/Tests-3469%20Python%20%7C%202839%20TypeScript-brightgreen.svg)](reference-implementation/python/tests)

**Website and developer guide: [a2cn.io](https://a2cn.io)** · [Quickstart](https://a2cn.io/docs/getting-started) · [Evidence guide](https://a2cn.io/evidence)

**Status:** the specification is a draft and the implementations are pre-1.0 (release `0.3.4`). APIs, wire and record formats can change between minor releases. The reference servers advertise Level 1 conformance; see [Conformance](#conformance).

---

## The gap in the agent protocol stack

```
Layer 4 → AP2 / ACP     Payment execution        ✓ Exists
        ↑
Layer 3 → A2CN          Commercial negotiation   ← YOU ARE HERE
        ↑               THE EMPTY LAYER
        ↑
Layer 2 → A2A           Agent communication       ✓ Exists
        ↑
Layer 1 → MCP           Agent-to-tool             ✓ Exists
```

**Agents can talk. Agents can pay. Agents cannot safely negotiate commercial terms across organizational boundaries.**

MCP connects agents to their tools. A2A establishes communication between agents. AP2 executes payment. But when a buyer's procurement agent needs to negotiate a contract with a seller's sales agent — two autonomous systems, competing interests, different platforms — there is no protocol for what happens next.

Today it falls back to email. A human clicks a link. Another human responds.

That model breaks the moment both sides deploy agents.

---

## What a bilateral A2CN session looks like

```
✓ Discovery document fetched from seller
✓ Session initiated — session_id: 222118e7-7f18-4a20-9fa6-dd35a945e67d

✓ Round 1: TechCorp offers $95,000 — Acme counters $115,000
✓ Round 2: TechCorp offers $103,000 — Acme counters $105,000 net-45
✓ Round 4: TechCorp accepts $105,000

✓ Transaction record generated — record_hash: _H3cQxZuwkMculi1CXxPNVWQEBMYbasK...
✓ Buyer record_hash == Seller record_hash
✓ A2CN bilateral session complete
```

Two Python processes. Different organizations. Neither controls the authoritative record. The cryptography proves the agreement — not the platform.

**[Run this yourself →](#quickstart)**

---

## Field validation

Three development-environment tests with Shopware's Agentic Commerce Lab explored autonomous selling, signed negotiation exchanges and independently checkable evidence. They were a technical exploration, not production adoption, customer status or endorsement. Read the [A2CN × Shopware case study](https://a2cn.io/case-studies/shopware).

---

## What's new in 0.3

Release `0.3.0` moved the wire protocol to `0.3`, and **it is not wire-compatible with `0.2`**: upgrade both peers together. The current release is `0.3.4`. The [CHANGELOG](CHANGELOG.md) lists every change, release by release, and how to upgrade.

### Protocol and records

- **Session Evidence Record (Section 9A).** A producer-sealed record for *every* terminal outcome, not only accepted deals, classified `bilateral`, `mixed` or `unilateral`. It can record a deal completed over an external channel, including one with a counterparty whose identity verifies but which never signs the completion.
- **One signed envelope for every act.** Offer, counteroffer, acceptance, rejection and withdrawal all sign the same header. The acceptance now attests who accepted, and declines are signed in band.
- **TransactionRecords bind both signatures.** `agreed_terms` is bound to the signed final offer, and both sides of a record can be rebuilt and verified from the record alone (`record_version` `0.4`).
- **Money is pinned.** There is a session money basis (`net` or `gross`), line-item amounts use the `_minor` keys, a currency whose decimal places are unknown is refused, and amounts round half away from zero.
- **The library reports what it implements.** See [Versions implemented](#versions-implemented).

### Also shipped since 0.2.0

- **TypeScript reference implementation** (`reference-implementation/typescript/`), a full port of the Python implementation, held to it by shared test vectors.
- **Eight more platform adapters:** DealHub, Nue.io, SAP Ariba, JAGGAER, Conga, Ironclad, Vendr and DocuSign, for eleven in all. See [Platform integration adapters](#platform-integration-adapters).
- **Human approval pause.** `AWAITING_HUMAN_APPROVAL` holds an offer above the mandate's threshold until a signed approval receipt arrives.
- **Security hardening:**
  - protocol-act and transaction-record signatures are verified;
  - mandate commitment caps are enforced;
  - SessionInit JWTs are bound to their issuer;
  - DID signing keys are restricted to their stated purposes;
  - Ed25519 signing is supported alongside ES256;
  - webhooks are JWS-signed;
  - inbound invitations may be authenticated by signature.
- **Production session stores** for Redis and PostgreSQL behind the `SessionStore` interface, and **UBL 2.1 invoice export** from transaction records.
- **Post-commitment message types are lowercase** (`delivery_notice`, `delivery_acknowledged`, `dispute_notice`, `dispute_resolved`), matching the core messages; the old uppercase values are refused.
- **Concordia fulfillment attestations**, and a documented extension path for multi-party negotiation groups.
- **A two-process HTTP demo** (buyer and supplier as separate servers) and an **EU AI Act Article 14** human-oversight mapping in the spec.

## Protocol highlights

### Session Invitation — solving the cold-start problem

The original discovery model required both parties to have independently deployed A2CN endpoints before they could negotiate. v0.2 adds **Component 8: Session Invitation** — a push-based handshake that lets a buyer invite a supplier who has no A2CN endpoint yet.

```
Buyer agent creates a signed SessionInvitation
    → delivers via BID_CREATED webhook / email / neutral invitation relay
        → Supplier receives, validates signature, accepts
            → Buyer sends standard SessionInit to acceptor's endpoint
                → Normal A2CN session proceeds
```

The invitation is signed using the inviter's DID key (ES256 by default, EdDSA/Ed25519 also supported). The supplier can verify authenticity before activating any endpoint. This is the integration pattern for Fairmarkit and other procurement platforms that use supplier webhooks.

### Platform integration adapters

The repository contains mapping helpers and setup documentation for enterprise and commerce systems. Their presence is not a claim of vendor endorsement, customer status or production certification. They ship in the source checkout, not in the published packages.

**Fairmarkit:** `FairmakitEventParser` translates `BID_CREATED` webhook payloads into A2CN `goods_procurement` terms and translates agreed terms back into Fairmarkit's response API format for `POST /self-service/api/v3/responses/...`. Zero Fairmarkit platform changes required.

**Salesforce Revenue Cloud:** `RevenueCloudAdapter` translates Revenue Cloud Pricing API responses (`/connect/pricing/...`) into A2CN offer terms, and translates agreed terms from the transaction record into Revenue Cloud order payloads (`/connect/qoc/sales-transactions`).

**DealHub:** `DealHubEventParser` translates `quoteReady` webhook payloads into A2CN `saas_renewal` terms via the DealHub Quote API, and translates agreed terms back into DealHub Actions API calls (`POST .../quotes/{id}/actions`) to mark the quote as externally signed.

**Nue.io:** `NueEventParser` translates Nue pricing and subscription data into A2CN `saas_renewal` terms, and translates agreed terms into Nue order creation (`POST {NUE_BASE_URL}/orders`) with `externalReference: a2cn-session-{id}` for audit linkage.

**SAP Ariba:** `AribaEventParser` translates Event Management and Discovery RFx publication payloads into A2CN `goods_procurement` terms, then builds bid and acknowledgement payloads for write-back.

**JAGGAER:** `JaggaerEventParser` translates ASO sourcing events and CHES API event payloads into `goods_procurement` terms, preserving item and lot identifiers for supplier responses.

**Conga:** `CongaAdapter` translates CPQ/CLM quote and agreement data into A2CN terms for SaaS renewals or goods procurement, with Salesforce-native write-back shapes.

**Ironclad:** `IroncladWebhookParser` and workflow translators map signed workflow events into A2CN terms and write agreed metadata back to Ironclad workflows and records.

**Vendr:** Vendr benchmark pricing maps into A2CN `saas_renewal` terms for renewal intelligence and produces audit summaries after agreement.

**DocuSign:** DocuSign post-commitment helpers generate envelope payloads from completed A2CN transaction records and verify Connect HMAC callbacks.

### Deal-type-specific terms schemas

Two registered deal types now have normative JSON schemas:
- `goods_procurement` — adds `delivery_days`, `unit_of_measure`, manufacturer and internal part numbers
- `saas_renewal` — adds `seat_count`, `subscription_tier`, `support_tier`, `auto_renew_terms`, `uptime_sla_percent`

### Impasse detection

`impasse_threshold` field in `session_params`. When N consecutive full rounds show no change in `total_value` from either party, the session transitions to `IMPASSE`. Default N = 3, configurable 1–10.

### Webhooks required at Level 2

Webhook callbacks on all terminal state transitions (`COMPLETED`, `REJECTED_FINAL`, `WITHDRAWN`, `IMPASSE`, `TIMED_OUT`) promoted from RECOMMENDED to REQUIRED for Level 2 conformance. Async delivery uses DID-key JWS signatures and exponential backoff retry.

### Human approval state for high-value commitments

`AWAITING_HUMAN_APPROVAL` is the protocol-level pause state for offers that cross
the mandate's `requires_human_approval_above` threshold. The session resumes when
a signed approval receipt references the paused offer hash, preserving the
negotiation trail while keeping human oversight explicit and auditable.

---

## What A2CN covers

| Component | What it defines |
|-----------|----------------|
| **Discovery** | `/.well-known/a2cn-agent` — how agents find each other and advertise capabilities |
| **Mandate verification** | Cryptographic proof an agent has authority to commit (W3C DIDs, two-tier system). The reference servers support declared mandates and refuse DID-VC mandates; see [Conformance](#conformance) |
| **Session Invitation** *(v0.2)* | Push-based pre-session handshake for parties without deployed endpoints |
| **Offer exchange** | Canonical schema for offers, counteroffers, acceptances, rejections, withdrawals |
| **Deal-type terms** *(v0.2)* | Normative schemas for `goods_procurement` and `saas_renewal` |
| **Session state machine** | Phases, turn-taking, round limits, timeouts, impasse detection, human approval pauses |
| **Transaction record** | Immutable, content-addressed, dual-signed by both parties |
| **Audit log** | Structured EU AI Act compliance output for every terminal session state |
| **Post-commitment lifecycle** | `delivery_notice`, `delivery_acknowledged`, `dispute_notice`, and `dispute_resolved` — normative at Level 3 in v0.2.0 |
| **Session Evidence Record** | A producer-sealed record of any terminal outcome, classifying how much of it each party signed |

### What A2CN is not

- A negotiation strategy or pricing engine — those stay inside each party's system
- A platform or SaaS product
- A competitor to MCP, A2A, UCP, or AP2 — complementary to all of them
- Controlled by any single commercial entity

---

## Ecosystem

A2CN is designed as one layer in a three-protocol substrate for autonomous
commerce:

| Protocol | Boundary |
|----------|----------|
| **A2CN** | Session establishment, mandate verification, commercial terms, transaction records |
| **Concordia** | Negotiation envelope, shared mandate semantics, cross-domain negotiation artifacts |
| **Verascore** | Reputation, scoring, and post-commitment performance signals |

A2CN coordinates with [Concordia Protocol](https://github.com/eriknewton/concordia-protocol) on a joint Agent Mandate Specification and A2A extension path. A2CN is the procurement-vertical layer; Concordia covers cross-domain negotiation semantics. Both compose cleanly on A2A transport.

The A2A extension URI is:

```text
https://a2cn.io/extensions/commercial-negotiation/v1
```

Discussion is tracked in [A2A Discussion #1737](https://github.com/a2aproject/A2A/discussions/1737), including the relationship between A2CN, Concordia, and adjacent negotiation/reputation work.

The joint work includes:
- A shared Agent Mandate Specification covering delegation chains, DID-VC verification, and revocation semantics
- A joint procurement patterns library (`concordia-a2cn/procurement-patterns`) with canonical RFQ, BAFO, and reverse auction patterns expressed in both protocol shapes
- Coordinated A2A extension proposals filed simultaneously

Neither protocol requires the other. Both remain independently usable.

---

## Quickstart

Start with the published library for your language. Both packages are at release `0.3.4`. The [quickstart on a2cn.io](https://a2cn.io/docs/getting-started) has the same steps.

### Python package

Requires Python 3.11+. Install in an activated virtual environment.

```bash
pip install a2cn
python -c "import a2cn; print(a2cn.__version__, a2cn.PROTOCOL_VERSIONS)"
a2cn-verify --help
```

This prints the installed release and its separate protocol-version axes, then the command-line verifier's options.

### TypeScript package

Requires Node.js 20.18.1+. The package is ESM only.

```bash
npm install @a2cn/a2cn
```

This example uses public package exports to sign and verify a canonical hash. Save it as `example.mjs` in your npm project and run `node example.mjs`:

```js
import {
  PROTOCOL_VERSIONS, generateKeypair,
  hashObject, signJws, verifyJws,
} from "@a2cn/a2cn";
console.log(PROTOCOL_VERSIONS.wire);
const { privateKey, publicKey } = generateKeypair();
const digest = hashObject({ total_minor: 10500000, currency: "USD" });
const token = signJws(digest, privateKey);
console.log(verifyJws(token, publicKey) === digest); // true
```

### Run full examples from source

Installing a library does not run a complete negotiation demo. Use a source checkout for the bilateral examples, the MCP servers and the platform integrations. The commands use a POSIX shell; on Windows, activate Python with `.venv\Scripts\Activate.ps1`.

Python:

```bash
git clone https://github.com/A2CN-protocol/A2CN.git
cd A2CN/reference-implementation/python
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -e .

# SaaS renewal demo (4-round bilateral negotiation)
python examples/saas_renewal.py

# Session Invitation flow (Fairmarkit integration pattern)
# Starts a configured supplier server on localhost:8001
python examples/invitation_flow.py
```

The SaaS renewal demo negotiates between two reference parties and compares their independently generated TransactionRecord hashes. The MCP server is not shipped in the package. From the checkout, install its optional dependencies with `pip install -e '.[mcp]'` and run `python mcp_server.py`.

TypeScript:

```bash
git clone https://github.com/A2CN-protocol/A2CN.git
cd A2CN/reference-implementation/typescript
npm ci
npx tsx examples/saas_renewal.ts
```

After `npm ci`, run `npx tsx src/mcp_server.ts` for the source MCP server. The MCP server, platform adapters and UBL export are not included in the published npm package. Running the TypeScript test suite requires Node.js 22.12+.

Source commands follow `main`, which may advance independently of the published packages. Consult the [CHANGELOG](CHANGELOG.md) and pin a release tag when you need a reproducible source checkout.

### Verify a record

Installing the Python package installs `a2cn-verify`: `pip install a2cn`, or
`pip install ./reference-implementation/python` from a source checkout. The npm
package exposes library verifiers; it does not include this command. Put a
deal's TransactionRecord and its session's evidence record in a folder you
supply (installing the package does not create one), and point the verifier at
it:

```bash
a2cn-verify deal/                 # or: python -m a2cn.verify deal/
```

It verifies each record with the library's own checks and fetches the parties'
DID documents from their sites itself (a did:web DID is its own address),
through the bounded resolver. The TransactionRecord holds only its final offer,
so its earlier offers are taken from the evidence record, each a signed act.
For every record it prints `VERIFIED`, `REFUSED:` with the reason, or `COULD NOT
FINISH` with what is missing; the act counts; where the offer history and each
key came from; any extension block (present, sealed, not interpreted); and the
record version judged.

`a2cn-verify deal/ --offline` fetches nothing and uses DID documents saved in
the folder, which is also how a record signed with a since-retired key is
checked. A saved copy is otherwise used only when the live document cannot be
fetched or no longer lists the signing key, and the verdict then says so.
A did:web host must be a name whose addresses are all public; for parties on a
local or private network during development, `--allow-private-did-hosts` lifts
that.
The fetch uses no HTTP(S) proxy, because a proxy makes its own lookup; where
the internet is reachable only through a proxy, run with `--offline` and the
parties' DID documents among the inputs.
Exit status: 0 everything verified, 1 something was refused, 3 nothing was
refused but something could not finish, 2 bad usage.

### Run the test suite

```bash
pip install -e ".[dev]"
pytest tests/ -v
# all tests pass
```

---

## The Fairmarkit integration in under 60 seconds

Fairmarkit fires a `BID_CREATED` webhook when a buyer invites a supplier to a sourcing event. Here is what happens when the supplier has an A2CN agent:

```python
from adapters.fairmarkit_adapter import FairmakitEventParser

# 1. Fairmarkit fires BID_CREATED to your webhook endpoint
bid_created_payload = {
    "request_id": "req-001",
    "items": [
        {"description": "Hydraulic fluid 200L", "quantity": 50,
         "uom": "EA", "unit_price": 360.0}
    ],
    "deadline": "2026-04-10T17:00:00Z"
}

# 2. Parse into A2CN goods_procurement terms
terms = FairmakitEventParser.bid_created_to_goods_procurement_terms(bid_created_payload)
# → {total_value: 1800000, currency: "USD", line_items: [...], delivery_days: 14}

# 3. Negotiate via A2CN session...

# 4. Translate agreed terms back to Fairmarkit response format
response = FairmakitEventParser.terms_to_fairmarkit_response(
    agreed_terms, session_id="a2cn-sess-001", request_id="req-001"
)
# → POST /self-service/api/v3/responses/request/req-001/
```

No Fairmarkit platform changes required. Full end-to-end demo: `examples/invitation_flow.py`.

---

## Protocol stack integration

```
Fairmarkit / Pactum / Zip        Salesforce Revenue Cloud / Dynamics 365
(buyer-side platforms)           (seller-side platforms)
         ↓                                   ↓
         └──────── A2CN session ─────────────┘
                        ↓
              Transaction Record
              (dual-signed, content-addressed)
                        ↓
        ────────────────┴────────────────────────
      AP2              Luminance        Neutral Custodian
   (payment)        (contract)       (record custody / dispute evidence)
```

A2CN fits between the platforms that generate offers and the infrastructure that executes payment and formalizes contracts. Neither side needs to change their internal pricing logic or CRM workflow — A2CN is the exchange layer in between.

---

## Compliance context

The EU AI Act's human oversight requirements become operationally urgent for
high-risk AI systems in August 2026. A2CN gives commercial agents a
machine-readable way to show when human oversight was required, which offer
triggered it, who approved it, and which signed transaction record resulted.

This is why the protocol treats mandate thresholds, approval receipts, audit
logs, and deterministic transaction records as first-class protocol artifacts
rather than platform-local implementation details.

---

## The spec

Full protocol specification: [`spec/a2cn-spec-v0.2.0.md`](spec/a2cn-spec-v0.2.0.md) — 6,300+ lines covering eight protocol components with normative JSON schemas, platform integration patterns across procurement, revenue, CLM, CPQ, renewal, and eSignature systems, and a complete four-round SaaS renewal walkthrough with concrete message envelopes.

**Spec status:** draft. The file keeps the name `a2cn-spec-v0.2.0.md`, but it specifies wire `0.3`: the filename is not the wire version. It has passed four independent critique cycles and is verified against the Python and TypeScript reference implementations (3469 and 2839 tests).

---

## Conformance

The reference servers advertise Level 1 and support declared mandates. They do not verify DID-VC mandates, refuse them at session establishment, and must not be presented as Level 2 implementations. Current implementation limits:

- session-mandate expiry is checked at initiation, not on every act or commit;
- live revocation, counterparty allow-lists and payment-term bounds are not enforced.

The [conformance fixtures](spec/conformance-fixtures/) distinguish active normative behavior from documented known gaps, and the [cross-language vectors](spec/test-vectors/) hold both implementations to the same results.

---

## Versions implemented

The library's own version is its semver and moves independently of the protocol versions a release implements. In code: `a2cn.__version__` and `a2cn.PROTOCOL_VERSIONS` (Python), `PROTOCOL_VERSIONS` in `reference-implementation/typescript/src/a2cn/versions.ts` (TypeScript). A test in each language fails if this table drifts from them.

<!-- versions-table:start -->
| Item | Version |
|------|---------|
| Wire protocol | `0.3` |
| TransactionRecord — emits | `0.4` |
| TransactionRecord — verifies | `0.4` |
| TransactionRecord — known shapes | `0.1` `0.2` `0.3` `0.4` |
| SessionEvidenceRecord — emits | `0.5` |
| SessionEvidenceRecord — verifies | `0.1` `0.2` `0.3` `0.4` `0.5` |
| Specification document | `0.2.0` |
| Python package `a2cn` | `0.3.4` |
| TypeScript package `@a2cn/a2cn` | `0.3.4` |
<!-- versions-table:end -->

A TransactionRecord verifier accepts only `0.4`: the earlier shapes are described by their published schemas but cannot be rebound to their signatures from the record alone, so they are refused.

---

## Repository structure

```
A2CN/
├── spec/
│   ├── a2cn-spec-v0.2.0.md          # Protocol specification (current; specifies wire 0.3)
│   ├── schemas/                     # Normative JSON schemas, one file per published version
│   ├── test-vectors/                # Cross-language vectors both implementations verify
│   └── conformance-fixtures/
├── reference-implementation/
│   ├── python/
│   │   ├── a2cn/
│   │   │   ├── crypto.py            # JCS, SHA-256, ES256/Ed25519 signing
│   │   │   ├── did.py               # did:web resolution
│   │   │   ├── messages.py          # Wire-format dataclasses and the signed act envelope
│   │   │   ├── session.py           # State machine + turn enforcement
│   │   │   ├── record.py            # Deterministic transaction records
│   │   │   ├── evidence.py          # Session Evidence Records (Section 9A)
│   │   │   ├── invitation.py        # Component 8: Session Invitation
│   │   │   ├── server.py            # FastAPI responder (all endpoints)
│   │   │   ├── client.py            # Initiator client
│   │   │   ├── session_store.py     # SessionStore interface + in-memory, Redis, PostgreSQL
│   │   │   └── versions.py          # PROTOCOL_VERSIONS
│   │   ├── adapters/                # 11 platform adapters, each with an integration guide
│   │   ├── mcp_server.py            # A2CN MCP server
│   │   ├── ubl_export.py            # UBL 2.1 invoice export
│   │   ├── tests/                   # incl. conformance/
│   │   └── examples/                # SaaS renewal, invitation flow, Keelvar, LLM and MCP agent demos
│   ├── typescript/                  # TypeScript reference implementation (same layout under src/)
│   └── skills/
│       └── a2cn-negotiation.md      # Reference LLM negotiation skills file (Section 13.9)
├── demos/two_process/               # Buyer and supplier as separate HTTP servers
└── sdk/                             # SDK (planned)
```

---

## Current status

| Milestone | Status |
|-----------|--------|
| Protocol spec v0.2.0 | ✓ Complete — 6,300+ lines, 8 components |
| Reference implementation (Python) | ✓ Complete — 3469 tests passing |
| Session Invitation (Component 8) | ✓ Complete — signed invitations, lifecycle, hosted endpoint pattern |
| Platform adapters | 11 implemented: Fairmarkit, Keelvar, Salesforce Revenue Cloud, DealHub, Nue.io, SAP Ariba, JAGGAER, Conga, Ironclad, Vendr, DocuSign. Each is built against the platform's published API surface and tested against those schemas; see each adapter's **Validation status** section for what has and has not been exercised against a live instance. |
| LLM agent skills file | ✓ Complete — `reference-implementation/skills/a2cn-negotiation.md` |
| End-to-end bilateral demo | ✓ Working — matching record hashes |
| Invitation flow demo | ✓ Working — Fairmarkit BID_CREATED pattern |
| AWAITING_HUMAN_APPROVAL state | ✓ Complete — high-value offers pause until signed approval receipt |
| Deal type registry | Core deal types defined in the specification; a hosted registry is not live yet |
| A2A extension proposal | 🔄 In progress — joint proposal with Concordia Protocol |
| Neutral third-party record custody | 📋 Planned |
| Post-commitment lifecycle (`delivery_notice` / `delivery_acknowledged` / `dispute_notice` / `dispute_resolved`) | ✓ Complete — v0.2.0 |
| SessionStore interface (pluggable persistence for Redis / PostgreSQL) | ✓ Complete — InMemorySessionStore default shipped |
| UBL 2.1 invoice export from transaction records | ✓ Complete — `ubl_export.py` / `ubl_export.ts` |
| TypeScript reference implementation | ✓ Complete — `reference-implementation/typescript/`, 2839 tests passing |
| Session Evidence Record (Section 9A) | ✓ Complete — sealed evidence for every terminal outcome, including external-channel completion |
| SDK (pip + npm) | ✓ Published, release `0.3.4` — `pip install a2cn`, `npm install @a2cn/a2cn` |
| Conformance | Level 1 advertised by the reference servers; see [Conformance](#conformance) |

---

## Who we are looking for

**Platform engineers** at procurement or sales automation companies who have hit the cross-platform agent interoperability problem. If your agent falls back to email when the supplier also has an agent — this is for you.

**Developers building on LangChain, CrewAI, Salesforce Agentforce, or Microsoft Copilot Studio** with agents that need to interact with counterparty agents across organizational boundaries.

**Protocol and distributed systems engineers** interested in open standards work. The cryptographic design, session state machine, and deterministic record generation all have interesting problems. Open issues tagged [`help wanted`](https://github.com/A2CN-protocol/A2CN/issues?q=label%3A%22help+wanted%22) and [`good first issue`](https://github.com/A2CN-protocol/A2CN/issues?q=label%3A%22good+first+issue%22).

**Protocol co-founders with enterprise GTM or BD background** — if you want to help build the standard and the business around it alongside the technical work, reach out at contact@a2cn.io.

---

## Security

- **Report a vulnerability:** use GitHub [private vulnerability reporting](https://github.com/A2CN-protocol/A2CN/security/advisories/new) — please don't open a public issue or discussion for a vulnerability. Full policy: [SECURITY.md](SECURITY.md).
- **Threat model** — what A2CN does and does not defend against: [spec/THREAT_MODEL.md](spec/THREAT_MODEL.md).
- **did:web fetches and invitation delivery** go only to public hosts. `A2CN_ALLOW_PRIVATE_HOSTS=1` lets the reference servers fetch DID documents from, and deliver invitations to, loopback and private hosts, for local development only; never set it on a deployed server. did:web fetches and invitation delivery use no HTTP(S) proxy, because a proxy makes its own lookup: a server or `a2cn-verify` that reaches the internet only through a proxy can't fetch did:web documents, so a server should pre-register them, and `a2cn-verify` can run with `--offline` using DID documents among its inputs.

---

## License

Apache 2.0. See [LICENSE](LICENSE).

---

> *Agents will transact. The question is where they meet and who built the ground beneath them.*
