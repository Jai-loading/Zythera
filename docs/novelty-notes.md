# Preliminary Novelty & Prior-Art Screen

> **Scope & honesty note.** This is a preliminary literature and open-web screen to calibrate our
> claims before building and writing the paper. It is **not** an exhaustive patent-database search
> (Espacenet, Google Patents, WIPO Patentscope, USPTO full-text classification search were not yet
> systematically queried here) and **not** a freedom-to-operate or patentability opinion.
> Following `docs/papers.md`, source quality is flagged for every entry: peer-reviewed / standard /
> secondary explainer / vendor-industry. Secondary explainers must be replaced by primary PDFs in the
> final thesis bibliography.

---

## 1. Queries executed (verbatim)

1. `"attestation" "cloud posture" "key release" confidential computing 2025 2026`
2. `site:arxiv.org remote attestation confidential computing key release policy 2025 2026`
3. `CNAPP CSPM posture remote attestation TEE fusion trust scoring key release`

Plus prior research already curated in `docs/papers.md` and `docs/preexisting-tech.md` (Keylime case
study DSN 2025, SysTEX'24 cloud trust relationships, 5G VNF continuous RA arXiv:2510.03219, RATS RFC
9334, EAT RFC 9711, Wiz CNAPP explainers).

## 2. What we found — and how it changes our claim

### 2.1 Attestation-gated key brokers and composite policies already exist (well-established)

- **CNCF Confidential Containers Trustee (KBS / Attestation Service)** with **Veraison**-style
  **EAR (EAT Attestation Results)** policy evaluation (Rego resource policies releasing keys when
  evidence status and reference values match).
  - Sources: `https://github.com/confidential-containers/trustee` (canonical project repo),
    explainer with concrete KBS Rego policy: `https://stribog.com/blog/confidential-computing-kubernetes-remote-attestation-tee`
    (type: *industry/blog explainer* — verify directly against Trustee source for thesis citation).
  - **Impact on our claim:** we cannot claim novelty for "a policy engine that gates key release on
    attestation results." That is standard KBS practice. Our claim must be the *specific cross-signal
    fusion and cross-token binding* method, not "policy-based key broker."

- **AWS KMS recipient attestation condition keys** for Nitro Enclaves: `kms:RecipientAttestation:PCR<PCR_ID>`
  and `kms:RecipientAttestation:ImageSha384` (corresponding to `PCR0`). Also documented pattern of
  gating key operations on measured environment at decrypt/encrypt time rather than seeding secrets
  at launch (AWS re:Invent 2025 session *Trust Becomes a Key Policy* referenced in secondary write-ups).
  - Secondary source citing AWS KMS condition keys and re:Invent session:
    `https://www.onlinesummit.com/intelligence/confidential-computing-and-attestation-for-ai-workloads`
    (type: *industry explainer* — cite primary AWS KMS Condition Keys for Nitro Enclaves docs in thesis).
  - **Impact on our claim:** baseline AWS KMS already evaluates PCR pins per KMS request. So the
    comparison in our evaluation ("naive gate") should be carefully framed: naive gate = pinned
    `PCR0` + quote verification **without posture and without continuous cross-signal scoping**,
    which represents baseline attestation gating, while acknowledging AWS KMS *can* re-evaluate PCR
    conditions on every `Decrypt` call (it still does not read CNAPP posture).

### 2.2 Cross-device composite evidence binding exists — for CPU+GPU TEEs

- **Confidential GPU inference key release / composite evidence guides** explicitly state that a broker
  must not combine a passing CPU quote from one machine with a passing GPU quote from another, and
  require recipient binding and owner policy ("composite identity and purpose, bound recipient").
  - Source: `https://cloudsecuritydesk.com/publications/confidential-gpu-attestation-key-release`
    (type: *industry design guide*, Sept 2026 review notes).
  - Also prior art in `docs/papers.md` item 4 (`arXiv:2605.03213`, *When Agents Handle Secrets*):
    mentions *compound attestation for multi-hop chains* and *GPU-TEE overhead* as open challenges.
  - **Impact on our claim:** cross-binding evidence tokens so they refer to the same composite target
    is **an established design principle** in TEE composition. Our specific mechanism still differs
    in three respects:
    1. It binds a **hardware-rooted TEE quote** to a **non-TEE, control-plane CSPM posture token**
       (different trust domain, different issuer root, different adversary model).
    2. The binding key uses `PCR3` (host IAM role measurement) so **IAM role changes** on the host
       break binding to previously scanned posture — not just machine serial/IP matching.
    3. Unlike hardware-only composite attestation (where all evidence sources are silicon-rooted),
       our broker explicitly **de-weights or drops** the auxiliary token in the fully malicious
       provider regime while keeping hardware evidence mandatory. CPU+GPU composition *adds* trusted
       evidence; our fallback *removes* distrusted auxiliary evidence — an asymmetric operation.

### 2.3 Cloud posture / CNAPP and TEE attestation remain largely separate in what we found

- Query 3 returned predominantly generic CNAPP/CSPM product pages (e.g., Pivot Point Security
  `https://www.pivotpointsecurity.com/software-as-a-service-saas-security/`, AccuKnox GitHub
  `https://github.com/accuknox`) and unrelated "App Attest" mobile-device material — i.e., **no direct
  hit in this query on fusing CSPM attack-path posture with a TEE quote inside a single continuous
  key-release decision**. That absence in three web queries is weak evidence of non-existence, not proof.
- Adjacent commercial confidential-AI platforms exist (e.g., Fortanix Armet AI
  `https://www.fortanix.com/platform/armet-ai`, NVIDIA confidential AI
  `https://www.nvidia.com/en-eu/data-center/solutions/confidential-computing/`). Vendor pages describe
  turnkey confidential AI + attestation, not public algorithms for fusing CNAPP security-graph
  toxic combinations into continuous scoped key release. Commercial internals are closed-source, so
  patent databases are the more important place to check before filing.
- Academic hit on "attested key release": *Confidential Computing with Attested Key Release for
  Zero-Trust Industrial Cyber-Physical Systems* (Mittal, Gupta; surfaced via Baidu Xueshu index,
  `http://xueshu.baidu.com/s?wd=paperuri:(1y6q0rd0u74p0xc0qv4808h0cs389323)...` — type: *citation index
  stub; full text not reviewed*). Action: retrieve and read full text before thesis submission; title
  indicates zero-trust industrial CPS key release — must check whether posture signals are included.

### 2.4 Useful standards/regulatory evidence that supports our design choices

- **BSI Cloud Computing Compliance Criteria Catalogue C5:2026 (v1.0.1), OPS-32 / OPS-33.**
  - Secondary explainer: `https://c5-readiness.de/en/c5-confidential-computing`.
  - Key points reported: OPS-32 requires documented policies/safeguards for confidential computing;
    OPS-33 requires remote attestation with a customer verification interface; the supplementary
    notes distinguish attestation scenarios by *who verifies the evidence* — evidence verified by a
    provider-controlled service with only a "green tick" returned to the customer is rated weak,
    whereas **customers verifying the evidence themselves** is rated a stronger scenario. OPS-32
    also lists TCB update assessment (relevant to our `PCR1` TCB patch-floor tracking).
  - **Why this matters for us:** (a) independently citable motivation for our **offline bundle verifier
    in browser/CLI** ("don't trust a green tick from the compute provider"); (b) regulatory grounding
    for TCB freshness tracking. Replace secondary explainer with official BSI C5:2026 PDF in thesis.

- **NIST IR 8320E (initial public draft, May 2026)** and **ANSSI October 2025 position paper on
  confidential computing**.
  - Both surfaced via secondary summary `https://techyorker.com/confidential` (type: *secondary tech
    article*). Reported themes: restricting model-weight/data key release to attested environments,
    binding keys to evidence, recording accepted evidence, revocation paths; ANSSI stresses that TEE
    hardware alone is insufficient without deployment hardening and full TCB coverage.
  - Action: **verify primary NIST / ANSSI documents directly** before citing exact section numbers.

- **Scopelliti et al. (SysTEX'24)**, **Ruffin et al. (DSN 2025)**, **Benedictis et al. (arXiv:2510.03219)** —
  already assessed in `docs/papers.md` (peer-reviewed / arXiv). They anchor our threat-model honesty
  (R1 vs R2 regimes), hysteresis motivation (false positives in Keylime), and policy-driven remediation.

## 3. Refined, defensible novelty statement (post-screen)

> "Existing systems gate keys on attestation quotes (KMS recipient conditions, Trustee KBS), perform
> composite attestation across hardware TEEs (CPU+GPU), and perform continuous integrity monitoring
> of nodes (Keylime, 5G VNF RA), while CNAPP tools model environmental exploitability separately.
> Within the limits of this preliminary screen, we did not identify work that fuses a hardware TEE
> quote with a separately rooted cloud-posture attestation **cryptographically cross-bound by
> enclave module ID and host IAM-role PCR (`PCR3`)** to prevent cross-host evidence splicing, drives
> a **five-way key-release decision including a scope-bound `AggregateOnly` key envelope**, and
> explicitly **de-weights the posture channel to quote-only gating under a fully malicious provider
> regime**, with continuous revocation governed by differential hysteresis."

We deliberately **narrowed** our claim compared with early brainstorming:
- Dropped: "novel verification layer," "novel attestation-gated key broker," "novel composite attestation."
- Kept (and must defend empirically in evaluation): cross-domain evidence-binding method (A10), toxic-combination-aware scoped release (`AggregateOnly` vs `FullRaw`), threat-model-conditioned signal de-weighting (R2), and measured detection-vs-latency trade-off.

## 4. Remaining checks before formal thesis submission or any patent filing

- [ ] Retrieve and read *Mittal & Gupta* ("Confidential Computing with Attested Key Release for
      Zero-Trust Industrial CPS") full text — closest title hit.
- [ ] Systematic patent search on **Google Patents / Espacenet / WIPO Patentscope / USPTO** with CPC
      classes `G06F 21/53` (isolation/enclaves), `G06F 21/57` (integrity/attestation), `H04L 9/32`
      (message authentication) crossed with keywords `posture`, `CNAPP`, `CSPM`, `toxic combination`,
      `continuous attestation`, `scoped key`, `degrad* attestation`.
- [ ] Search USPTO/assignee portfolios of AWS, Microsoft, Google, Intel, AMD, NVIDIA, Palo Alto Networks
      (CNAPP/Cortex), Wiz (Google), CrowdStrike, Fortanix for attestation + posture key-release patents.
- [ ] Verify primary PDFs: BSI C5:2026 v1.0.1 (OPS-32/33), NIST IR 8320E draft, ANSSI CC position paper,
      AWS KMS Nitro recipient attestation condition keys, Confidential Containers Trustee policy docs.
- [ ] Verify whether arXiv:2512.23480 (agentic supply-chain defense listed in `research_papers.md`) or
      arXiv:2605.03213 pre-empt specific composition claims.
- [ ] Consult patent counsel before public code/paper release if patent filing remains a goal.
