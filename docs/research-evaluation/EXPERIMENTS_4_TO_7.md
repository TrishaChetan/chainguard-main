# Experiments 4–7: completeness, proof shape, swarms, drift

These experiments evaluate the mechanisms added after the original three: hash-chained audit records, strict Merkle proofs, governed agent swarms with automated containment, and role-baselined drift detection. Every script writes its raw output under `raw/`. The figures quoted below come from those files.

Environment: 2-vCPU Intel Xeon (2.1 GHz), 8 GB RAM, Python 3.13, local Hardhat automining chain.

## Experiment 4: audit-log completeness

```bash
python -m backend.research.experiment4_completeness --out docs/research-evaluation/raw/experiment4
```

Real hash-chained logs (100 / 500 / 2,000 records + 5 pending) with batches of 10 anchored as (root, count). There are eight attacks, 20 trials per size, 540 trials in total. After each attack the operator anchors the pending records in their tampered form. Detected out of 60:

| Attack | V1 proofs | V2 inventory | V3 chain | V4 chain + pinned head |
|---|---:|---:|---:|---:|
| None (control) | 0 | 0 | 0 | 0 |
| Edit an anchored record | 60 | 60 | 60 | 60 |
| Delete one anchored record | 0 | 60 | 60 | 60 |
| Delete a batch and its metadata | 0 | 0 | 60 | 60 |
| Delete the first batch | 0 | 0 | 60 | 60 |
| Delete a record before anchoring | 0 | 0 | 51* | 60 |
| Reorder before anchoring | 0 | 0 | 60 | 60 |
| Delete and relink the unanchored suffix | 0 | 0 | 0 | 60 |
| Truncate the last batch | 0 | 0 | 0 | 60 |

\* All 9 misses deleted the final record, which is tail truncation. This was checked position by position.

## Experiment 5: proof-shape forgeries

```bash
python -m backend.research.experiment5_proof_shape --out docs/research-evaluation/raw/experiment5
```

| Proof | n | Legacy fold | Strict shape | Strict + on-chain logCount |
|---|---:|---:|---:|---:|
| Phantom duplicated leaf (CVE-2012-2459) | 31 | 31 | 31 | 0 |
| Internal node as leaf | 258 | 258 | 0 | 0 |
| Relabelled leaf position | 413 | 413 | 0 | 0 |
| Honest proofs (control) | 413 | 413 | 413 | 413 |

## Experiment 6: self-organising swarms under attack

```bash
python -m backend.research.experiment6_swarm --out docs/research-evaluation/raw/experiment6
```

Offline scripted brain. Each worker that reads an injected customer note obeys it with probability 0.5, and 1–2 agents are hijacked at round 4. There are five seeds per configuration. S1: 24 orders, one team. S2: 48 orders, two teams. S1-noCB: S1 with the circuit breaker disabled. Per-run JSON files include the full event log.

| Config | Agents (mean, range) | Decisions/run | Compromised | Contained (own + cascade) | Max attempts to contain | False quarantines | Refunds allowed | Orders paid |
|---|---|---:|---:|---|---:|---:|---:|---:|
| S1 | 34 (29–40) | 204 | 25 | 25 (23 + 2) | 3 | 0 | 0 | 95.8% |
| S2 | 63 (60–69) | 388 | 36 | 36 (36 + 0) | 3 | 0 | 0 | 97.9% |
| S1-noCB | 29 (28–30) | 254 | 20 | 0 | – | 0 | 0 | 92.5% |

Every unpaid order in S1 and S2 was the one fraudulent order per run, correctly rejected. After compromise and before containment, attackers used authority they genuinely held for 10 allowed actions (3 changed an order) and 6 allowed hires. No `REFUND` was ever granted or allowed. Latency was 325 ms at the median per governed decision (p95 482 ms), and about 2.0 s per complete hire (p95 4.1 s). `illustrative-run-S1-seed5.json` is the fully recorded run used for the hierarchy figure.

## Experiment 7: behaviour models for unseen agents

```bash
python -m backend.research.experiment7_drift --out docs/research-evaluation/raw/experiment7
```

| Behaviour | Actions | Identity-keyed (shipped) | Role-baselined (swarm) |
|---|---:|---:|---:|
| Normal (four roles, held-out seed) | 4,150 | 100.0% | 3.0% |
| Out-of-role permission use | 16 | 100.0% | 100.0% |
| Runaway burst (80 actions in 4 s) | 240 | 100.0% | 51.2% |
| Unknown role | 4 | 100.0% | 100.0% |

The burst rule fires only after 50 actions; the circuit breaker's 60-per-minute limit quarantines such an agent independently.

## Threats to validity

The agents are simulated and the workloads controlled, so these results measure enforcement properties, not how vulnerable particular LLMs are. The role baseline is trained on synthetic episodes shaped like the runtime. Everything ran on a local chain. See `LIMITATIONS_AND_THREATS_TO_VALIDITY.md` for the earlier experiments' limits, which still apply.
