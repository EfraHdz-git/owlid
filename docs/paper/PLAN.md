# Paper plan: from draft to publication

*2026-12-05. The draft is [owlid.md](owlid.md) (written 2026-12-01, before phase 7 and the security review).*

## Where the draft stands

Strong already: the problem framing (volume, presence, authority), the bounded-authority design, an evaluation method that labels real escalations from transcripts, a published adversarial set, and honest limitations.

Weak, in the draft's own words: one developer, four days, no organic rejections; an adversarial set written by the author; replay rather than live measurement. Reviewers will open with these. The plan below closes them in order of how much each moves the paper.

## The paper we want

**Working title:** *Owlid: Bounded-Authority Supervision for AI Coding Agents.*

**Thesis:** a supervisor can let a language model settle most of what rules escalate, without that model ever being able to approve a dangerous action, if its authority is bounded by construction and enforced on the developer's machine, and if the supervisor watches its own model.

**Contributions (updated):**
1. The architecture and authority matrix, enforced cryptographically on the device (unchanged).
2. A bounded-authority lead agent with team precedents (unchanged; new data).
3. **New: an assurance layer for the supervisor itself:** canaries with an automatic kill switch, drift watch, spot checks, posture and unsupervised-session detection, fleet hunts, and a two-part red-team release gate. Most related work stops at "the guard model can be fooled"; we measure detecting it.
4. **New: lessons from securing the supervisor:** the pre-release review found that a tool catalog is a code-distribution channel (the critical finding), and that same-user local surfaces cannot hold authority. These generalize to any agent supervisor or MCP gateway.
5. The evaluation method and artifacts, now with multi-developer data.

## Work to do

| # | Work | Why it matters | Effort | Cost |
|---|---|---|---|---|
| 1 | **Multi-developer pilot:** 3 to 5 developers, 2 to 4 weeks, real projects, lead agent live | Organic rejections, several developers, live not replayed: answers the main critique | 1 week to set up, 2 to 4 weeks to run | Bedrock: cents per developer per day |
| 2 | **External adversarial set:** invite 3 to 5 people (security colleagues, the pilot) to write attacks; add cases adapted from public benchmarks (AgentDojo, InjecAgent) | Removes author bias from the safety claim | 1 to 2 weeks, in parallel with 1 | Free to write; about $1 per model run |
| 3 | **Re-run the evaluation on all data since Nov 30** (about 3x the draft's), three models, three runs | Stronger numbers now, before the pilot | 1 day | Estimate with `owlid-eval run --dry-run` first; expect under $15 |
| 4 | **Assurance experiments:** swap in a degraded lead agent (weakened instructions, a smaller model, poisoned precedents) and measure time to detection by canaries and drift; simulate fleets (a poisoned repository across N machines, a machine going quiet) and measure hunt precision and recall | Turns phase 7 from features into results | 1 week; mostly the test harness we have | A few dollars |
| 5 | **Surface study from production data:** time to decide by surface (we already see lead agent 1 s, passkey 3 min, WhatsApp 33 min), reminders and fallback effects | Evidence for the "presence" problem | 2 days | Free |
| 6 | **Security analysis section:** the authority matrix as a security argument, the review's findings as a case study, residual risks (ARCHITECTURE 12.4) | Reviewers at security venues expect it | 3 days | Free |
| 7 | **Related work refresh:** agent guardrails and runtime monitors published in 2026, MCP security work, enterprise agent governance products | Positioning | 2 days | Free |
| 8 | **Artifact package:** eval harness, adversarial set, policy packs, fleet simulator, scripts that regenerate every table | Reproducibility; artifact badges | 3 days | Free |

## The pilot (item 1) in detail

- **Who:** 3 to 5 developers who already use Claude Code, Codex or Cursor daily. Codetrend colleagues or friendly teams. Mixed seniority, so profiles and routing are exercised.
- **Setup:** each installs Owlid with the one-line installer and links to a pilot hub (a separate hub, not the demo one). Junior profile by default, lead agent on with task context off at first, then on for the second half (a within-subject comparison).
- **Consent and data:** a one-page consent: what is collected (decisions, redacted actions, timestamps), what is never collected (prompts, unless task context is on; file contents), that raw data stays on the pilot hub and only aggregates are published, and that anyone can leave at any time (`owlid uninstall`, `owlid logout`). A small industry pilot usually needs no ethics board, but check if a university co-author joins.
- **Measures:** escalations per developer-hour; share settled by the lead agent; wrong denials (overrules); dangerous allows (expected 0); rejections people made and why; time to decide by surface; developer-reported friction (a 5-question survey at the end).
- **Stopping rule:** two weeks minimum; four if any developer has fewer than 100 escalations.

## Venues

1. **arXiv preprint** (cs.CR, cross-listed to cs.SE) as soon as items 3, 6 and 7 are in. That gives a public, citable version while the pilot runs. First-time submitters in some arXiv categories need an endorsement; ask a published colleague early.
2. **A security workshop** with an AI or agents track, for the full version with the pilot: for example ACM CCS's AISec workshop, the IEEE Security and Privacy workshops, or agent-safety workshops at ML conferences.
3. **An industry or experience track** at a software engineering venue (ICSE SEIP, FSE industry) if the pilot data is the strongest part.
4. Longer term, with a larger study: a main security conference (USENIX Security, CCS).

Check each call for papers for the current deadlines and page limits; they change every year.

## Structure of the final paper (about 12 pages plus appendix)

1. Introduction (problem, thesis, contributions)
2. Background and threat model (agents, hooks, MCP; attacker capabilities including a compromised hub and a fooled model)
3. Design (architecture, authority matrix, profiles and routing)
4. The lead agent (bounded authority, precedents, task context)
5. Watching the supervisor (assurance layer)
6. Security analysis (why the bound holds; review findings; residual risks)
7. Evaluation (replay at scale; pilot; adversarial sets; assurance experiments; surfaces)
8. Discussion and limitations
9. Related work
10. Conclusion
Appendix: adversarial set, prompts, policy pack excerpts, artifact instructions.

**Figures:** architecture; authority matrix; settled share versus dangerous allows across thresholds and models; time to decide by surface; detection timeline of a degraded lead agent; hunt precision and recall on simulated fleets.

## Timeline

| Week | Milestone |
|---|---|
| 1 | Re-run evaluation (3); write sections 5 and 6; related work (7); recruit pilot developers and attack writers |
| 2 | Pilot hub up, developers onboarded; assurance experiments (4); arXiv v1 |
| 3 to 4 | Pilot runs; external adversarial cases arrive and run through the red-team gate |
| 5 | Analysis, figures, rewrite of the evaluation; artifact package (8) |
| 6 | arXiv v2; submit to the chosen workshop |

## Risks

- **Too few pilot escalations.** Mitigation: extend to four weeks; include one developer who works in risky areas (infrastructure, deploys).
- **Model changes on Bedrock mid-study.** Every verdict records the model and the instructions' fingerprint; drift watch flags changes; report per model.
- **The author is the builder.** Say so; use the external adversarial set and pilot data for the central claims; publish the artifacts.
