# Changelog

Each release is a tag on `main`; its notes say what the repository holds at
that tag and what it does not. Dates are the tag's.

## Unreleased — towards v2.2.0, *The detector at work*

On `main` since v2.1.0.

- **The detector made a feature, its rule fixed first** (2 November). The
  README led with the CICIDS2017 model's AUC of 0.999963, an artefact by its
  own results table, for a model the model card rules out for the
  platform's traffic and nothing in the pipeline calls. Rather than present
  the detector as a study, the author kept it as a feature, and ADR 0011
  makes it one: section 7's H, trained again and refused unless it
  reproduces section 7's record exactly, at a threshold chosen by a rule
  written before it was computed — the lowest at which it flags at most
  0.5% of section 7's test days' benign flows and 5% of the operator's
  visits, failing below 95% of their attacks
  (`ml/evaluation/platform_detector.py`) — run on the honeypot's captures as
  they land, each attacking address a finding a day beside GuardDuty's. The
  fourth honeypot run's expectations are pushed with the rule
  (`docs/generalization-protocol.md`, section 8): at least 93% of attacks
  flagged on days nobody has seen, G9's limits on its own traffic, at least
  93% of attacking addresses reported each day with at most 1% of reports
  false, every report matching the offline record, each stored within two
  minutes of its capture landing.
- **The detector put in the pipeline** (built 2 November, deployed on the
  10th). A function in the honeypot stack scores each capture file as it
  lands, with the offline extractor and schema copied into its image
  unchanged and the model refused
  unless its SHA-256 and XGBoost version are section 8's record's; it
  reports each address on the internet that began a flagged flow once a
  day, a file counted once however often it is retried. The workload
  account forwards the findings to the audit account's bus, which admits
  nothing else from it, and they are stored under a fifth source,
  `detector`, which the findings routes and the findings-stored objective
  now count. Not correlated into incidents or triaged (ADR 0011). A test
  pins that a capture file flags exactly the flows the offline record flags
  from it. The README's "What it does" describes both detectors, and no
  longer leads with the CICIDS2017 model's artefact AUC.
- **The audit's second catch** (26 December). The weekly sweep failed in
  December on the dependency audit, and by the 26th the audit refused all
  three manifests on `main`: cross-spawn 7.0.6 in both lockfiles (command
  injection on Windows, critical); in the console's, vite 8.3.5 (remote
  code execution through a development server exposed to the network,
  critical), axios 1.20.0, es-toolkit 1.49.0, ws 8.21.3 and parse5 7.3.0
  (high); and pypdf 6.21.4 in the test pins. Cleared by cross-spawn 7.1.2,
  vite 8.3.8, es-toolkit 1.53.2, ws 8.23.4 and pypdf 7.2.0, each the
  newest patch of the first release line with the fix; by axios 1.22.0,
  one line further, so that a moderate advisory in what the browser runs
  goes too; and by jsdom 27.4.0, because parse5's fix exists only in
  parse5 8 and no jsdom before 27.0.1 accepts that. Two major versions are
  therefore taken, jsdom's and pypdf's, both test-only, and nothing taken
  was published within `dependabot.yml`'s seven-day cooldown. axios and
  es-toolkit (recharts' dependency) ship to the browser, and the console's
  tests stand in for its API module, so all eight calls it makes were sent
  through axios 1.20.0 and 1.22.0 to a local server — by Node's two
  adapters and, inside jsdom, by the one a browser uses — and the same
  requests arrived from both. The 420 backend, 135 infrastructure and 79
  console tests pass unchanged; the console lints and builds, its bundle
  8.7 kB larger, nearly all of it axios. Of the sixteen synthesized
  templates two change, by one asset hash each: the dashboard's bundle and
  the API's image, whose Dockerfile copies nothing this touches. Moderate
  advisories below the gate stay listed, as the gate intends.
- **One advisory ignored, with its reason** (26 December). The same audit
  refuses Pillow 13.0.0 for GHSA-rr9w-vmjp-9cg9 (CVE-2026-137940: a crafted
  image crashes the process in ImageMath's integer divide and modulo), and
  no release fixes it: 13.0.0 is still the latest. Pillow is installed only
  because reportlab requires it; nothing installed calls ImageMath, the
  report contains no image and the API accepts no upload. The audit now
  ignores that one id until a release fixes it, with the reason in the
  workflow and in the threat model's row on the report. Run against a
  requirement that has known advisories, the same command still reports
  them and fails.
- **Semgrep's raised floor met** (26 December). The sweep's other failure
  was Semgrep's. Its rule for RSA key generation moved its minimum from
  2048 to 3072 bits on 5 December (semgrep-rules #4181), and
  `test_ratelimit.py` generates a throwaway 2048-bit key to sign the tokens
  it sends. Both test files that generate such a key now ask for 3072
  bits; the other, `test_auth.py`, is outside the scan. Nothing is
  suppressed. Reproduced with Semgrep 1.181.0 and Semgrep's public rules as
  of 10 November and as they stand now, every rule directory for a
  language the repository contains: on `main` that finding is the only
  difference between the two, and on the changed tree the current rules
  find exactly what the November rules found on `main`. The registry's
  four packs could not be downloaded where this was checked, so that they
  hold the rule is inferred, not seen.
- **The moderate advisories, the console's** (26 December). Below the gate
  and so left listed until now: minimatch (two advisories) and semver, in
  the lint tooling. minimatch's fix exists only in its version 11, which
  eslint accepts from 10.15.0 and typescript-eslint from 8.73.0, so both
  move there, from 10.6.0 and 8.63.0; semver goes to 6.3.2 and 7.8.6. All of
  it is development tooling: the built bundle is byte for byte the one
  `main` builds. The linter reads the same 21 files with no finding and
  still fails a file written to fail; the 79 tests pass. `npm audit` now
  reports nothing at any severity for the console.
- **The moderate advisories, the infrastructure's, and what the library
  would have changed** (26 December). aws-cdk-lib carries its own copies of
  minimatch and semver, so they move only with it: 2.274.0 to 2.279.0, the
  first release that clears every advisory against them (2.278.0 still
  left a low one); the other semver copies go to 6.3.2 and 7.8.6. Every
  template was compared with `main`'s, property by property. Two
  differences were the library changing a default, and both are now
  written in the stacks so that the upgrade deploys neither: the state
  machine's role lost `aws:SourceAccount` from its trust policy (the
  `aws:SourceArn` condition stayed), and dashboard text panels went from
  solid to transparent. No test had noticed the first, so a posture test
  now pins both trust conditions, and fails without the stack's line. What
  still differs, in all sixteen templates, is the library's version record;
  beyond that, the code of CDK's own helper functions, the bucket
  deployment's internal properties, and the panels' background, now stated
  where it was implied. The 136 infrastructure tests pass, and the stacks
  synthesize with the pinned CLI, 2.1146.1.
- **jest's glob, by override** (26 December). The last entries in the
  infrastructure's audit were glob 10 and its minimatch 9 under three jest
  packages. No jest release fixes them: 30.5.2, the latest, moves to glob
  13, whose minimatch is the unfixed 10. The fix is glob 14, so
  `package.json` forces `^14.0.9` under those three packages and nowhere
  else. jest calls glob in three places, none of which this suite's runs
  reach; each was made to run with jest's own glob and with the forced one
  — a project given as a glob, a coverage threshold keyed by one, the hint
  for a module that does not resolve — and printed the same. Remove the
  override when jest's own packages ask for glob 14.0.9 or later. `npm
  audit` now reports nothing at any severity for either lockfile; pip-audit
  still has Pillow's, ignored with its reason above.

## v2.1.0 — Generalization and benefit (2 November 2026)

Phase 5, on top of v2.0.0: what the detector carries to networks it was not
trained on, the platform's own, and what it learns from the platform's own
traffic; the triage model against a larger one; and the chaos log's last
planned run. Every expectation was pushed before its run, and the misses
are recorded beside the hits: G3, G4, G5 and G9 not met; G1, G2, G6, G7, G8
and G10 met; the matched E2 re-run as expected on all six signals. Two
things Phase 5 set out to do were not done, and the record says why: the
second-person cases, due on 31 October, did not arrive with their writers'
own confirmation and are recorded as missing (`docs/triage-eval-protocol.md`,
section 5); the analyst study is recorded as not done (below).

What the tag holds in all: 16 CDK stacks, 609 tests (406 backend at 94%
coverage, 124 infrastructure, 79 console), ten ADRs, eight objectives with
alarms, five chaos experiments, one matched re-run and one rehearsal with
their expected signals committed before each run, 31 defects found by the
project's own tooling and closed with a test or a fix, 33 evaluated triage
cases with two models, the detector measured on three public networks and
on the platform's own honeypot, and a cost measured to the rupee. Outside
it, as at v2.0.0: the demo video, the college's second review, and the
ICSSS 2026 paper's camera-ready if it is accepted (the decision, due on 25
October, is still awaited on 2 November).

- **The detector across three networks.** CICIDS2017, CSE-CIC-IDS-2018 and
  UNSW-NB15 on fourteen shared features, with six expectations pushed before
  any table existed. G1 and G2 met, G3 and G4 not: trained on two networks
  and tested on the third, AUC 0.634, 0.665 and 0.884, never better than the
  better single network, and a model trained on UNSW-NB15 worse than chance
  on both CIC releases. With the destination port, five of six cross cells
  fall (model card, 6.4).
- **The honeypot's third run** (generation 4), from 24 October to 3
  November: packet headers, never payload, captured to a retained bucket
  through the VPC's S3 endpoint, the instance's one credential write-only;
  flows extracted by `scripts/pcap_flows.py`, the operator's visits logged as
  the benign side. Its flows decide G5 and G6.
- **The honeypot's third run, scored** (1 November). Stopped after eight
  days and four hours, short of the ten planned, by the author's decision
  and before any flow was scored; 177,478 flows, 76,668 of them unsolicited
  inbound from 4,412 addresses, and 2 GuardDuty incidents over the same
  days. The model trained on the three public datasets flags 11.7% of the
  unsolicited inbound flows (G5 not met) and 0.43% of the benign (G6 met).
  The visit log is committed with the operator's addresses replaced by
  labels.
- **Trained on the platform's own traffic** (protocol, section 7, its
  expectations pushed before the run). Trained on the honeypot's first five
  days and nine hours, a model flags 99.95% of the next 2.8 days'
  unsolicited inbound flows (G7) and 99.92% of those from 1,233 addresses it
  had not met (G8), but 1.84% of the honeypot's own traffic against a limit
  of 1% (G9 not met); adding the public datasets changes nothing (G10). One
  feature alone reaches 96.41% at 3.11%. `ml/evaluation/honeypot_timesplit.py`;
  model card, 6.5.
- **The matched E2 re-run** (2 November), the chaos log's one planned run:
  the first run's 200 findings and 15-minute denial under the final
  configuration. All six expected signals: the denial reported and alarmed
  in 42 s, 2,401 failed deliveries and none rejected, iterator age 14.1
  minutes at the denial's end and findings-fresh in ALARM 11 min 9 s after
  the flood, nothing reported lost, 200 of 200 stored once IAM's change took
  effect, and the inbox holding the six alarm e-mails in the order of the
  histories and the two control-change messages, nothing else. Detection
  and delivery checked together on an injected failure for the first time
  (`docs/chaos-experiments.md`, E2).
- **Results record their library versions.** The 1 November matrix did not
  reproduce 24 October's cells to the digit (up to 0.036 AUC) after a
  reinstall of XGBoost and NumPy that nothing had recorded; the verdicts are
  unchanged, and every result file now records the versions it ran under.
- **Not done: the analyst study.** At most five participants, one session
  each, cannot measure whether the advisory notes make triage faster or
  better; the limit "not analyst benefit" stands. Decided 2 November.
- **Triage runs kept as records**, another model asked through the same
  prompt (`eval_triage.py --out`, `--model`), and what the model's confidence
  is worth read from the record (`scripts/triage_calibration.py`). The
  second-person case form, with a statement on AI assistance in every row,
  which the converter refuses a row without; no case came back with its
  writer's own confirmation by 31 October, so the source is recorded as
  missing.
- **Every published advisory with a fix cleared** (25 October). The
  manifests carried 28 in the infrastructure's lockfile (two critical), 42 in
  the console's (three critical) and 51 in the backend's pins (37 of them
  Pillow's, 11 pypdf's), with no security pull request raised for any. Fixed
  by aws-cdk-lib 2.274.0, axios 1.20.0, vite 8.3.5, vitest 5.0.5,
  cryptography 50.0.2, Pillow 13.0.0, pypdf 6.21.2 and lockfile updates;
  every existing test passes unchanged, and the synthesized templates differ only in
  the dashboard's deployment function and a trust condition the new library
  adds to the remediation role. Two advisories had no fixed release
  (python-jose, ecdsa) and were unreachable; python-jose was replaced by
  PyJWT later the same day, and ecdsa left with it, after Dependabot's first
  scan raised both as critical and high. A new test pins the path the first
  concerned — a token HMAC-signed with the pool's own public key is refused.
  A dependency audit now runs in the Security workflow on
  every push and weekly. The three Dependabot pull requests open since
  September, which mixed these fixes with major upgrades that break the
  build (TypeScript 7, cdk-nag 3, jsdom 30), are superseded.
- **The audit's first catch** (1 November). CI failed on seven advisories
  published against pypdf 6.21.2 since 25 October, and npm audit, run by
  hand on the console's lockfile, found one more at high severity in
  follow-redirects 1.16.1, which axios pulls in. pypdf 6.21.4 (a test
  dependency, the one that reads the incident report back) and
  follow-redirects 1.16.2 clear them; the 400 backend and 79 console tests
  pass unchanged, and the console still lints and builds. Moderate and low
  advisories below the gate stay listed by `npm audit`, as the gate intends.
- **A claim corrected.** The threat model credited the dashboard's CloudFront
  distribution with a TLS 1.2 floor. On CloudFront's default certificate the
  floor cannot apply, as the stack's own cdk-nag suppression had said since
  it was written; the upgraded library began warning about the setting, and
  the row now says what holds and what does not.
- **Five defects since the tag, thirty-one in all**, each closed with a test
  or a fix and recorded where it was found: a test fixture that held a
  real-format access key, then a shortened one (24 October; gitleaks and
  GitHub's secret scanning; nothing was ever behind either); the advisories
  above, for which no pull request had been raised (25 October); the threat
  model's TLS claim above (25 October); and the flow extractor, which took
  the protocol's placeholder as the honeypot's address and labelled every
  flow the honeypot began as an attack (25 October; `--host` is now refused
  unless it is the capture's commonest address, and the protocol's step
  names the address); and the E2 helper's evidence collection, whose two log
  queries Git Bash rewrote into Windows paths (2 November; the helper sets
  `MSYS_NO_PATHCONV` for every call).

## v2.0.0 — Evaluated and shown (24 October 2026)

The final release of the project as a final-year work: the platform as
built, every planned measurement made and recorded, and the results shown
in the README with the record each comes from. The four gates the project
set itself — a live pipeline, chaos-tested and evaluated, hardened, and
evaluated and shown — are closed, the last with two items the author chose
to leave outside the tag (below).

Since v1.3.0:

- **The honeypot's record closed.** Its second run ended on 22 October
  after nine days and nine hours (short of the ten planned, recorded as
  such) and ten lone SSH brute-force incidents from ten addresses, at a
  cost of $2.26. The last five were labelled by hand by the author and the
  guide, each with a statement that no AI tool helped, and the three label
  files the last four took are kept; the twenty independent cases ran
  57 of 60 at prompt `2026-10-20.2`, exactly as expected before the run
  (ADR 0005, `docs/triage-eval-protocol.md` sections 1 and 7).
- **The last adjudication.** The domain-reputation case's band widened to
  low–medium by its writer and the guide, their reasoning recorded
  verbatim and the original band kept; the recorded runs stand as run and
  read 60 of 60 on the widened band. No adjudication remains open.
- **The README** opens with a results table — latency, the flood, the
  experiments, the restore, the alarms, the triage runs, the access
  controls, the detector, the cost, the defect count — each row naming its
  record; live badges; a corrected architecture; tests and gates; the
  status at the tag.
- **A 12-minute demo script** (`docs/demo-script.md`) with its pre-flight
  list and two live parts, corrected after one evidence session: the
  sample finding types single-quoted, and scene 4 on a real honeypot
  incident, since GuardDuty's generator re-emits existing sample ids
  rather than creating new findings.
- **Two cost decisions as ADRs.** 0009: the API task's NAT gateway — half
  the serving layer's daily cost — replaced by the task's own address
  behind the same security group; *deferred* while the stack runs on
  demand, where the gateway costs cents a session, and taken up if
  always-on serving is wanted. 0010: the Kinesis shard kept through
  v2.0.0 against a queue that would be free, priced at the measurements a
  queue would have to earn; it also records that the stream replay has
  never been performed.
- **Evidence from 24 October:** the SLO dashboard with six objectives in
  OK, a real incident with its malicious verdict and its note, and an
  analyst's 403 beside the 200 the same token gets for reading the queue
  (`screenshots/*2026-10-24.png`).
- **The Security workflow's red span dated:** from its scheduled run of
  12 October to the gate's first green run on the 19th, six days and
  seventeen hours, on a tree the previous run had passed.

What the tag holds in all: 16 CDK stacks, 553 tests (358 backend at 94%
coverage, 116 infrastructure, 79 console), ten ADRs, eight objectives with
alarms, five chaos experiments and one rehearsal with their expected
signals committed before each run, 26 defects found by the project's own
tooling and closed with a test or a re-run, 33 evaluated triage cases, and
a cost measured to the rupee.

Outside the tag, by the author's decision on 24 October: the demo video,
to be recorded from the script when he chooses, and the college's second
review, whose date is not set. Open beyond it, named rather than hidden:
cases from a second person for the triage evaluation, the matched E2
re-run (expectations committed), the restore cut-over, a staging
environment and a second Region, schema validation at ingestion, and the
apex domain. The ICSSS 2026 paper's decision is due on 25 October; if
accepted, its camera-ready adds the acknowledgment the submitted text
lacks.

## v1.3.0 — Hardened (21 October 2026)

Ingestion under ADRs 0007 and 0008; analysts and approvers as two Cognito
groups with the decision refused to the first (403) and recorded for the
second; a WAF and a per-user rate limit, each driven past its limit once;
a restore of both record tables rehearsed and timed (R1: 14 min 1 s and
18 min 20 s to a usable copy, every item accounted for); prompt
`2026-10-20.2` passing the authored cases on their widened bands; a week of
latency measured on the organization's own traffic.

## v1.2.0 — Phase 4 closed (11 October 2026)

Five chaos experiments run; three defects found and fixed — the ingestion
retry policy, the incidents-current alarm twice — each verified by a
re-run; and a fourth found in their evidence, that no alarm notification
had ever been delivered, fixed on 13 October.

## v1.1.0 — Phase 3 (19 September 2026)

Incident correlation end to end, surfaced through the API and the console;
findings pagination and Inspector normalization fixed.

## v1.0.0 — Baseline (1 August 2026)

The multi-account detection pipeline (GuardDuty, Security Hub and Inspector
→ EventBridge → Kinesis → Lambda → DynamoDB), XGBoost intrusion
classification, human-gated SOAR remediation on Step Functions, an
authenticated React console, and FastAPI on ECS Fargate behind an HTTPS
load balancer on a custom domain; documented (README, ADRs 0001–0004, a
Well-Architected review) and evidenced with fifteen screenshots.
