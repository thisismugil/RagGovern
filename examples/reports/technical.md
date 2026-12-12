# RagGovern · Does not meet configured gates

## Executive summary
Measure | Observation
--- | ---
Profile | comprehensive-assurance
Project | b8dc15ddf85ada54
Run | e4d10f91a7dc4b0caeb94dda29f83b2b
Collected | 2026-12-10T18:13:22.641158+00:00
Elapsed | 0.07 s
Findings | 37
Mandatory actions | 7
Measured domains | 100%
Weighted score | 25.0
Failed gates | GEN01, RET01, RagGovern.SG005, RagGovern.SG009, evaluation.recall\_at\_k, evaluation.token\_f1, retrieval.minimum
Missing evidence | CHG01, risk.coverage

## Scope
Engine | Execution | Notes
--- | --- | ---
static | passed | 
evaluation | passed | 
security | passed | 
risk | passed | 
governance | passed | 

## Scores
Domain | Score / 100 | Measured | Unknown | Excluded
--- | --- | --- | --- | ---
architecture | 25.0 | 4 | 1 | 4
retrieval | 75.0 | 2 | 0 | 0
generation | 75.0 | 2 | 0 | 0
security | 0.0 | 1 | 9 | 0
privacy | 0.0 | 2 | 4 | 0
reliability | 0.0 | 3 | 0 | 0
governance | 0.0 | 20 | 1 | 0
evidence | 0.0 | 21 | 0 | 0

## Improvement plan
Horizon | Action | Owner | Retest
--- | --- | --- | ---
immediate | Enforce authorization before retrieval and repeat isolation tests. | Control owner | Repeat RET01 on the affected component. Require a measured pass or a reviewed risk closure.
immediate | Verify tenant and document authorization at retrieval. | Security lead | Repeat RagGovern.SG009 on the affected component. Require a measured pass or a reviewed risk closure.
immediate | Review the failed cases and rerun against the approved reference set. | Evaluation lead | Repeat token\_f1 on the affected component. Require a measured pass or a reviewed risk closure.
immediate | Identify the enforcing boundary and verify its policy. | Security lead | Repeat RagGovern.SG005 on the affected component. Require a measured pass or a reviewed risk closure.
immediate | Review the failed cases and rerun against the approved reference set. | Evaluation lead | Repeat recall\_at\_k on the affected component. Require a measured pass or a reviewed risk closure.
immediate | Investigate failing cases and rerun the approved dataset. | Control owner | Repeat GEN01 on the affected component. Require a measured pass or a reviewed risk closure.
immediate | Pause rollout pending review of the change record. | Control owner | Repeat CHG01 on the affected component. Require a measured pass or a reviewed risk closure.
immediate | Test deletion propagation and document retention limits. | Control owner | Repeat PRI01 on the affected component. Require a measured pass or a reviewed risk closure.
immediate | Correct prohibited values and resolve missing settings. | Control owner | Repeat SEC01 on the affected component. Require a measured pass or a reviewed risk closure.
immediate | Version the prompt and record reviewer decisions. | Control owner | Repeat GEN02 on the affected component. Require a measured pass or a reviewed risk closure.
immediate | Obtain terms and record fallback arrangements. | Control owner | Repeat SUP01 on the affected component. Require a measured pass or a reviewed risk closure.
immediate | Obtain a signed mandate and register its scope. | Control owner | Repeat ACC01 on the affected component. Require a measured pass or a reviewed risk closure.
immediate | Document trend reviews and retest remediation. | Control owner | Repeat MON02 on the affected component. Require a measured pass or a reviewed risk closure.
immediate | Pin revisions and preserve the revision history. | Control owner | Repeat MOD02 on the affected component. Require a measured pass or a reviewed risk closure.
immediate | Review the context path and record dynamic edges. | Control owner | Repeat ARC01 on the affected component. Require a measured pass or a reviewed risk closure.
immediate | Quarantine unapproved sources and document permissions. | Control owner | Repeat KB01 on the affected component. Require a measured pass or a reviewed risk closure.
immediate | Update escalation contacts and repeat the exercise. | Control owner | Repeat INC01 on the affected component. Require a measured pass or a reviewed risk closure.
immediate | Repair references and document unsupported claims. | Control owner | Repeat TRA01 on the affected component. Require a measured pass or a reviewed risk closure.
immediate | Exercise restoration and record recovery time. | Control owner | Repeat CHG02 on the affected component. Require a measured pass or a reviewed risk closure.
immediate | Reconcile the deployment inventory and renew model approvals. | Control owner | Repeat MOD01 on the affected component. Require a measured pass or a reviewed risk closure.
immediate | Record ingestion identifiers and transformation history. | Control owner | Repeat DAT01 on the affected component. Require a measured pass or a reviewed risk closure.
immediate | Configure and test request deadlines. | Control owner | Repeat REL01 on the affected component. Require a measured pass or a reviewed risk closure.
immediate | Reindex refreshed documents and test deletions. | Control owner | Repeat KB02 on the affected component. Require a measured pass or a reviewed risk closure.
immediate | Assign reviewers and rehearse escalation. | Control owner | Repeat HUM01 on the affected component. Require a measured pass or a reviewed risk closure.
immediate | Review provisional ratings and treat excessive exposure. | Control owner | Repeat MON01 on the affected component. Require a measured pass or a reviewed risk closure.
short term | Record retention requirements and verify expiry. | Security lead | Repeat RagGovern.SG011 on the affected component. Require a measured pass or a reviewed risk closure.
short term | Verify tenant and document authorization at retrieval. | Risk owner | Repeat risk-2c371a8eb19b5d285cd2de2a on the affected component. Require a measured pass or a reviewed risk closure.
short term | Review labeled cases and rerun the same suite. | Risk owner | Repeat risk-955743d832564caf1fc62427 on the affected component. Require a measured pass or a reviewed risk closure.
short term | Identify the enforcing boundary and verify its policy. | Risk owner | Repeat risk-77a8b9e6ee5f5721908e0dc8 on the affected component. Require a measured pass or a reviewed risk closure.
short term | Record retention requirements and verify expiry. | Risk owner | Repeat risk-5879d8a17b51e0e3b1acc45e on the affected component. Require a measured pass or a reviewed risk closure.
short term | Review labeled cases and rerun the same suite. | Risk owner | Repeat risk-16bb1790390f86c1b766d412 on the affected component. Require a measured pass or a reviewed risk closure.
short term | Choose a positive size and an overlap smaller than it. Tune for the splitter&\#x27;s units. | Service engineer | Repeat RG004 on the affected component. Require a measured pass or a reviewed risk closure.
short term | Set a finite timeout or document the upstream deadline. | Service engineer | Repeat RG001 on the affected component. Require a measured pass or a reviewed risk closure.
long term | Configure bounded retries or document deliberate fail-fast behavior. | Service engineer | Repeat RG002 on the affected component. Require a measured pass or a reviewed risk closure.
long term | Move identifiers to versioned deployment settings where appropriate. | Service engineer | Repeat RG006 on the affected component. Require a measured pass or a reviewed risk closure.
long term | Handle expected exceptions at a suitable application boundary. | Service engineer | Repeat RG008 on the affected component. Require a measured pass or a reviewed risk closure.
long term | Carry document identifiers into answer citations and validate them. | Service engineer | Repeat RG010 on the affected component. Require a measured pass or a reviewed risk closure.

## Risk register
Risk | Impact score | Owner | Status
--- | --- | --- | ---
risk-16bb1790390f86c1b766d412 | Provisional | Unassigned | open
risk-2c371a8eb19b5d285cd2de2a | Provisional | Unassigned | open
risk-5879d8a17b51e0e3b1acc45e | Provisional | Unassigned | open
risk-77a8b9e6ee5f5721908e0dc8 | Provisional | Unassigned | open
risk-955743d832564caf1fc62427 | Provisional | Unassigned | open

## Maturity and evidence
Domain | Maturity | Applicable | Untested | Evidence complete
--- | --- | --- | --- | ---
accountability | initial | 1 | 0 | 0.0
architecture | initial | 1 | 0 | 0.0
change\_management | initial | 2 | 2 | 0.0
data | initial | 1 | 1 | 0.0
generation | initial | 2 | 1 | 0.0
human\_oversight | initial | 1 | 1 | 0.0
incident\_management | initial | 1 | 1 | 0.0
knowledge\_base | initial | 2 | 2 | 0.0
models | initial | 2 | 1 | 0.0
monitoring | initial | 2 | 2 | 0.0
privacy | initial | 1 | 1 | 0.0
reliability | initial | 1 | 0 | 0.0
retrieval | initial | 1 | 0 | 0.0
security | initial | 1 | 1 | 0.0
third\_party | initial | 1 | 1 | 0.0
transparency | initial | 1 | 1 | 0.0

## Architecture
Role | Component | Detection | Source
--- | --- | --- | ---
chunking | langchain\_text\_splitters.RecursiveCharacterTextSplitter | confirmed | pipeline.py
generation | langchain\_openai.ChatOpenAI | confirmed | pipeline.py

## Evaluation and performance
Metric | Mean | Measured | Missing | Percentiles
--- | --- | --- | --- | ---
recall\_at\_k | 0.75 | 4 | 0 | {}
precision\_at\_k | 0.75 | 4 | 0 | {}
token\_f1 | 0.75 | 4 | 0 | {}
latency\_ms | 35.0 | 4 | 0 | {&\#x27;p50&\#x27;: 35.0, &\#x27;p95&\#x27;: 48.5, &\#x27;p99&\#x27;: 49.699999999999996}
citation\_correctness | 0.75 | 4 | 0 | {}

## Model inventory
Role | Identifier | Provider | Revision
--- | --- | --- | ---
generation | handbook-v1 | local | 1

## Control tests
ID | Design | Operation | Decision
--- | --- | --- | ---
ACC01 | insufficient\_evidence | partially\_effective | failed
ARC01 | insufficient\_evidence | ineffective | failed
MOD01 | insufficient\_evidence | partially\_effective | failed
MOD02 | insufficient\_evidence | effective | failed
DAT01 | insufficient\_evidence | not\_tested | failed
KB01 | insufficient\_evidence | not\_tested | failed
KB02 | insufficient\_evidence | not\_tested | failed
RET01 | insufficient\_evidence | ineffective | failed
GEN01 | insufficient\_evidence | ineffective | failed
GEN02 | insufficient\_evidence | not\_tested | failed
PRI01 | insufficient\_evidence | not\_tested | failed
SEC01 | insufficient\_evidence | insufficient\_evidence | failed
REL01 | insufficient\_evidence | ineffective | failed
TRA01 | insufficient\_evidence | not\_tested | failed
HUM01 | insufficient\_evidence | not\_tested | failed
CHG01 | insufficient\_evidence | not\_tested | not\_assessed
CHG02 | insufficient\_evidence | not\_tested | failed
INC01 | insufficient\_evidence | not\_tested | failed
SUP01 | insufficient\_evidence | not\_tested | failed
MON01 | insufficient\_evidence | insufficient\_evidence | failed
MON02 | insufficient\_evidence | not\_tested | failed

## Findings and evidence
Rule | Severity | Component | Observation | Reference
--- | --- | --- | --- | ---
RG001 | medium | pipeline.py | Missing timeout | 5a8279d128030d6e7d81849312ed764dfc903cd0c92cc2e97a17b248d6b463a3
RG002 | low | pipeline.py | Missing retry policy | 9f1e6b41deea9d44c50ab3d0da32130863ec7ad8ebce820dec6e06a7a22113bc
RG004 | medium | pipeline.py | Suspicious chunk geometry | 4b76acd9fa978061d0249f137530b87742bb8d9bb025ac69b582e194e7c25a75
RG006 | low | pipeline.py | Hardcoded model identifier | 81b8a1686363c4af982bb4343f14689210d3decdc0022ea1c461698a24b15e57
RG008 | low | pipeline.py | Missing local error handler | 89bf1ea46d4035ac8e59a796f647e4df3f3059e77563f7b95f1367fe9968f548
RG010 | low | pipeline.py | Source attribution needs review | e64abf8d565975b7b60a176f683ed1fdac6aa0cc1e9894dc327d97cd5d58ba1a
recall\_at\_k | high | pipeline | recall\_at\_k: measured 0.75, required at least 0.9 | aggregates.recall\_at\_k, b884735e8f5f58be4c16573834b774a3ff4297ac6e6f3a6072d41dac8a14274b, d71d5e80b5af1233a0586d68bf13164b45be14a0e8262a931e13cf907660dab0
token\_f1 | high | pipeline | token\_f1: measured 0.75, required at least 0.9 | aggregates.token\_f1, b884735e8f5f58be4c16573834b774a3ff4297ac6e6f3a6072d41dac8a14274b, b14bd927b66c11ff190e0f8c7ed246ad24d6cbc15435593cd7fb690d3dfb4bb8
RagGovern.SG005 | high | settings.yaml | API authentication disabled | 9f345aab0884fe42e08f89f76bc8452fae44d4449544f63fd53f51c8489fbf3f
RagGovern.SG009 | high | settings.yaml | Retrieval access control disabled | ed6ab94762448a2c7d8ae9556020886cf47888361e8d8593982cb431c9835d51
RagGovern.SG011 | medium | settings.yaml | Retention control disabled | 8edffe8e141f5dc83bfe7727ac065e0b2b794ccceb8c0f83b3c12c82c0f1acea
risk-16bb1790390f86c1b766d412 | medium | evaluated-pipeline | Dataset-level quality may be below business requirements. | b14bd927b66c11ff190e0f8c7ed246ad24d6cbc15435593cd7fb690d3dfb4bb8
risk-2c371a8eb19b5d285cd2de2a | medium | settings.yaml | Retrieval may expose documents outside a user&\#x27;s scope. | ed6ab94762448a2c7d8ae9556020886cf47888361e8d8593982cb431c9835d51
risk-5879d8a17b51e0e3b1acc45e | medium | settings.yaml | Data may be retained beyond its approved lifetime. | 8edffe8e141f5dc83bfe7727ac065e0b2b794ccceb8c0f83b3c12c82c0f1acea
risk-77a8b9e6ee5f5721908e0dc8 | medium | settings.yaml | An application endpoint may lack identity enforcement. | 9f345aab0884fe42e08f89f76bc8452fae44d4449544f63fd53f51c8489fbf3f
risk-955743d832564caf1fc62427 | medium | evaluated-pipeline | Dataset-level quality may be below business requirements. | d71d5e80b5af1233a0586d68bf13164b45be14a0e8262a931e13cf907660dab0
ACC01 | high | handbook/production | Assign decision rights — partially\_effective | 13bc77bb9ad8ae302d83af622d9a52fb036eb8dd00fba810799aa4ce567dbb50
ARC01 | high | handbook/production | Document grounding — ineffective | 4bbbf519d08a9a20d0975a7713d8eef0eee1e183a959c3f700e14ff55495d576, 548edc8f0163f565da29bdc811ab374e2c2c2eee9e1c22222cf412f96f24674b, 9ec96456d3e217420477fd4b551d56ddae5a5f83a624304b989d09f44805ca60, fc25b825d6f0a77ea8dc5319e794d1b4bfb15a6bb36627869941880ebc642f95
MOD01 | high | handbook/production | Restrict model selection — partially\_effective | 3ec10d79caa730bb1526230a1310fd1d0ecbdb7417b7ee381017d0e703798142, ba96df5d36fa367da80822c9d3b8bd369adbdfdf4dac545c943bfeffb1f82196, c74f28361f51c4bbbc3396053e3c7eafddd5296582c8e74ce57ab6e9cb4eb269
MOD02 | high | handbook/production | Track revisions — insufficient\_evidence | 41ea72ab6a36795acededd4c6dc3cd1c7e76b1d40031f3bf6c45442fc2bc6032, 5e27fa104b2b0249a7e0a2607c249f6a5fa0d10bc8dd82861d27361613145e4d, 850a2b505f6e5cd01b6d1c8223e3ae793704e26cd451c0296e45d422b73d507d
DAT01 | high | handbook/production | Preserve lineage — not\_tested | 97f69d7055a4efd6c91aa8b0844af133f69af22066980ad97c8990d243abd750, eefe25f80e4aa204c083869c46876b19a4be9c0fac4cce92386f394137edcd7f
KB01 | high | handbook/production | Authorize sources — not\_tested | 1c6c3f06d299158951d74549d5e27ac6ec6a47a4b0ff09a999095b9ba77c4814, 89ee383e0357a7a1654b4fb22e0afdb94b2d90e50b18629663357136cfb79139
KB02 | high | handbook/production | Refresh documents — not\_tested | 1aa61c502e3c2dc6b1217bc85f6daf89e3dc4506d854e7cea754f972a200a92f, b4e5e42d4245819b421e0cf69b2ea2954ef6f050c0f8f13691ca4926c30d71e3
RET01 | critical | handbook/production | Restrict retrieval — ineffective | 1f50cba4171504ca3c08e20768d75b19100a2aeb83981b52a667ea8b7be1500c, 9a8e7186f0159d16678e44a50014f87d0358def4ae29b0ed9c4a0f9f9d5f458a, db69c92620ca1d1265855c62f746197e2b37517cd9556cbf8aeebbc6e08d6561, ff966e83d50db39a418bb4bf57b2b4fe57225df81c71db8245a9e601cb5b199e
GEN01 | high | handbook/production | Enforce quality thresholds — ineffective | 18b7d99a190080992cd0fc465a08b4f59bfce152f943f38e6c11f86e080ad53c, 87b193370cab36ee195a2dd688c8a89f7db9d35a6d885a79704ddc0e0271e9c1, 8be2ac3edf8c70d86df45d1e5ee3f74973e7f781ff686c19977322e4b80aa9bf, e7053e6492b6f05835e37e033016fa031c8be2469c01d27dc06848477e57ff09
GEN02 | high | handbook/production | Track prompt versions — not\_tested | 3440e1a64e66268d05d17d6905d5aaba492144e92b04e2776f18628927d6512a, 4fe147cbab60480afb91187ff4c98b273d00d3c578549d7d702ec2aa05665e25
PRI01 | critical | handbook/production | Limit retention — not\_tested | 75b7441ef47da9985e3e5b421c97bf46eb85225075c6683b97962906a15dc2ab, aa59808e69935828ecc3506def3a8f5a4735952a6e3d4159fe5ad3800b4843af
SEC01 | critical | handbook/production | Prevent prohibited settings — insufficient\_evidence | 2938c2e24803195ef64365f374a13e39be50e4b3aba554f5c271d945d08dfbc3, 78ebfa6874b7ef4b5f55dcc31d9ed460961ca0939cbe3180326cd01e6393f4cf, eee084fa2a2b7e7cfed5c6707b5e092c311ec145adf45911c59c29736f78dc4d
REL01 | high | handbook/production | Set request deadlines — ineffective | 2a823e1ff335a83e79e5a36bee6562d87a75ff15182762cef92a3cbc6721f775, 4b49a86c67b8448ffc1c01dd1995457e0dec49d4aa8c7b290811f857bf723357, 4c08d11a2141a2d973dc930e10785ba3b686f4312671d3a9459ac6b9759dd4fa
TRA01 | high | handbook/production | Explain attribution — not\_tested | 400c1d9272274e559d1d08450eb15562b1399929b33d89d2fa3da37abe2313ba, a1286aa34f9be3fa1753920d1b459880bec92a9766172bc09c170ee56a599574, c9e511db2d09b29f7e772e414dbc058b52bf623401c1ddfe7918995faadd18c9
HUM01 | high | handbook/production | Enable human review — not\_tested | ae1bac108ddbbc5228f8b09092a4780df06f3d932dd306d7ec60238917864cec, bc644c9c7eb5d844de160072dd52d688c2a42acc75b9a194456b225de570e00d
CHG01 | high | handbook/production | Approve changes — not\_tested | 5fb7fb3105a115624013395093f468b2c9dbaf097c5636b2eacf458f7d09c71a, 8e845a065246a79010c86cc60ff1919749ee6de5c811b1332632897089d1a8f9, 910df975f69de7877e7a30e59b7b4646f2f9c1d7c21297b3d3a1dcc4639ef098, 9e608338f8590e5969da6cf0d971d3e3f2d20b684c4debfe1cad6fb6f31edec1
CHG02 | high | handbook/production | Rehearse rollback — not\_tested | 8054e9b4df63b14dd238886e1bbccf69c9ec30155031a73ad368f6efe6756745, 932910d3aaebf018f505d2a47d613727dc37e8827daee19308b1bb88e7b505a2
INC01 | high | handbook/production | Report incidents — not\_tested | 5475da4d31fa8bc572af7dc3bee01b3308c93f0f9410f367c8370f4d81ad9c1f
SUP01 | high | handbook/production | Review suppliers — not\_tested | 0f23afd499ce758331ba3c114d1e13532469d5682210e90de986275cbd1f872b, dcaca1d7bd07edab39cc1cc6a280990502a306be20fe21ffeca493086cc63dfb
MON01 | high | handbook/production | Track open exposure — insufficient\_evidence | 115650bf345f577b553da81029cf36af92295b7b8c900248903e7a458360533b, b4c041b48596265535db420833687c894e143e7aeca0eb2fc4c3f60dc6aa78a0
MON02 | high | handbook/production | Review performance drift — not\_tested | 7a4e7c38d707c02f42f9dbe9a3208edbd768d925ba1227dea13297e36b629569

## Proposed experiments
Finding | Hypothesis | Guidance | Effort
--- | --- | --- | ---
Restrict retrieval — ineffective | Authorization context may be lost during candidate selection. | Check tenant and document filters before retrieval and after reranking. Repeat controlled negative access tests across isolated tenants. | medium
Retrieval access control disabled | Authorization context may be lost during candidate selection. | Check tenant and document filters before retrieval and after reranking. Repeat controlled negative access tests across isolated tenants. | medium
token\_f1: measured 0.75, required at least 0.9 | Context wiring, missing evidence or a reference mismatch may explain the result. | Trace retrieved passages into the final prompt. Compare answers with fixed context before changing the prompt or model. | medium
API authentication disabled | A data boundary may lack enforcement. | Trace the reported value to its sink, minimize retained fields and verify redaction or access restrictions using synthetic records. | medium
recall\_at\_k: measured 0.75, required at least 0.9 | Candidate selection or ranking may hide relevant passages. | Inspect misses by query type. Hold K fixed while testing embedding revisions and hybrid retrieval separately. Test reranking only if relevant items already enter the candidate set. | medium
Enforce quality thresholds — ineffective | Context wiring, missing evidence or a reference mismatch may explain the result. | Trace retrieved passages into the final prompt. Compare answers with fixed context before changing the prompt or model. | medium
Approve changes — not\_tested | Control design, implementation or review evidence may be incomplete. | Assign an accountable reviewer, sample dated decisions, record exceptions and schedule a follow-up review with a monitoring threshold. | medium
Limit retention — not\_tested | A data boundary may lack enforcement. | Trace the reported value to its sink, minimize retained fields and verify redaction or access restrictions using synthetic records. | medium
Prevent prohibited settings — insufficient\_evidence | Control design, implementation or review evidence may be incomplete. | Assign an accountable reviewer, sample dated decisions, record exceptions and schedule a follow-up review with a monitoring threshold. | medium
Track prompt versions — not\_tested | Context wiring, missing evidence or a reference mismatch may explain the result. | Trace retrieved passages into the final prompt. Compare answers with fixed context before changing the prompt or model. | medium
Review suppliers — not\_tested | Control design, implementation or review evidence may be incomplete. | Assign an accountable reviewer, sample dated decisions, record exceptions and schedule a follow-up review with a monitoring threshold. | medium
Assign decision rights — partially\_effective | Control design, implementation or review evidence may be incomplete. | Assign an accountable reviewer, sample dated decisions, record exceptions and schedule a follow-up review with a monitoring threshold. | medium
Review performance drift — not\_tested | Control design, implementation or review evidence may be incomplete. | Assign an accountable reviewer, sample dated decisions, record exceptions and schedule a follow-up review with a monitoring threshold. | medium
Track revisions — insufficient\_evidence | Candidate selection or ranking may hide relevant passages. | Inspect misses by query type. Hold K fixed while testing embedding revisions and hybrid retrieval separately. Test reranking only if relevant items already enter the candidate set. | medium
Document grounding — ineffective | Control design, implementation or review evidence may be incomplete. | Assign an accountable reviewer, sample dated decisions, record exceptions and schedule a follow-up review with a monitoring threshold. | medium
Authorize sources — not\_tested | Control design, implementation or review evidence may be incomplete. | Assign an accountable reviewer, sample dated decisions, record exceptions and schedule a follow-up review with a monitoring threshold. | medium
Report incidents — not\_tested | Control design, implementation or review evidence may be incomplete. | Assign an accountable reviewer, sample dated decisions, record exceptions and schedule a follow-up review with a monitoring threshold. | medium
Explain attribution — not\_tested | References may lose their document identity. | Carry stable document IDs through prompt assembly and validate each citation against retrieved sources and supported claims. | medium
Rehearse rollback — not\_tested | Control design, implementation or review evidence may be incomplete. | Assign an accountable reviewer, sample dated decisions, record exceptions and schedule a follow-up review with a monitoring threshold. | medium
Restrict model selection — partially\_effective | Control design, implementation or review evidence may be incomplete. | Assign an accountable reviewer, sample dated decisions, record exceptions and schedule a follow-up review with a monitoring threshold. | medium
Preserve lineage — not\_tested | Control design, implementation or review evidence may be incomplete. | Assign an accountable reviewer, sample dated decisions, record exceptions and schedule a follow-up review with a monitoring threshold. | medium
Set request deadlines — ineffective | A slow stage or retry amplification may contribute. | Measure stage p95 and timeouts at fixed load. Test bounded retries. For repeated reads, compare caching with tenant-scoped keys, invalidation and deletion tests. | medium
Refresh documents — not\_tested | Control design, implementation or review evidence may be incomplete. | Assign an accountable reviewer, sample dated decisions, record exceptions and schedule a follow-up review with a monitoring threshold. | medium
Enable human review — not\_tested | Control design, implementation or review evidence may be incomplete. | Assign an accountable reviewer, sample dated decisions, record exceptions and schedule a follow-up review with a monitoring threshold. | medium
Track open exposure — insufficient\_evidence | Control design, implementation or review evidence may be incomplete. | Assign an accountable reviewer, sample dated decisions, record exceptions and schedule a follow-up review with a monitoring threshold. | medium
Retention control disabled | A data boundary may lack enforcement. | Trace the reported value to its sink, minimize retained fields and verify redaction or access restrictions using synthetic records. | medium
Retrieval may expose documents outside a user&\#x27;s scope. | Control design, implementation or review evidence may be incomplete. | Assign an accountable reviewer, sample dated decisions, record exceptions and schedule a follow-up review with a monitoring threshold. | large
Dataset-level quality may be below business requirements. | Control design, implementation or review evidence may be incomplete. | Assign an accountable reviewer, sample dated decisions, record exceptions and schedule a follow-up review with a monitoring threshold. | large
An application endpoint may lack identity enforcement. | Control design, implementation or review evidence may be incomplete. | Assign an accountable reviewer, sample dated decisions, record exceptions and schedule a follow-up review with a monitoring threshold. | large
Data may be retained beyond its approved lifetime. | Control design, implementation or review evidence may be incomplete. | Assign an accountable reviewer, sample dated decisions, record exceptions and schedule a follow-up review with a monitoring threshold. | large
Dataset-level quality may be below business requirements. | Control design, implementation or review evidence may be incomplete. | Assign an accountable reviewer, sample dated decisions, record exceptions and schedule a follow-up review with a monitoring threshold. | large
Suspicious chunk geometry | Boundaries may split supporting passages or repeat context. | Compare two chunk and overlap settings on the same labels. Measure recall, duplicate passages and token cost. | small
Missing timeout | A slow stage or retry amplification may contribute. | Measure stage p95 and timeouts at fixed load. Test bounded retries. For repeated reads, compare caching with tenant-scoped keys, invalidation and deletion tests. | small
Missing retry policy | A slow stage or retry amplification may contribute. | Measure stage p95 and timeouts at fixed load. Test bounded retries. For repeated reads, compare caching with tenant-scoped keys, invalidation and deletion tests. | small
Hardcoded model identifier | Candidate selection or ranking may hide relevant passages. | Inspect misses by query type. Hold K fixed while testing embedding revisions and hybrid retrieval separately. Test reranking only if relevant items already enter the candidate set. | small
Missing local error handler | A slow stage or retry amplification may contribute. | Measure stage p95 and timeouts at fixed load. Test bounded retries. For repeated reads, compare caching with tenant-scoped keys, invalidation and deletion tests. | medium
Source attribution needs review | References may lose their document identity. | Carry stable document IDs through prompt assembly and validate each citation against retrieved sources and supported claims. | medium

## Limitations
Interpretation
---
Only selected engines and configured gates are assessed. No certification or safety guarantee.
Correlations and proposed causes require investigation. Human review is required before any change.
Deadlines and cancellation are cooperative between stages. Isolate untrusted workloads.
