# Local AI risk register

A security record states an observed fact or a fixture outcome. A risk groups related findings for an affected component and records the possible consequence. Technical severity controls security triage. Organizational likelihood and impact come from a separate human-maintained risk policy.

## Generate and use a register

```console
ragguard security . --policy security.yaml --format json --output security.json
ragguard risk assess security.json --policy risk.yaml --format json --output register.json
ragguard risk register register.json --format csv --output register.csv
ragguard risk compare previous.json register.json --format json
```

Use a new output path for each assessment. Supply your own security and risk policy files. Generate the first register without a risk policy to discover its stable risk IDs. Update entries in a local policy, attach owner-reviewed evidence, then assess again. The security scope defaults to a digest of the project root. Configure a stable, unique scope to compare checkouts on different machines.

The register groups repeated evidence by project scope, risk family, taxonomy and component. It links back to each triggering finding and retains source, structural evidence, observed facts, potential consequences, mapped framework references and evidence time. The taxonomy covers information security, privacy, model reliability, hallucination, retrieval failure, data quality, bias, resilience, dependencies, regulatory exposure, reputation and governance. Reviewers can record related business categories in `related_categories`. Regulatory and reputational conclusions require business context.

## Methodology

The default likelihood scale runs from rare (1) to almost certain (5). Impact runs from minimal (1) to severe (5). Organizations can supply five definitions for each scale, positive category weights, three increasing severity boundaries, a risk appetite and an escalation threshold. The score is **likelihood × impact × category weight**. With default weight 1, scores range from 1 to 25. Weighted scores can exceed 25. The default priority boundaries are 5 for medium, 10 for high and 17 for critical. A score above 9 exceeds appetite and a score of at least 17 requires escalation.

Unrated dimensions remain null. The assessment lists inputs needed from the owner. A business justification accompanies supplied ratings. Stated assumptions keep a rating provisional. A documented control alone has no effect on the number. To calculate residual risk, supply both residual ratings, both inherent ratings and either a control-effectiveness evidence reference or an explicit residual decision with approver, date, reference and rationale. The software validates the presence and structure of the reference. The reviewer establishes its authenticity and effectiveness.

For example, likelihood 4 and impact 5 give an inherent score of 20. A gateway policy is listed without test evidence, so residual risk is unknown. If reviewed evidence supported residual likelihood 2 and impact 3, the resulting score would be 6. The original rating and evidence remain visible.

## Treatment, exceptions and comparisons

Each risk carries an action, required evidence, verification method, retest criterion, priority, owner and optional target date. Dynamic execution suggests avoidance, supplier advisories suggest transfer, and other findings suggest mitigation. Reviewers may select a different treatment. Acceptance requires an assigned owner, explicit accept strategy, accepted status and a human decision record. Protect and review the policy file as an approval record. The package does not authenticate signatories. Review due dates through the organization's exception process.

`fail_on` selects escalation, appetite or no score gate. Accepted exceptions suppress the corresponding score gate while retaining the risk and score in the register. `fail_on_unknown` can additionally fail on provisional ratings or incomplete coverage. Risk assess returns 1 when policy violations are present. A strict evidence policy may intentionally fail when source analysis or recorded observations are incomplete.

Comparison identifies new, changed and currently unresolved high-priority risks. If a previous risk disappears, its absence remains unverified until the reviewer provides a keyed closure decision with a retest evidence reference. Closure entries conflict with a still-observed finding. A coverage change prevents verification of closure. A different scope prevents comparison. Changes to matrix or coverage produce warnings and a comparison exit of 1. Changes to a document or policy outside the scanner's visibility can require further review.

## SDK

```python
from pathlib import Path
from ragguard import RAGGuard
from ragguard.config import Settings
from ragguard.risk import RiskPolicy, assess
from ragguard.security import SecurityPolicy
from ragguard.security.io import load

base = Path(".")
guard = RAGGuard(Settings(project=base))
report = guard.security(load(base / "security.yaml", SecurityPolicy), base=base)
register = assess(report, load(base / "risk.yaml", RiskPolicy))
for risk in register.risks:
    print(risk.id, risk.component, risk.treatment.priority)
```
