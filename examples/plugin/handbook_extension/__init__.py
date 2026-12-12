from ragguard.assessment.plugins import Measurement, Plugin
from ragguard.models import Status


class FourCases:
    def measure(self, report):
        cases = len({s.case_id for s in report.samples if s.status == "ok"})
        return Measurement(
            status=Status.passed if cases >= 4 else Status.failed,
            message="Require four distinct successful handbook cases.",
            evidence=[report.dataset_hash],
        )


def plugin():
    return Plugin(api=1, requires=">=0.6,<1", metrics={"handbook_population": FourCases()})
