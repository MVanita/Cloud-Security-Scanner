from typing import Any

from checkov.common.models.enums import CheckCategories, CheckResult
from checkov.terraform.checks.resource.base_resource_check import (
    BaseResourceCheck,
)


def first_value(value: Any) -> Any:
    """Unwrap Checkov's list-based Terraform attribute representation."""
    while isinstance(value, list) and len(value) == 1:
        value = value[0]
    return value


class ScalewayPublicSSH(BaseResourceCheck):
    def __init__(self) -> None:
        name = "Ensure Scaleway SSH is not exposed to the Internet"
        check_id = "CKV_SCL_1"
        supported_resources = ("scaleway_instance_security_group",)
        categories = (CheckCategories.NETWORKING,)

        super().__init__(
            name=name,
            id=check_id,
            categories=categories,
            supported_resources=supported_resources,
        )

    def scan_resource_conf(self, conf: dict[str, Any]) -> CheckResult:
        rules = conf.get("inbound_rule", [])

        # Terraform nested blocks may be represented as a list or a dict.
        if isinstance(rules, dict):
            rules = [rules]

        if not isinstance(rules, list):
            return CheckResult.PASSED

        for rule in rules:
            if not isinstance(rule, dict):
                continue

            port = first_value(rule.get("port"))
            protocol = first_value(rule.get("protocol"))
            ip_range = first_value(rule.get("ip_range"))

            if (
                str(port) == "22"
                and str(protocol).upper() == "TCP"
                and ip_range == "0.0.0.0/0"
            ):
                return CheckResult.FAILED

        return CheckResult.PASSED


check = ScalewayPublicSSH()
