from typing import Any

from checkov.common.models.enums import CheckCategories, CheckResult
from checkov.terraform.checks.resource.base_resource_check import (
    BaseResourceCheck,
)


def first_value(value: Any) -> Any:
    """Handle Terraform attributes represented as single-item lists."""
    while isinstance(value, list) and len(value) == 1:
        value = value[0]
    return value


class ScalewayPermissiveInboundPolicy(BaseResourceCheck):
    def __init__(self) -> None:
        super().__init__(
            name="Ensure Scaleway inbound default policy is restrictive",
            id="CKV_SCL_2",
            categories=(CheckCategories.NETWORKING,),
            supported_resources=("scaleway_instance_security_group",),
        )

    def scan_resource_conf(self, conf: dict[str, Any]) -> CheckResult:
        policy = first_value(conf.get("inbound_default_policy"))

        if str(policy).lower() == "accept":
            return CheckResult.FAILED

        if str(policy).lower() == "drop":
            return CheckResult.PASSED

        # Unknown or missing values must not be treated as secure.
        return CheckResult.UNKNOWN


check = ScalewayPermissiveInboundPolicy()
