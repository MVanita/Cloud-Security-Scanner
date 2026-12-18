package Cx

CxPolicy[result] {
    doc := input.document[i]
    resource := doc.resource.scaleway_instance_security_group[name]

    resource.inbound_default_policy == "accept"

    result := {
        "documentId": doc.id,
        "searchKey": sprintf(
            "scaleway_instance_security_group[%s].inbound_default_policy",
            [name]
        ),
        "issueType": "IncorrectValue",
        "keyExpectedValue": "Inbound default policy should be drop",
        "keyActualValue": "Inbound default policy is accept"
    }
}
