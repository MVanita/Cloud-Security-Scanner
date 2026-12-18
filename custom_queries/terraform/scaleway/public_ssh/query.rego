package Cx

# Cas 1 : une seule règle entrante, sous forme d'objet.
CxPolicy[result] {
    doc := input.document[i]
    resource := doc.resource.scaleway_instance_security_group[name]
    rule := resource.inbound_rule

    rule.port == 22
    rule.protocol == "TCP"
    rule.ip_range == "0.0.0.0/0"

    result := {
        "documentId": doc.id,
        "searchKey": sprintf("scaleway_instance_security_group[%s].inbound_rule", [name]),
        "issueType": "IncorrectValue",
        "keyExpectedValue": "SSH (TCP/22) should not be accessible from the entire Internet",
        "keyActualValue": "SSH (TCP/22) is accessible from 0.0.0.0/0"
    }
}

# Cas 2 : plusieurs règles entrantes, sous forme de liste.
CxPolicy[result] {
    doc := input.document[i]
    resource := doc.resource.scaleway_instance_security_group[name]
    rule := resource.inbound_rule[_]

    rule.port == 22
    rule.protocol == "TCP"
    rule.ip_range == "0.0.0.0/0"

    result := {
        "documentId": doc.id,
        "searchKey": sprintf("scaleway_instance_security_group[%s].inbound_rule", [name]),
        "issueType": "IncorrectValue",
        "keyExpectedValue": "SSH (TCP/22) should not be accessible from the entire Internet",
        "keyActualValue": "SSH (TCP/22) is accessible from 0.0.0.0/0"
    }
}
