from typing import Optional
from app.parsers.base import NormalizedResource
from app.rules.base import BaseRule, RuleFinding

_ANY_CIDR = {"0.0.0.0/0", "::/0"}
_TF_SG = "aws_security_group"
_CF_SG = "AWS::EC2::SecurityGroup"


def _is_open_to_internet(cidr_blocks) -> bool:
    if isinstance(cidr_blocks, str):
        return cidr_blocks in _ANY_CIDR
    if isinstance(cidr_blocks, list):
        return any(c in _ANY_CIDR for c in cidr_blocks)
    return False


def _get_ingress_rules(resource: NormalizedResource) -> list[dict]:
    props = resource.properties
    if resource.resource_type == _TF_SG:
        ingress = props.get("ingress", [])
        if isinstance(ingress, dict):
            ingress = [ingress]
        return ingress if isinstance(ingress, list) else []
    elif resource.resource_type == _CF_SG:
        ingress = props.get("SecurityGroupIngress", [])
        return ingress if isinstance(ingress, list) else []
    return []


def _port_in_range(port: int, from_port, to_port) -> bool:
    try:
        return int(from_port) <= port <= int(to_port)
    except (TypeError, ValueError):
        return False


class SSHOpenRule(BaseRule):
    rule_id = "SG-001"
    title = "SSH Port 22 Open to the Internet"
    description = "Security group allows inbound SSH (port 22) from 0.0.0.0/0, exposing instances to brute-force attacks."
    severity = "CRITICAL"
    remediation = (
        "Restrict SSH access to specific trusted IP ranges or use AWS Systems Manager Session Manager "
        "as an alternative to direct SSH. Remove the 0.0.0.0/0 CIDR from port 22 ingress rules."
    )

    def check(self, resource: NormalizedResource) -> Optional[RuleFinding]:
        if resource.resource_type not in (_TF_SG, _CF_SG):
            return None
        for rule in _get_ingress_rules(resource):
            cidr = rule.get("cidr_blocks") or rule.get("CidrIp") or rule.get("CidrIpv6", "")
            from_p = rule.get("from_port") or rule.get("FromPort", 0)
            to_p = rule.get("to_port") or rule.get("ToPort", 0)
            if _is_open_to_internet(cidr) and _port_in_range(22, from_p, to_p):
                return self._finding(resource)
        return None


class RDPOpenRule(BaseRule):
    rule_id = "SG-002"
    title = "RDP Port 3389 Open to the Internet"
    description = "Security group allows inbound RDP (port 3389) from 0.0.0.0/0, exposing Windows instances to attacks."
    severity = "CRITICAL"
    remediation = (
        "Restrict RDP access to specific trusted IP ranges. "
        "Consider using AWS Systems Manager Fleet Manager for browser-based RDP without opening port 3389."
    )

    def check(self, resource: NormalizedResource) -> Optional[RuleFinding]:
        if resource.resource_type not in (_TF_SG, _CF_SG):
            return None
        for rule in _get_ingress_rules(resource):
            cidr = rule.get("cidr_blocks") or rule.get("CidrIp") or rule.get("CidrIpv6", "")
            from_p = rule.get("from_port") or rule.get("FromPort", 0)
            to_p = rule.get("to_port") or rule.get("ToPort", 0)
            if _is_open_to_internet(cidr) and _port_in_range(3389, from_p, to_p):
                return self._finding(resource)
        return None


class AllPortsOpenRule(BaseRule):
    rule_id = "SG-003"
    title = "Security Group Allows All Traffic from the Internet"
    description = "Security group has an ingress rule that allows all ports/protocols from 0.0.0.0/0."
    severity = "CRITICAL"
    remediation = (
        "Remove any ingress rules that allow all ports (0-65535) or all protocols (-1) from 0.0.0.0/0. "
        "Use least-privilege rules that allow only required ports from known IP ranges."
    )

    def check(self, resource: NormalizedResource) -> Optional[RuleFinding]:
        if resource.resource_type not in (_TF_SG, _CF_SG):
            return None
        for rule in _get_ingress_rules(resource):
            cidr = rule.get("cidr_blocks") or rule.get("CidrIp") or rule.get("CidrIpv6", "")
            protocol = str(rule.get("protocol") or rule.get("IpProtocol", "")).lower()
            from_p = rule.get("from_port") or rule.get("FromPort", -1)
            to_p = rule.get("to_port") or rule.get("ToPort", -1)
            is_all_protocol = protocol in ("-1", "all", "-1")
            is_all_ports = (str(from_p) in ("0", "-1") and str(to_p) in ("65535", "-1"))
            if _is_open_to_internet(cidr) and (is_all_protocol or is_all_ports):
                return self._finding(resource)
        return None
