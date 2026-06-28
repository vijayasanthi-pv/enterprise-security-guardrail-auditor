import yaml
import json
from app.parsers.base import BaseParser, NormalizedResource


class _CfnLoader(yaml.SafeLoader):
    """PyYAML SafeLoader subclass that handles CloudFormation intrinsic function tags.

    Converts short-form YAML tags to their canonical dict form, e.g.:
      !Ref Foo           -> {"Ref": "Foo"}
      !Sub "abc-${X}"   -> {"Fn::Sub": "abc-${X}"}
      !GetAtt Res.Attr  -> {"Fn::GetAtt": ["Res", "Attr"]}
    """


def _scalar_constructor(key):
    """Constructor for tags where the value is always a plain scalar (e.g. !Ref, !Condition)."""
    def constructor(loader, node):
        return {key: loader.construct_scalar(node)}
    return constructor


def _fn_constructor(fn_key):
    """Constructor for Fn:: tags — supports scalar, sequence, and mapping nodes."""
    def constructor(loader, node):
        if isinstance(node, yaml.ScalarNode):
            value = loader.construct_scalar(node)
            # !GetAtt "Resource.Attribute" -> {"Fn::GetAtt": ["Resource", "Attribute"]}
            if fn_key == "Fn::GetAtt" and isinstance(value, str) and "." in value:
                value = value.split(".", 1)
            return {fn_key: value}
        if isinstance(node, yaml.SequenceNode):
            return {fn_key: loader.construct_sequence(node, deep=True)}
        if isinstance(node, yaml.MappingNode):
            return {fn_key: loader.construct_mapping(node, deep=True)}
        return {fn_key: None}
    return constructor


# !Ref and !Condition always resolve to a plain scalar key
_CfnLoader.add_constructor("!Ref",       _scalar_constructor("Ref"))
_CfnLoader.add_constructor("!Condition", _scalar_constructor("Condition"))

# All Fn:: intrinsic functions — support scalar, sequence, and mapping arguments
_FN_TAGS = {
    "!Sub":         "Fn::Sub",
    "!Join":        "Fn::Join",
    "!Select":      "Fn::Select",
    "!Split":       "Fn::Split",
    "!FindInMap":   "Fn::FindInMap",
    "!GetAtt":      "Fn::GetAtt",
    "!Base64":      "Fn::Base64",
    "!If":          "Fn::If",
    "!Equals":      "Fn::Equals",
    "!And":         "Fn::And",
    "!Or":          "Fn::Or",
    "!Not":         "Fn::Not",
    "!ImportValue": "Fn::ImportValue",
}
for _tag, _fn_key in _FN_TAGS.items():
    _CfnLoader.add_constructor(_tag, _fn_constructor(_fn_key))


class CloudFormationParser(BaseParser):

    def parse(self, content: str, file_name: str) -> list[NormalizedResource]:
        try:
            if file_name.endswith(".json"):
                data = json.loads(content)
            else:
                data = yaml.load(content, Loader=_CfnLoader)
        except Exception as exc:
            raise ValueError(f"Failed to parse CloudFormation file '{file_name}': {exc}") from exc

        if not isinstance(data, dict):
            raise ValueError(f"Invalid CloudFormation template in '{file_name}'")

        resources: list[NormalizedResource] = []
        for logical_id, resource_def in data.get("Resources", {}).items():
            if not isinstance(resource_def, dict):
                continue
            rtype = resource_def.get("Type", "Unknown")
            props = resource_def.get("Properties", {}) or {}
            resources.append(NormalizedResource(
                resource_type=rtype,
                resource_name=logical_id,
                file_name=file_name,
                source="cloudformation",
                properties=props,
                raw=resource_def,
            ))

        return resources
