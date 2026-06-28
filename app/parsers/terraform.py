import hcl2
import io
from app.parsers.base import BaseParser, NormalizedResource


def _normalize(value):
    """Normalize python-hcl2 v8 output: strip quoted strings, remove __is_block__."""
    if isinstance(value, str):
        if len(value) >= 2 and value.startswith('"') and value.endswith('"'):
            return value[1:-1]
        return value
    if isinstance(value, dict):
        result = {}
        for k, v in value.items():
            if k == "__is_block__":
                continue
            norm_k = k[1:-1] if len(k) >= 2 and k.startswith('"') and k.endswith('"') else k
            result[norm_k] = _normalize(v)
        return result
    if isinstance(value, list):
        return [_normalize(v) for v in value]
    return value


class TerraformParser(BaseParser):

    def parse(self, content: str, file_name: str) -> list[NormalizedResource]:
        try:
            raw_data = hcl2.load(io.StringIO(content))
        except Exception as exc:
            raise ValueError(f"Failed to parse Terraform file '{file_name}': {exc}") from exc

        data = _normalize(raw_data)
        resources: list[NormalizedResource] = []

        # Parse resource blocks
        for block in data.get("resource", []):
            if not isinstance(block, dict):
                continue
            for rtype, rnames in block.items():
                rnames = self._unwrap(rnames)
                if not isinstance(rnames, dict):
                    continue
                for rname, props in rnames.items():
                    props = self._unwrap(props)
                    if not isinstance(props, dict):
                        props = {}
                    resources.append(NormalizedResource(
                        resource_type=rtype,
                        resource_name=rname,
                        file_name=file_name,
                        source="terraform",
                        properties=props,
                        raw=props,
                    ))

        # Parse variable blocks — treated as synthetic resources for secrets scanning
        for block in data.get("variable", []):
            if not isinstance(block, dict):
                continue
            for vname, vprops in block.items():
                vprops = self._unwrap(vprops)
                if not isinstance(vprops, dict):
                    vprops = {}
                resources.append(NormalizedResource(
                    resource_type="terraform_variable",
                    resource_name=vname,
                    file_name=file_name,
                    source="terraform",
                    properties=vprops,
                    raw=vprops,
                ))

        return resources

    @staticmethod
    def _unwrap(value):
        """Unwrap single-element lists that python-hcl2 sometimes produces."""
        while isinstance(value, list) and len(value) == 1:
            value = value[0]
        return value
