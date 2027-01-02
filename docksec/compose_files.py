"""How Compose reads its files, where that differs from plain YAML."""

from typing import Any, List, Set

from ruamel.yaml.composer import Composer
from ruamel.yaml.nodes import MappingNode, Node, ScalarNode, SequenceNode

_TAGS = ("!reset", "!override")
_TYPED = tuple(f"tag:yaml.org,2002:{name}" for name in ("bool", "int", "float"))


class ComposeComposer(Composer):
    """Resolve the tags ``!reset`` and ``!override``.

    ``!reset`` removes a setting and ``!override`` replaces the one from an
    earlier file. Like Compose, do it before any value is built. Aliases, "<<"
    merges and types then work as in a file that never had the tags.
    """

    def get_single_node(self) -> Any:
        node = super().get_single_node()
        if node is not None:
            if node.tag == "!reset":
                raise ValueError("!reset cannot be set on the whole file")
            overrides: List[Node] = []
            seen: Set[int] = set()
            self._resolve(node, seen, overrides)
            # Last, because an alias can use a part of them in another place.
            for override in overrides:
                self._take_as_it_is(override, seen)
        return node

    def _resolve(self, node: Node, seen: Set[int], overrides: List[Node]) -> None:
        if node.tag == "!override":
            overrides.append(node)  # Compose does not look for tags inside
            return
        if id(node) in seen:
            return
        seen.add(id(node))
        if isinstance(node, MappingNode):
            node.value = [(k, v) for k, v in node.value if v.tag != "!reset"]
            for _, value in node.value:
                self._resolve(value, seen, overrides)
        elif isinstance(node, SequenceNode):
            node.value = [v for v in node.value if v.tag != "!reset"]
            for value in node.value:
                self._resolve(value, seen, overrides)

    def _take_as_it_is(self, node: Node, seen: Set[int]) -> None:
        """Give a node and all below it the tag they would have without ours."""
        if id(node) in seen and node.tag not in _TAGS:
            return
        seen.add(id(node))
        if node.tag in _TAGS:
            # A plain scalar has the style None.
            plain = not getattr(node, "style", None)
            node.tag = self.resolver.resolve(type(node), node.value, (plain, False))
            if isinstance(node, ScalarNode) and node.tag not in _TYPED:
                node.tag = "tag:yaml.org,2002:str"  # like null, which Compose reads as text
        if isinstance(node, MappingNode):
            for _, value in node.value:
                self._take_as_it_is(value, seen)
        elif isinstance(node, SequenceNode):
            for value in node.value:
                self._take_as_it_is(value, seen)
