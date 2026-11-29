"""File-local, scope-aware AST analysis. Never evaluate a target expression."""

import ast
import io
import math
import re
import tokenize
import warnings
from collections import Counter
from collections.abc import Iterator
from contextlib import contextmanager

from .catalog import PROPERTIES, SYMBOLS, technologies
from .evidence import credential_field, digest, evidence, identifier, model_name
from .models import Evidence, Kind, Observation, RAGComponent, Relationship, Technology

Scalar = str | int | float | bool | None


def parse_python(data: bytes, max_nodes: int) -> ast.Module:
    """Bound individual expressions before CPython constructs a recursive AST."""
    encoding, _ = tokenize.detect_encoding(io.BytesIO(data).readline)
    if encoding.lower().replace("_", "-") not in {
        "utf-8",
        "utf-8-sig",
        "latin-1",
        "iso-8859-1",
        "ascii",
        "cp1252",
    }:
        raise ValueError("Unsupported source encoding")
    source = data.decode(encoding)
    statement_tokens = 0
    for count, token in enumerate(tokenize.generate_tokens(io.StringIO(source).readline)):
        statement_tokens = 0 if token.type == tokenize.NEWLINE else statement_tokens + 1
        if statement_tokens > 1000 or count > 8 * max_nodes:
            raise ValueError("Python token limit reached")
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", SyntaxWarning)
        warnings.simplefilter("ignore", DeprecationWarning)
        tree = ast.parse(source)
    if sum(1 for _ in ast.walk(tree)) > max_nodes:
        raise ValueError("AST limit reached")
    return tree


def safe_value(key: str, value: object) -> tuple[bool, Scalar]:
    if value is None:
        return True, None
    if key in {"model", "embedding_model"} and isinstance(value, str):
        return True, model_name(value)
    if type(value) in (float, int) and isinstance(value, (int, float)):
        if abs(value) <= 10**18 and math.isfinite(value):
            return True, value
    return False, None


def env_name(value: object) -> str | None:
    if isinstance(value, str) and re.fullmatch("[A-Za-z_][A-Za-z_0-9]{0,127}", value):
        return identifier(value)
    return None


class SourceAnalyzer(ast.NodeVisitor):
    def __init__(self, file: str) -> None:
        self.file = file
        self.components: list[RAGComponent] = []
        self.edges: list[Relationship] = []
        self.tech: list[Technology] = []
        self.env: set[str] = set()
        self.observations: list[Observation] = []
        self.secret_references: list[Evidence] = []
        self.alias: dict[str, str] = {}
        self.constants: dict[str, ast.expr] = {}
        self.bindings: dict[str, str] = {}
        self.produced: dict[ast.AST, str] = {}
        self.scope = "<module>"
        self.guard = 0
        self.counts: Counter[tuple[str, str]] = Counter()

    def anchor(self, name: str) -> str:
        key = (self.scope, name)
        self.counts[key] += 1
        return "n" + digest(self.file, self.scope, name, str(self.counts[key]))[:24]

    def symbol(self, expr: ast.AST) -> str:
        if isinstance(expr, ast.Name):
            return self.alias.get(expr.id, expr.id)
        if isinstance(expr, ast.Attribute):
            return self.symbol(expr.value) + "." + expr.attr
        return ""

    def record_import(self, name: str, line: int) -> None:
        for tech in technologies(name):
            self.tech.append(
                Technology(
                    name=tech,
                    detection="confirmed",
                    confidence="high",
                    evidence=evidence(self.file, "import " + identifier(name), line),
                )
            )

    def visit_Import(self, node: ast.Import) -> None:
        for item in node.names:
            root = item.name.split(".")[0]
            self.alias[item.asname or root] = item.name if item.asname else root
            self.record_import(item.name, node.lineno)

    def visit_ImportFrom(self, node: ast.ImportFrom) -> None:
        if node.module and not node.level:
            for item in node.names:
                name = node.module + "." + item.name
                self.alias[item.asname or item.name] = name
                self.record_import(name, node.lineno)

    @contextmanager
    def nested(self, name: str) -> Iterator[None]:
        saved = self.scope, self.alias, self.bindings, self.constants, self.guard
        self.scope = self.scope + "." + identifier(name)
        self.alias, self.bindings, self.constants = (
            self.alias.copy(),
            self.bindings.copy(),
            self.constants.copy(),
        )
        self.guard = 0
        try:
            yield
        finally:
            self.scope, self.alias, self.bindings, self.constants, self.guard = saved

    def visit_FunctionDef(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        with self.nested(node.name):
            for arg in ast.walk(node.args):
                if isinstance(arg, ast.arg):
                    self.bind(arg.arg, None)
            for stmt in node.body:
                self.visit(stmt)

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_If(self, node: ast.If) -> None:
        # Both paths are possible. A post-branch binding needs agreement.
        self.visit(node.test)
        before = self.alias.copy(), self.bindings.copy(), self.constants.copy()
        for stmt in node.body:
            self.visit(stmt)
        taken = self.alias, self.bindings, self.constants
        self.alias, self.bindings, self.constants = before
        for stmt in node.orelse:
            self.visit(stmt)
        self.alias = {k: v for k, v in self.alias.items() if taken[0].get(k) == v}
        self.bindings = {k: v for k, v in self.bindings.items() if taken[1].get(k) == v}
        self.constants = {k: v for k, v in self.constants.items() if taken[2].get(k) is v}

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        with self.nested(node.name):
            self.generic_visit(node)

    def visit_Try(self, node: ast.Try | ast.TryStar) -> None:
        self.guard += bool(node.handlers)
        for stmt in node.body:
            self.visit(stmt)
        self.guard -= bool(node.handlers)
        for child in [*node.handlers, *node.orelse, *node.finalbody]:
            self.visit(child)

    visit_TryStar = visit_Try

    def resolve(self, expr: ast.expr) -> ast.expr:
        if isinstance(expr, ast.Name) and credential_field(expr.id):
            return expr
        return self.constants.get(expr.id, expr) if isinstance(expr, ast.Name) else expr

    def bind(self, target: str, value: ast.expr | None) -> None:
        origin = self.producer(value)
        literal = self.resolve(value) if value else None
        alias = self.symbol(value) if isinstance(value, (ast.Attribute, ast.Name)) else ""
        self.alias.pop(target, None)
        self.constants.pop(target, None)
        self.bindings.pop(target, None)
        if origin:
            self.bindings[target] = origin
        if isinstance(literal, (ast.Constant, ast.Dict)):
            self.constants[target] = literal
        if alias:
            self.alias[target] = alias

    def visit_Assign(self, node: ast.Assign) -> None:
        self.visit(node.value)
        for target in node.targets:
            if isinstance(target, ast.Name):
                self.record_credential(target.id, node)
                self.bind(target.id, node.value)

    def visit_AnnAssign(self, node: ast.AnnAssign) -> None:
        if node.value:
            self.visit(node.value)
        if isinstance(node.target, ast.Name):
            self.record_credential(node.target.id, node)
            self.bind(node.target.id, node.value)

    def record_credential(self, name: str, node: ast.expr | ast.stmt | ast.keyword) -> None:
        if field := credential_field(name):
            self.secret_references.append(
                evidence(self.file, "Credential field: " + field, node.lineno, node.end_lineno)
            )

    def visit_keyword(self, node: ast.keyword) -> None:
        if node.arg:
            self.record_credential(node.arg, node)
        self.generic_visit(node)

    def producer(self, expr: ast.AST | None) -> str | None:
        if isinstance(expr, ast.Name):
            return self.bindings.get(expr.id)
        return self.produced.get(expr) if expr else None

    def environment_ref(self, node: ast.AST) -> None:
        if isinstance(node, ast.Constant) and (name := env_name(node.value)):
            self.env.add(name)

    def visit_Subscript(self, node: ast.Subscript) -> None:
        if self.symbol(node.value) == "os.environ":
            self.environment_ref(node.slice)
        self.generic_visit(node)

    def pairs(self, key: str | None, value: ast.expr) -> Iterator[tuple[str, ast.expr]]:
        expr = self.resolve(value)
        if key in {None, "search_kwargs", "model_kwargs", "generation_kwargs"} and isinstance(
            expr, ast.Dict
        ):
            for k, v in zip(expr.keys, expr.values, strict=True):
                if isinstance(k, ast.Constant) and isinstance(k.value, str):
                    yield k.value, self.resolve(v)
        elif key:
            yield key, expr

    def inputs(self, expr: ast.expr) -> Iterator[str]:
        if origin := self.producer(expr):
            yield origin
        elif isinstance(expr, (ast.List, ast.Tuple, ast.Set)):
            for child in expr.elts:
                yield from self.inputs(child)
        elif isinstance(expr, ast.Dict):
            for child in expr.values:
                yield from self.inputs(child)

    def visit_Call(self, node: ast.Call) -> None:
        self.generic_visit(node)
        name = self.symbol(node.func)
        short = name.rsplit(".", 1)[-1]
        if name in {"os.environ.get", "os.getenv"} and node.args:
            self.environment_ref(node.args[0])
        ev = evidence(self.file, "call " + identifier(name), node.lineno, node.end_lineno)
        if name in {
            "yaml.load",
            "yaml.unsafe_load",
            "yaml.full_load",
            "yaml.safe_load",
            "yaml.load_all",
            "yaml.safe_load_all",
            "yaml.unsafe_load_all",
        }:
            loader = next((kw.value for kw in node.keywords if kw.arg == "Loader"), None)
            if loader is None and len(node.args) > 1:
                loader = node.args[1]
            known = self.symbol(loader) if loader else ""
            safe = (
                "safe_load" in short
                and "unsafe" not in short
                or known in {"yaml.SafeLoader", "yaml.CSafeLoader"}
            )
            unsafe = "unsafe_load" in short or known in {
                "yaml.Loader",
                "yaml.UnsafeLoader",
                "yaml.CLoader",
                "yaml.CUnsafeLoader",
            }
            self.observations.append(
                Observation(
                    kind="yaml_load",
                    state="safe" if safe else "unsafe" if unsafe else "unknown",
                    evidence=ev,
                    anchor=self.anchor(name),
                )
            )
        if short in {"debug", "info", "warning", "error", "exception", "critical"} and any(
            p in {"log", "logging", "logger"} for p in name.lower().split(".")[:-1]
        ):
            symbols = [
                n.id if isinstance(n, ast.Name) else n.attr
                for n in ast.walk(node)
                if isinstance(n, (ast.Name, ast.Attribute))
            ]
            sensitive = any(
                re.search("secret|password|api_key|token|prompt|document|context", s, re.I)
                for s in symbols
            )
            sensitive |= any(
                isinstance(n, ast.Constant)
                and isinstance(n.value, str)
                and identifier(n.value) != n.value[:160]
                for n in ast.walk(node)
            )
            self.observations.append(
                Observation(
                    kind="logging",
                    state="unsafe" if sensitive else "unknown",
                    evidence=ev,
                    anchor=self.anchor(name),
                )
            )
        kind: Kind | None = SYMBOLS.get(short.lower())
        if short in {
            "from_documents",
            "from_texts",
            "from_template",
            "from_messages",
            "from_defaults",
        } and isinstance(node.func, ast.Attribute):
            kind = SYMBOLS.get(self.symbol(node.func.value).split(".")[-1].lower())
        if name.endswith(
            (
                ".chat.completions.create",
                ".messages.create",
                ".models.generate_content",
                ".generate_content",
            )
        ):
            kind = "generation"
        if name.endswith(".embeddings.create"):
            kind = "embedding"
        known_technology = technologies(name)
        if not kind and not known_technology:
            return
        status_kind: Kind = kind or "unknown"
        component_id = self.anchor(name)
        self.produced[node] = component_id
        configured: set[str] = set()
        properties: dict[str, Scalar] = {}
        for kw in node.keywords:
            if kw.arg is None or kw.arg in {"search_kwargs", "model_kwargs", "generation_kwargs"}:
                options = self.resolve(kw.value)
                if not isinstance(options, ast.Dict) or any(
                    not isinstance(k, ast.Constant) for k in options.keys
                ):
                    configured.add("dynamic_options")
            for key, expr in self.pairs(kw.arg, kw.value):
                if key in PROPERTIES:
                    prop = PROPERTIES[key]
                    configured.add(prop)
                    if isinstance(expr, ast.Constant):
                        found, val = safe_value(prop, expr.value)
                        if found:
                            properties[prop] = val
                    elif (
                        isinstance(expr, ast.UnaryOp)
                        and isinstance(expr.op, ast.USub)
                        and isinstance(expr.operand, ast.Constant)
                        and isinstance(expr.operand.value, (int, float))
                        and not isinstance(expr.operand.value, bool)
                    ):
                        found, val = safe_value(prop, -expr.operand.value)
                        if found:
                            properties[prop] = val
        self.components.append(
            RAGComponent(
                id=component_id,
                name=identifier(name),
                kind=status_kind,
                scope=self.scope,
                detection="unknown"
                if not kind
                else "confirmed"
                if known_technology
                else "inferred",
                confidence="low" if not kind else "high" if known_technology else "medium",
                evidence=ev,
                configured=sorted(configured),
                properties=properties,
                guarded=bool(self.guard),
            )
        )
        for arg in [*node.args, *(kw.value for kw in node.keywords)]:
            for source in self.inputs(arg):
                self.edges.append(
                    Relationship(
                        source=source, target=component_id, relation="argument", evidence=ev
                    )
                )
        if isinstance(node.func, ast.Attribute) and (receiver := self.producer(node.func.value)):
            self.edges.append(
                Relationship(source=receiver, target=component_id, relation="receiver", evidence=ev)
            )
