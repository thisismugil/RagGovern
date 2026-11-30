"""File-local, scope-aware AST analysis. Never evaluate a target expression."""

import ast
import io
import math
import re
import tokenize
import warnings
from collections import Counter
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from pathlib import PurePosixPath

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
    if key in {"model", "embedding_model"}:
        return (True, model_name(value)) if isinstance(value, str) else (False, None)
    if type(value) in (float, int) and isinstance(value, (int, float)):
        if abs(value) <= 10**18 and math.isfinite(value):
            return True, value
    return False, None


def env_name(value: object) -> str | None:
    if isinstance(value, str) and re.fullmatch("[A-Za-z_][A-Za-z_0-9]{0,127}", value):
        return identifier(value)
    return None


class SourceAnalyzer(ast.NodeVisitor):
    def __init__(self, file: str, roles: Mapping[str, Kind] | None = None) -> None:
        self.file = file
        self.roles = roles or {}
        self.origins: dict[str, tuple[str, ...]] = {}
        self.kinds: dict[str, Kind] = {}
        parts = PurePosixPath(file).with_suffix("").parts
        self.module = ".".join(parts[:-1] if parts[-1] == "__init__" else parts)
        self.returns: dict[str, str] = {}
        self.external_calls: dict[str, tuple[str, Evidence]] = {}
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
        prefix = node.module or ""
        if node.level:
            parents = PurePosixPath(self.file).parent.parts
            if node.level > len(parents):
                return
            prefix = ".".join((*parents[: len(parents) - node.level + 1], prefix)).rstrip(".")
        for item in node.names:
            name = prefix + "." + item.name
            self.alias[item.asname or item.name] = name
            if not node.level:
                self.record_import(name, node.lineno)

    @contextmanager
    def nested(self, name: str) -> Iterator[None]:
        saved = self.scope, self.alias, self.bindings, self.constants, self.guard
        outer_origins = self.origins
        self.origins = self.origins.copy()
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
            self.origins = outer_origins
            self.scope, self.alias, self.bindings, self.constants, self.guard = saved

    def visit_FunctionDef(self, node: ast.FunctionDef | ast.AsyncFunctionDef) -> None:
        module_level = self.scope == "<module>"
        with self.nested(node.name):
            for arg in ast.walk(node.args):
                if isinstance(arg, ast.arg):
                    self.bind(arg.arg, None)
            for stmt in node.body:
                self.visit(stmt)
            last = node.body[-1]
            if module_level:
                key = self.module + "." + node.name
                self.returns.pop(key, None)
                if (
                    not node.decorator_list
                    and isinstance(last, ast.Return)
                    and last.value
                    and all(
                        isinstance(stmt, (ast.Assign, ast.AnnAssign, ast.Expr))
                        for stmt in node.body[:-1]
                    )
                ):
                    value = last.value.value if isinstance(last.value, ast.Await) else last.value
                    origin = self.producer(value)
                    if origin and self.kinds.get(origin) == "retriever":
                        self.returns[key] = origin

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_If(self, node: ast.If) -> None:
        # Both paths are possible. A post-branch binding needs agreement.
        self.visit(node.test)
        before = self.alias.copy(), self.bindings.copy(), self.constants.copy()
        prior_origins = self.origins.copy()
        for stmt in node.body:
            self.visit(stmt)
        taken = self.alias, self.bindings, self.constants
        taken_origins, self.origins = self.origins, prior_origins
        self.alias, self.bindings, self.constants = before
        for stmt in node.orelse:
            self.visit(stmt)
        self.alias = {k: v for k, v in self.alias.items() if taken[0].get(k) == v}
        self.origins = {k: v for k, v in self.origins.items() if taken_origins.get(k) == v}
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
        origins = tuple(dict.fromkeys(self.inputs(value))) if value else ()
        self.origins.pop(target, None)
        if origins:
            self.origins[target] = origins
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
        if isinstance(expr, ast.Name):
            yield from self.origins.get(expr.id, ())
        elif origin := self.producer(expr):
            yield origin
        elif isinstance(expr, (ast.List, ast.Tuple, ast.Set)):
            for child in expr.elts:
                yield from self.inputs(child)
        elif isinstance(expr, ast.Dict):
            for key, child in zip(expr.keys, expr.values, strict=True):
                if isinstance(key, ast.Constant) and key.value in {
                    "content",
                    "text",
                    "messages",
                    "context",
                    "documents",
                }:
                    yield from self.inputs(child)
        elif isinstance(expr, (ast.Await, ast.FormattedValue)):
            yield from self.inputs(expr.value)
        elif isinstance(expr, ast.JoinedStr):
            for part in expr.values:
                yield from self.inputs(part)
        elif isinstance(expr, ast.BinOp) and isinstance(expr.op, ast.Add):
            yield from self.inputs(expr.left)
            yield from self.inputs(expr.right)
        elif isinstance(expr, ast.Attribute) and expr.attr in {
            "page_content",
            "text",
            "documents",
            "content",
        }:
            yield from self.inputs(expr.value)
        elif isinstance(expr, ast.Subscript) and isinstance(expr.slice, ast.Constant):
            field = expr.slice.value
            if (
                isinstance(field, int) or field in {"text", "documents", "page_content", "content"}
            ) and self.producer(expr.value):
                yield from self.inputs(expr.value)
        elif isinstance(expr, (ast.GeneratorExp, ast.ListComp)) and len(expr.generators) == 1:
            loop = expr.generators[0]
            item = expr.elt
            if (
                isinstance(item, ast.Subscript)
                and isinstance(item.slice, ast.Constant)
                and item.slice.value in {"text", "page_content", "content"}
            ):
                item = item.value
            elif isinstance(item, ast.Attribute) and item.attr in {
                "text",
                "page_content",
                "content",
            }:
                item = item.value
            if (
                isinstance(loop.target, ast.Name)
                and isinstance(item, ast.Name)
                and item.id == loop.target.id
            ):
                yield from self.inputs(loop.iter)
        elif isinstance(expr, ast.Call) and isinstance(expr.func, ast.Attribute):
            if (
                isinstance(expr.func.value, ast.Constant)
                and isinstance(expr.func.value.value, str)
                and expr.func.attr == "join"
                and len(expr.args) == 1
            ):
                yield from self.inputs(expr.args[0])

    def context_expression(self, expr: ast.expr, operation: str) -> None:
        sources = sorted(
            {
                source
                for source in self.inputs(expr)
                if self.kinds.get(source)
                in {"retriever", "context", "metadata_filter", "reranker", "preprocessing"}
            }
        )
        if not sources:
            return
        node_id = self.anchor(operation)
        ev = evidence(self.file, operation, expr.lineno, expr.end_lineno)
        self.produced[expr] = node_id
        self.kinds[node_id] = "context"
        self.components.append(
            RAGComponent(
                id=node_id,
                kind="context",
                name=operation,
                usage="operation",
                detection="inferred",
                confidence="medium",
                scope=self.scope,
                evidence=ev,
            )
        )
        self.edges.extend(
            Relationship(
                source=source, target=node_id, relation="argument", content_input=True, evidence=ev
            )
            for source in sources
        )

    def visit_JoinedStr(self, node: ast.JoinedStr) -> None:
        self.generic_visit(node)
        self.context_expression(node, "string interpolation")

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
            sensitive |= any(
                self.kinds.get(origin) in {"retriever", "context", "prompt"}
                for arg in [*node.args, *(kw.value for kw in node.keywords)]
                for origin in self.inputs(arg)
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
        keys = {kw.arg for kw in node.keywords}
        receiver = self.producer(node.func.value) if isinstance(node.func, ast.Attribute) else None
        receiver_kind = self.kinds.get(receiver) if receiver else None
        mapped = self.roles.get(name)
        if mapped:
            kind = mapped
            ev = evidence(
                self.file,
                "Call matches configured role: " + identifier(name),
                node.lineno,
                node.end_lineno,
            )
        elif receiver_kind in {"retriever", "generation"} and short in {"invoke", "ainvoke"}:
            kind = receiver_kind
        elif receiver_kind == "vector_store" and short in {"search", "query"}:
            kind = "retriever"
        elif {"query_embeddings", "n_results"} <= keys or {"query_vector", "limit"} <= keys:
            kind = "retriever"
        elif {"messages", "model"} <= keys:
            kind = "generation"
        if not kind and not known_technology:
            if short == "join":
                self.context_expression(node, "string join")
            else:
                root = node.func
                while isinstance(root, ast.Attribute):
                    root = root.value
                if isinstance(root, ast.Name) and root.id in self.alias:
                    # Resolve after discovery so declaration order and file order are irrelevant.
                    ref = self.anchor("imported:" + name)
                    self.external_calls[ref] = (name, ev)
                    self.produced[node] = ref
            return
        status_kind: Kind = kind or "unknown"
        component_id = self.anchor(name)
        self.produced[node] = component_id
        self.kinds[component_id] = status_kind
        operation = mapped is not None or (
            short[:1].islower() and not short.startswith(("as_", "from_"))
        )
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
                if status_kind == "retriever" and key in {"limit", "top_n"}:
                    key = "top_k"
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
                usage="operation" if operation else "setup",
                scope=self.scope,
                detection="unknown"
                if not kind
                else "confirmed"
                if known_technology and not mapped
                else "inferred",
                confidence="low"
                if not kind
                else "high"
                if known_technology and not mapped
                else "medium",
                evidence=ev,
                configured=sorted(configured),
                properties=properties,
                guarded=bool(self.guard),
            )
        )
        arguments = [(arg, i == 0) for i, arg in enumerate(node.args)]
        content_keys = {
            "messages",
            "prompt",
            "contents",
            "input",
            "context",
            "documents",
            "docs",
            "passages",
            "text",
        }
        arguments.extend((kw.value, kw.arg in content_keys) for kw in node.keywords)
        for arg, is_content in arguments:
            for source in self.inputs(arg):
                self.edges.append(
                    Relationship(
                        source=source,
                        target=component_id,
                        relation="argument",
                        evidence=ev,
                        content_input=is_content,
                    )
                )
        if isinstance(node.func, ast.Attribute) and (receiver := self.producer(node.func.value)):
            self.edges.append(
                Relationship(source=receiver, target=component_id, relation="receiver", evidence=ev)
            )
