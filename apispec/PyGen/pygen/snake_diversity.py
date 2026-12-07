"""Dependency-aware application generation for PyRTFuzz.

This is a small adapter around PyRTFuzz's ``ApiInfo`` model.  It ports the
*algorithmic* parts of SnakeCharmer's sequence builder rather than copying
its artifact/coverage toolchain:

* ``DependencyGraph`` records object, return-value and shared-argument edges;
* ``SequenceBuilder`` creates bounded permutations and macro variants;
* ``ProbeRunner`` performs correctness analysis and line-coverage scoring;
* ``SourceWriter`` renders a selected sequence as a normal PyRTFuzz app.

The existing SLang app is never replaced.  ``SnakeDiversityGenerator`` only
adds selected ``#snake#`` apps beside it.  The module is Python 3.7
compatible because it is imported by all three PyRTFuzz runtimes.
"""

from __future__ import print_function

import ast
import hashlib
import itertools
import json
import os
import random
import re
import subprocess
import sys
import tempfile


EXPECTED_EXCEPTIONS = (
    "AssertionError",
    "AttributeError",
    "EOFError",
    "ImportError",
    "IndexError",
    "KeyError",
    "LookupError",
    "ModuleNotFoundError",
    "NameError",
    "OSError",
    "OverflowError",
    "StopIteration",
    # CLI-style APIs (notably argparse) intentionally terminate with
    # SystemExit for malformed fuzzed input.  Treat that as an expected
    # rejected testcase rather than reporting a false fuzzer crash.
    "SystemExit",
    "SyntaxError",
    "TypeError",
    "UnicodeError",
    "ValueError",
)

MACRO_VALUES = (0, 1, -1, 64)


def _literal_seed(value):
    """Return a JSON-safe literal used by a CPython test call, or ``None``.

    Unit tests contain many calls whose arguments are computed at runtime.  We
    deliberately accept only literals (and simple containers of literals): a
    guessed value must never be treated as a correctness proof for a chain.
    """
    try:
        value = ast.literal_eval(value)
    except (ValueError, SyntaxError, TypeError, MemoryError, RecursionError):
        return None
    try:
        json.dumps(value)
    except (TypeError, ValueError):
        return None
    return value


def extract_unit_test_seeds(test_root, call_name, limit=32):
    """Extract literal positional arguments passed to *call_name* in tests.

    This is intentionally a conservative static pass.  It does not execute
    tests, import arbitrary modules, or claim that a value is valid for every
    environment.  The correctness probe remains the gate before a generated
    app is selected.
    """
    if not test_root or not call_name or not os.path.isdir(test_root):
        return []
    wanted = call_name.rsplit(".", 1)[-1]
    found = []
    for root, _dirs, files in os.walk(test_root):
        for filename in sorted(files):
            if not (filename.startswith("test") and filename.endswith(".py")):
                continue
            path = os.path.join(root, filename)
            try:
                with open(path, "r") as handle:
                    source = handle.read()
                tree = ast.parse(source, filename)
            except (OSError, SyntaxError, UnicodeError):
                continue
            for node in ast.walk(tree):
                if not isinstance(node, ast.Call):
                    continue
                called = _dotted(node.func)
                if not called or called.rsplit(".", 1)[-1] != wanted:
                    continue
                values = []
                valid = True
                for argument in node.args:
                    # ``ast.get_source_segment`` is unavailable on Python
                    # 3.7, which is one of PyRTFuzz's supported runtimes.
                    # ``literal_eval`` accepts the AST node directly and is
                    # both safer and version-independent.
                    value = _literal_seed(argument)
                    if value is None:
                        valid = False
                        break
                    values.append(value)
                if valid and values:
                    found.append(values)
                    if len(found) >= int(limit):
                        return found
    return found


def _source(expr):
    return (expr or "").split("%%", 1)[0].strip()


def _types(expr):
    if not expr or "%%" not in expr:
        return []
    try:
        value = ast.literal_eval(expr.split("%%", 1)[1].strip())
    except (ValueError, SyntaxError, TypeError):
        return []
    return [str(item) for item in value]


def _base_type(value):
    value = str(value or "NoneType").strip()
    if value in ("", "None", "NoneType"):
        return "NoneType"
    value = value.split("|", 1)[0].strip()
    value = re.sub(r"\[.*\]$", "", value)
    return value.rsplit(".", 1)[-1]


def _dotted(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        parent = _dotted(node.value)
        return (parent + "." if parent else "") + node.attr
    return ""


def _call_info(expr):
    source = _source(expr)
    if not source:
        return "", 0
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError):
        return "", 0
    calls = [node for node in ast.walk(tree) if isinstance(node, ast.Call)]
    if not calls:
        return "", 0
    call = calls[-1]
    return _dotted(call.func), len(call.args)


def _arg_types(api):
    result = []
    # PySpec separates required positional and optional positional slots.
    # Both are real positional inputs; dropping PosArgs silently changes the
    # call signature and was one of the prototype's main correctness holes.
    all_args = list(getattr(api, "Args", []) or []) + list(getattr(api, "PosArgs", []) or [])
    for argument in all_args:
        text = str(argument)
        result.append(text.split(":", 1)[1] if ":" in text else "NoneType")
    return result


def _arg_names(api):
    result = []
    all_args = list(getattr(api, "Args", []) or []) + list(getattr(api, "PosArgs", []) or [])
    for argument in all_args:
        text = str(argument)
        result.append(text.split(":", 1)[0] if ":" in text else "arg%d" % len(result))
    return result


def _keyword_args(api):
    """Return keyword-only names/types kept separately by PySpec.

    PySpec stores normal positional parameters in ``Args`` and keyword-only
    parameters in ``KwoArgs``.  The old diversity prototype silently dropped
    the latter, which made a sequence look valid while calling a different
    Python signature.  Keep the two groups separate so the source writer can
    emit real keyword arguments.
    """
    names = []
    types = []
    for argument in getattr(api, "KwoArgs", []) or []:
        text = str(argument)
        if ":" in text:
            name, type_name = text.split(":", 1)
        else:
            name, type_name = text, "NoneType"
        names.append(name)
        types.append(type_name)
    return names, types


def _return_types(api):
    result = []
    for value in getattr(api, "Ret", []) or []:
        text = str(value)
        result.append(text.split(":", 1)[1] if ":" in text else text)
    return [_base_type(value) for value in result if _base_type(value) != "NoneType"]


def _compatible(source, destination):
    """Conservative equivalent of SnakeCharmer's type compatibility check."""

    source = _base_type(source)
    destination = _base_type(destination)
    if source == "NoneType" or destination == "NoneType":
        return False
    if source in ("ANY", "Any", "object"):
        return False
    if source == destination:
        return True
    if destination in ("Iterable", "Sequence", "Collection"):
        return source in ("list", "tuple", "set", "str", "bytes")
    if destination == "list" and source in ("tuple", "set"):
        return True
    if destination == "tuple" and source in ("list", "set"):
        return True
    return False


def _stable_seed(api_path, variant):
    digest = hashlib.sha256((api_path + ":" + str(variant)).encode("utf-8")).hexdigest()
    return int(digest[:16], 16)


class ApiModel(object):
    """Normalized view of one PyRTFuzz XML API entry."""

    def __init__(self, path, info):
        self.path = path
        self.info = info
        self.module = getattr(info.Module, "Name", "")
        self.class_name = info.Class
        self.api = info.Api
        self.expression = _source(info.Api.Expr)
        self.call_name, self.arg_count = _call_info(info.Api.Expr)
        self.arg_names = _arg_names(info.Api)
        self.arg_types = _arg_types(info.Api)
        self.kw_arg_names, self.kw_arg_types = _keyword_args(info.Api)
        self.arguments = [
            (name, type_name, False)
            for name, type_name in zip(self.arg_names, self.arg_types)
        ] + [
            (name, type_name, True)
            for name, type_name in zip(self.kw_arg_names, self.kw_arg_types)
        ]
        self.return_types = _return_types(info.Api)
        self.constructor = _source(info.ClsInit)
        self.constructor_expr = info.ClsInit or ""
        self.constructor_name, self.constructor_arg_count = _call_info(info.ClsInit)

    @property
    def is_method(self):
        return bool(self.class_name)

    @property
    def total_arg_count(self):
        return len(self.arguments)

    @property
    def key(self):
        return self.path

    def __repr__(self):
        return "ApiModel(%s)" % self.path


class Dependency(object):
    """A directed data/object edge from a producer to a target API."""

    def __init__(self, producer, consumer, kind, source_index=-1, dest_index=-1):
        self.producer = producer
        self.consumer = consumer
        self.kind = kind
        self.source_index = source_index
        self.dest_index = dest_index

    def signature(self):
        return (
            self.producer.path,
            self.consumer.path,
            self.kind,
            self.source_index,
            self.dest_index,
        )


class DependencyGraph(object):
    """Builds the same dependency classes used by SnakeCharmer.

    ``object`` is the shared-object dependency (constructor/method state),
    ``return`` is a value-flow edge, and ``argument`` reuses a prior call's
    argument.  ``object_return`` lets a returned instance become the receiver
    of a later method.  A missing annotation produces a ``dynamic_return``
    edge; the generated harness validates that edge at runtime instead of
    blindly passing an incompatible value.
    """

    def __init__(self, models):
        self.models = list(models)
        self.by_module = {}
        self.by_class = {}
        self.edges = []
        self._build_indexes()
        self.build()

    def _build_indexes(self):
        for model in self.models:
            self.by_module.setdefault(model.module, []).append(model)
            if model.class_name:
                self.by_class.setdefault((model.module, model.class_name), []).append(model)
        for values in self.by_module.values():
            values.sort(key=lambda item: item.path)
        for values in self.by_class.values():
            values.sort(key=lambda item: item.path)

    def build(self):
        seen = set()
        for producer in self.models:
            for consumer in self.models:
                if producer.path == consumer.path:
                    continue
                candidates = []
                if (
                    producer.class_name
                    and consumer.class_name == producer.class_name
                    and producer.module == consumer.module
                ):
                    candidates.append(Dependency(producer, consumer, "object"))
                if (
                    consumer.class_name
                    and any(
                        _compatible(source_type, consumer.class_name)
                        for source_type in producer.return_types
                    )
                ):
                    candidates.append(
                        Dependency(producer, consumer, "object_return", -1, -1)
                    )
                for dest_index, (_, dest_type, _is_keyword) in enumerate(consumer.arguments):
                    for source_type in producer.return_types:
                        if _compatible(source_type, dest_type):
                            candidates.append(
                                Dependency(producer, consumer, "return", -1, dest_index)
                            )
                    # SnakeCharmer does not discard a useful edge merely
                    # because introspection could not recover the producer's
                    # return annotation.  Mark it as dynamic and let the
                    # probe/runtime type check decide whether the value can
                    # actually flow into the destination.
                    if (
                        not producer.return_types
                        and _base_type(dest_type)
                        in ("int", "float", "bool", "str", "bytes", "list", "tuple", "dict", "set")
                        and any(
                            _base_type(source_type) not in ("NoneType", "ANY", "Any")
                            for _, source_type, _source_is_keyword in producer.arguments
                        )
                    ):
                        candidates.append(
                            Dependency(producer, consumer, "dynamic_return", -1, dest_index)
                        )
                    for source_index, (_, source_arg_type, _source_is_keyword) in enumerate(
                        producer.arguments
                    ):
                        if _compatible(source_arg_type, dest_type):
                            candidates.append(
                                Dependency(
                                    producer,
                                    consumer,
                                    "argument",
                                    source_index,
                                    dest_index,
                                )
                            )
                for edge in candidates:
                    if edge.signature() not in seen:
                        seen.add(edge.signature())
                        self.edges.append(edge)

    def for_target(self, target):
        return [edge for edge in self.edges if edge.consumer.path == target.path]

    def object_neighbors(self, target):
        return [edge.producer for edge in self.for_target(target) if edge.kind == "object"]

    def value_edges(self, target):
        return [
            edge
            for edge in self.for_target(target)
            if edge.kind in ("return", "dynamic_return", "argument", "object_return")
        ]

    def describe(self):
        return [
            {
                "producer": edge.producer.path,
                "consumer": edge.consumer.path,
                "kind": edge.kind,
                "source_index": edge.source_index,
                "dest_index": edge.dest_index,
            }
            for edge in self.edges
        ]


class CallSpec(object):
    def __init__(self, model, relation=None, flow=None, macros=None):
        self.model = model
        self.relation = relation
        self.flow = flow
        self.macros = dict(macros or {})


class SequenceSpec(object):
    def __init__(self, target, calls, relation_names, variant):
        self.target = target
        self.calls = calls
        self.relation_names = tuple(relation_names)
        self.variant = variant
        self.probe_lines = set()
        self.observed_types = []
        self.probe_status = "unprobed"
        self.target_called = False
        self.seed_values = []

    @property
    def signature(self):
        return (
            tuple(call.model.path for call in self.calls),
            tuple(
                (
                    call.relation,
                    call.flow.signature() if call.flow is not None else None,
                    tuple(sorted(call.macros.items())),
                )
                for call in self.calls
            ),
        )

    @property
    def score(self):
        relation_score = len(self.relation_names) * 20
        flow_score = sum(
            30 if call.flow and call.flow.kind in ("return", "dynamic_return", "object_return")
            else 10
            for call in self.calls if call.flow
        )
        macro_score = sum(len(call.macros) for call in self.calls)
        return relation_score + flow_score + macro_score + len(self.calls)


class SequenceBuilder(object):
    """Builds bounded, dependency-preserving call sequences.

    This mirrors SnakeCharmer's constructor/argument/permission stages while
    keeping the generated source compatible with PyRTFuzz's one-input API.
    """

    def __init__(self, graph, max_length=4):
        self.graph = graph
        self.max_length = max_length

    def _object_prefixes(self, target, variant):
        neighbors = self.graph.object_neighbors(target)
        if not neighbors:
            return [([], [])]
        # Preserve deterministic order but explore both permutations, as the
        # source builder does before dispatching candidates.
        limit = min(2, len(neighbors), self.max_length - 1)
        ordered = neighbors[_stable_seed(target.path, variant) % len(neighbors) :] + neighbors[: _stable_seed(target.path, variant) % len(neighbors)]
        prefixes = []
        for size in range(1, limit + 1):
            for perm in itertools.permutations(ordered[: min(len(ordered), size + 1)], size):
                names = [item.path for item in perm]
                prefixes.append((list(perm), names))
                if len(prefixes) >= 8:
                    return prefixes
        return prefixes or [([], [])]

    def _value_edges(self, target):
        return self.graph.value_edges(target)

    def _append_dependency(self, calls, relations, edge, variant, stack=None):
        """Append a producer and its bounded dependency chain once.

        SnakeCharmer recursively builds auxiliary/setup calls until it can
        satisfy the destination argument.  This is the bounded equivalent for
        PyRTFuzz: every selected edge is made explicit in the sequence, and
        the writer wires it only after the producer call has succeeded.
        """
        if len(calls) >= self.max_length - 1:
            return None
        stack = set(stack or ())
        if edge.producer.path in stack:
            return None
        stack.add(edge.producer.path)
        existing = next(
            (index for index, call in enumerate(calls) if call.model.path == edge.producer.path),
            None,
        )
        if existing is not None:
            return existing

        producer = edge.producer
        parent_edges = self._value_edges(producer)
        if parent_edges and len(calls) < self.max_length - 2:
            # Avoid graph cycles (common for methods exchanging the same
            # scalar type) while still exploring a different edge per seed.
            parents = [item for item in parent_edges if item.producer.path not in stack]
            if parents:
                parent = parents[(variant + len(calls)) % len(parents)]
                self._append_dependency(calls, relations, parent, variant + 1, stack)
        if len(calls) >= self.max_length - 1:
            return None
        calls.append(CallSpec(producer, relation=edge.kind, flow=edge))
        relations.append(producer.path)
        return len(calls) - 1

    def _macro_variants(self, target, variant):
        macro_indices = [
            index
            for index, type_name in enumerate(target.arg_types)
            if _base_type(type_name) in ("int", "float", "bool")
        ]
        if not macro_indices:
            return {}
        # The real builder enumerates the Cartesian product up to a bounded
        # cap.  Two arguments is enough to retain useful combinations without
        # multiplying every API's candidate pool exponentially.
        macro_indices = macro_indices[:2]
        combinations = list(itertools.product(MACRO_VALUES, repeat=len(macro_indices)))
        values = combinations[variant % len(combinations)]
        return dict(zip(macro_indices, values))

    def build_candidates(self, target, count):
        pool = []
        seen = set()
        object_prefixes = self._object_prefixes(target, 0)
        value_edges = self._value_edges(target)
        rng = random.Random(_stable_seed(target.path, count))

        # Candidate with each object prefix, including the direct baseline-like
        # sequence.  It remains available as a correctness fallback.
        for variant in range(max(count * 4, 8)):
            prefix, names = object_prefixes[variant % len(object_prefixes)]
            calls = [CallSpec(model, relation="object") for model in prefix]
            relations = list(names)

            edge = None
            if value_edges:
                edge = value_edges[(variant + rng.randrange(len(value_edges))) % len(value_edges)]
                self._append_dependency(calls, relations, edge, variant, {target.path})

            flow = None
            if edge is not None:
                producer_index = next(
                    (idx for idx, call in enumerate(calls) if call.model.path == edge.producer.path),
                    None,
                )
                if producer_index is not None:
                    flow = edge
                    calls[producer_index].flow = edge

            # Macro values are the source builder's small finite set of
            # interesting boundary values.  They complement, rather than
            # replace, fuzz-derived arguments.
            macros = self._macro_variants(target, variant)
            calls.append(CallSpec(target, relation="target", flow=flow, macros=macros))
            candidate = SequenceSpec(target, calls, relations, variant)
            if candidate.signature not in seen:
                seen.add(candidate.signature)
                pool.append(candidate)
        return pool


class ProbeRunner(object):
    """Runs candidate apps and collects correctness/line-coverage feedback."""

    MARKER = "__PYRT_SNAKE_PROBE__"

    def __init__(self, module_name, enabled=True, timeout=None):
        self.module_name = module_name
        self.enabled = enabled
        if timeout is None:
            timeout = float(os.environ.get("PYRTF_SNAKE_PROBE_TIMEOUT", "3.0"))
        self.timeout = max(0.1, timeout)

    def _driver(self, path):
        # The trace filter keeps the target library's Python lines and ignores
        # the generated wrapper, fuzzwrap and the driver itself.
        return r'''import importlib.util, json, os, sys
path = sys.argv[1]
module_root = sys.argv[2]
lines = set()
def trace(frame, event, arg):
    if event == "line":
        name = frame.f_globals.get("__name__", "")
        filename = frame.f_code.co_filename
        if name == module_root or name.startswith(module_root + "."):
            lines.add((filename, frame.f_lineno))
    return trace
try:
    spec = importlib.util.spec_from_file_location("_pyrt_snake_probe", path)
    module = importlib.util.module_from_spec(spec)
    sys.settrace(trace)
    spec.loader.exec_module(module)
    probe_inputs = [
        b"%&$%0%&$%1%&$%-1%&$%64",
        b"%&$%1%&$%2%&$%0%&$%0",
        b"%&$%9999%&$%12%&$%1%&$%64",
    ]
    per_input = []
    for probe_input in probe_inputs:
        lines.clear()
        module._TARGET_CALLED = False
        module._FLOW_USED = []
        module.RunFuzzer(probe_input)
        per_input.append({
            "lines": sorted([list(item) for item in lines]),
            "target_called": bool(getattr(module, "_TARGET_CALLED", False)),
            "flow_used": list(getattr(module, "_FLOW_USED", [])),
        })
    sys.settrace(None)
    line_sets = [set(tuple(item) for item in item["lines"]) for item in per_input]
    payload = {"status": "ok", "lines": sorted([list(item) for item in set().union(*line_sets)]),
               "per_input_lines": [item["lines"] for item in per_input],
               "coverage_variation": len(set(tuple(sorted(s)) for s in line_sets)) > 1,
               "types": list(getattr(module, "_OBSERVED_TYPES", [])),
               "call_types": dict(getattr(module, "_OBSERVED_CALL_TYPES", {})),
               "arg_types": dict(getattr(module, "_OBSERVED_ARG_TYPES", {})),
               "exceptions": list(getattr(module, "_OBSERVED_EXCEPTIONS", [])),
               "flow_used": [item["flow_used"] for item in per_input],
               "target_called": all(item["target_called"] for item in per_input)}
except BaseException as error:
    sys.settrace(None)
    payload = {"status": "error", "error": type(error).__name__,
               "message": str(error), "lines": sorted([list(item) for item in lines]),
               "target_called": bool(getattr(locals().get("module"), "_TARGET_CALLED", False)),
               "call_types": {},
               "coverage_variation": False}
print("%s%s" % ("__PYRT_SNAKE_PROBE__", json.dumps(payload, sort_keys=True)))
'''

    def run(self, path):
        if not self.enabled:
            return {"status": "disabled", "lines": [], "types": [],
                    "coverage_variation": True}
        try:
            completed = subprocess.run(
                [sys.executable, "-c", self._driver(path), path, self.module_name],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                universal_newlines=True,
                timeout=self.timeout,
                env=os.environ.copy(),
            )
        except (OSError, subprocess.TimeoutExpired) as error:
            return {"status": "probe-error", "lines": [], "types": [], "error": str(error)}
        payload = None
        for line in completed.stdout.splitlines():
            if line.startswith(self.MARKER):
                try:
                    payload = json.loads(line[len(self.MARKER) :])
                except ValueError:
                    payload = None
        if payload is None:
            return {
                "status": "crash" if completed.returncode else "invalid",
                "lines": [],
                "types": [],
                "coverage_variation": False,
                "stderr": completed.stderr[-2000:],
            }
        if payload.get("status") == "error":
            # A crash-class exception is valuable fuzzing evidence and should
            # not be silently discarded.  Syntax/import failures are invalid
            # generated apps and are rejected by the selector.
            if payload.get("error") in ("MemoryError", "RecursionError", "SystemError"):
                payload["status"] = "interesting-crash"
            elif payload.get("error") in ("SyntaxError", "ModuleNotFoundError"):
                payload["status"] = "invalid"
            else:
                payload["status"] = "expected-error"
        payload["returncode"] = completed.returncode
        return payload


class SourceWriter(object):
    """Render a ``SequenceSpec`` into a PyRTFuzz-compatible module."""

    def __init__(self, spec):
        self.spec = spec

    def _imports(self):
        imports = []
        for call in self.spec.calls:
            module = call.model.module
            if module and module not in imports:
                imports.append(module)
            for source in (call.model.expression, call.model.constructor):
                call_name, _ = _call_info(source)
                if "." in call_name and not call_name.startswith("obj."):
                    prefix = ".".join(call_name.split(".")[:-1])
                    if prefix and prefix not in imports:
                        imports.append(prefix)
        return imports

    def _object_name(self, model):
        if (
            model.class_name == self.spec.target.class_name
            and model.module == self.spec.target.module
        ):
            return "obj"
        key = "%s_%s" % (model.module, model.class_name)
        return "obj_" + re.sub(r"[^A-Za-z0-9_]", "_", key)

    def _call_name(self, model):
        name = model.call_name
        if model.is_method and name.startswith("obj."):
            return self._object_name(model) + name[len("obj") :]
        return name

    def _types_for(self, model, arg_count):
        raw = list(model.arg_types)
        while len(raw) < arg_count:
            raw.append("NoneType")
        return raw[:arg_count]

    def _constructor(self, model):
        if not model.constructor_name:
            return "None"
        name = model.constructor_name
        if model.constructor_arg_count:
            source = model.constructor
            fallback = source.split("=", 1)[1].strip() if "=" in source else source
            types = repr(_types(model.constructor_expr))
            return "_construct(lambda: %s(*_safe_values(%s, _data, 0)), lambda: %s)" % (
                name,
                types,
                fallback,
            )
        return "_construct(lambda: %s(), lambda: %s())" % (name, name)

    @staticmethod
    def _argument_ref(model, index, args_name, kwargs_name):
        if index < len(model.arg_types):
            return "%s[%d]" % (args_name, index)
        keyword_index = index - len(model.arg_types)
        if keyword_index < len(model.kw_arg_names):
            return "%s[%r]" % (kwargs_name, model.kw_arg_names[keyword_index])
        return "None"

    @staticmethod
    def _argument_type(model, index):
        if index < len(model.arguments):
            return model.arguments[index][1]
        return "NoneType"

    def render(self):
        target = self.spec.target
        module = target.module
        lines = [
            "from fuzzwrap import PyDecode",
            "from %s import *" % module,
            "import sys",
            # A star import can export a library symbol named ``str`` (for
            # example locale.str), shadowing the builtin used by the generic
            # decoder below.  Pin the builtin explicitly so generated
            # harnesses remain executable for every module.
            "from builtins import str",
        ]
        for name in self._imports():
            root = name.split(".", 1)[0]
            if root == module.split(".", 1)[0] and name == module:
                lines.append("import %s" % root)
            elif name:
                lines.append("import %s" % name)
        lines.extend(
            [
                "",
                "# SnakeCharmer sequence variant %d for %s" % (self.spec.variant, target.path),
                "# relations: %s" % (", ".join(self.spec.relation_names) or "direct"),
                "CLS_TYPE_LIST = %r" % _types(target.constructor_expr),
                "API_TYPE_LIST = %r" % _types(target.api.Expr),
                "_OBSERVED_TYPES = []",
                "_OBSERVED_CALL_TYPES = {}",
                "_OBSERVED_ARG_TYPES = {}",
                "_OBSERVED_EXCEPTIONS = []",
                "_FLOW_USED = []",
                "_TARGET_CALLED = False",
                "_EXPECTED = (%s)" % ", ".join(EXPECTED_EXCEPTIONS),
                "",
                "def _vary(data, slot):",
                "    if isinstance(data, bytes): return data + bytes([slot % 251])",
                "    return str(data) + chr(1 + (slot % 31))",
                "",
                "def _seeded(value, seed):",
                "    # Keep the unit-test value as the semantic base while",
                "    # retaining mutation from the current fuzz input.",
                "    if isinstance(seed, bool): return bool(value) if value is not None else seed",
                "    if isinstance(seed, int) and not isinstance(seed, bool):",
                "        try: return seed + int(value)",
                "        except (TypeError, ValueError, OverflowError): return seed",
                "    if isinstance(seed, float):",
                "        try: return seed + float(value)",
                "        except (TypeError, ValueError, OverflowError): return seed",
                "    if isinstance(seed, bytes):",
                "        return seed + (value if isinstance(value, bytes) else str(value).encode('utf-8', 'replace'))",
                "    if isinstance(seed, str): return seed + (value if isinstance(value, str) else str(value))",
                "    return value if value is not None else seed",
                "",
                "def _coerce(value, type_name):",
                "    name = str(type_name).split('|')[0].rsplit('.', 1)[-1]",
                "    if name in ('None', 'NoneType'): return None",
                "    if name == 'int':",
                "        if isinstance(value, bool): return int(value)",
                "        if isinstance(value, int): return value",
                "        try: return int(value)",
                "        except (TypeError, ValueError, OverflowError): return 0",
                "    if name == 'float':",
                "        if isinstance(value, (int, float)) and not isinstance(value, bool): return float(value)",
                "        try: return float(value)",
                "        except (TypeError, ValueError, OverflowError): return 0.0",
                "    if name == 'bool': return value if isinstance(value, bool) else bool(value)",
                "    if name == 'str':",
                "        if isinstance(value, str): return value",
                "        if isinstance(value, bytes): return value.decode('utf-8', 'replace')",
                "        return str(value)",
                "    if name == 'bytes':",
                "        if isinstance(value, bytes): return value",
                "        return str(value).encode('utf-8', 'replace')",
                "    if name == 'list':",
                "        if isinstance(value, list): return value",
                "        if isinstance(value, (tuple, set)): return list(value)",
                "        return [] if value is None else [value]",
                "    if name == 'tuple':",
                "        if isinstance(value, tuple): return value",
                "        if isinstance(value, (list, set)): return tuple(value)",
                "        return () if value is None else (value,)",
                "    if name == 'set':",
                "        if isinstance(value, set): return value",
                "        if isinstance(value, (list, tuple)): return set(value)",
                "        return set()",
                "    if name == 'dict': return value if isinstance(value, dict) else {}",
                "    # Library-defined argument types: prefer an object already",
                "    # produced by an earlier call, otherwise try the public",
                "    # zero-argument constructor before falling back to raw data.",
                "    cls = globals().get(name)",
                "    if cls is not None and isinstance(cls, type):",
                "        if isinstance(value, cls): return value",
                "        try: return cls()",
                "        except _EXPECTED: pass",
                "    return value",
                "",
                "def _safe_values(types, data, slot):",
                "    try: decoded = PyDecode(types, _vary(data, slot))",
                "    except (TypeError, ValueError, IndexError, UnicodeError): decoded = None",
                "    if not types: return []",
                "    if len(types) == 1: values = [decoded]",
                "    elif isinstance(decoded, (tuple, list)): values = list(decoded)",
                "    else: values = [decoded]",
                "    while len(values) < len(types): values.append(None)",
                "    return [_coerce(values[i], types[i]) for i in range(len(types))]",
                "",
                "def _is_compatible(value, type_name):",
                "    name = str(type_name).split('|')[0].rsplit('.', 1)[-1]",
                "    if name in ('Any', 'ANY', 'object'): return True",
                "    checks = {'int': int, 'float': float, 'str': str, 'bytes': bytes,",
                "              'bool': bool, 'list': list, 'tuple': tuple, 'dict': dict, 'set': set}",
                "    cls = checks.get(name)",
                "    if cls is None:",
                "        cls = globals().get(name)",
                "    return cls is not None and isinstance(value, cls)",
                "",
                "def _invoke(index, fn, arg_values=None):",
                "    try:",
                "        value = fn()",
                "        type_name = type(value).__module__ + '.' + type(value).__name__",
                "        _OBSERVED_TYPES.append(type_name)",
                "        if index is not None:",
                "            _OBSERVED_CALL_TYPES[str(index)] = type_name",
                "            if arg_values is not None:",
                "                _OBSERVED_ARG_TYPES[str(index)] = [type(v).__module__ + '.' + type(v).__name__ for v in arg_values]",
                "        return True, value",
                "    except _EXPECTED:",
                "        _OBSERVED_EXCEPTIONS.append(type(sys.exc_info()[1]).__name__)",
                "        return False, None",
                "",
                "def _construct(factory, fallback):",
                "    ok, value = _invoke(None, factory)",
                "    if ok: return value",
                "    ok, value = _invoke(None, fallback)",
                "    return value if ok else None",
                "",
            ]
        )

        for index, call in enumerate(self.spec.calls):
            model = call.model
            lines.append("_TYPES_%d = %r" % (index, self._types_for(model, model.arg_count)))
            lines.append("_KW_TYPES_%d = %r" % (index, list(model.kw_arg_types)))

        lines.extend(["", "def RunFuzzer(x):", "    global _TARGET_CALLED", "    _data = x"])
        object_models = []
        seen_classes = set()
        for call in self.spec.calls:
            model = call.model
            class_key = (model.module, model.class_name)
            if model.is_method and class_key not in seen_classes:
                object_models.append(model)
                seen_classes.add(class_key)
        for model in object_models:
            object_name = self._object_name(model)
            lines.append("    %s = %s" % (object_name, self._constructor(model)))
            lines.append("    if %s is None: return" % object_name)

        result_names = {}
        for index, call in enumerate(self.spec.calls):
            model = call.model
            args_name = "_args_%d" % index
            kwargs_name = "_kwargs_%d" % index
            lines.append("    %s = _safe_values(_TYPES_%d, _data, %d)" % (args_name, index, index))
            lines.append(
                "    %s = dict(zip(%r, _safe_values(_KW_TYPES_%d, _data, %d)))"
                % (kwargs_name, list(model.kw_arg_names), index, index + len(model.arg_types) + 1)
            )
            for arg_index, literal in call.macros.items():
                if arg_index < model.arg_count:
                    lines.append("    %s[%d] = %r" % (args_name, arg_index, literal))
            # Unit-test values are semantic bases, not hard overrides: the
            # current fuzz input is merged into them so Atheris can still
            # mutate the argument.
            if model.path == target.path and self.spec.seed_values:
                for seed_index, seed_value in enumerate(self.spec.seed_values):
                    if seed_index < model.arg_count:
                        lines.append("    %s[%d] = _seeded(%s[%d], %r)" %
                                     (args_name, seed_index, args_name, seed_index, seed_value))

            if call.flow is not None:
                edge = call.flow
                source_index = next(
                    (pos for pos, prior in enumerate(self.spec.calls[:index]) if prior.model.path == edge.producer.path),
                    None,
                )
                if source_index is not None:
                    source_name = "_result_%d" % source_index
                    source_args = "_args_%d" % source_index
                    source_kwargs = "_kwargs_%d" % source_index
                    if edge.kind in ("return", "dynamic_return"):
                        dest_ref = self._argument_ref(model, edge.dest_index, args_name, kwargs_name)
                        dest_type = self._argument_type(model, edge.dest_index)
                        lines.extend([
                            "    if _result_ok_%d and _is_compatible(%s, %r):" %
                            (source_index, source_name, dest_type),
                            "        %s = %s" % (dest_ref, source_name),
                            "        _FLOW_USED.append(%r)" % edge.kind,
                        ])
                    elif edge.kind == "argument":
                        source_ref = self._argument_ref(
                            self.spec.calls[source_index].model,
                            edge.source_index,
                            source_args,
                            source_kwargs,
                        )
                        dest_ref = self._argument_ref(model, edge.dest_index, args_name, kwargs_name)
                        lines.extend([
                            "    if _result_ok_%d and %s is not None:" %
                            (source_index, source_ref),
                            "        %s = %s" % (dest_ref, source_ref),
                            "        _FLOW_USED.append(%r)" % edge.kind,
                        ])
                    elif edge.kind == "object_return" and model.is_method:
                        object_name = self._object_name(model)
                        lines.extend([
                            "    if _result_ok_%d and _is_compatible(%s, %r):" %
                            (source_index, source_name, model.class_name),
                            "        %s = %s" % (object_name, source_name),
                            "        _FLOW_USED.append(%r)" % edge.kind,
                        ])

            call_name = self._call_name(model)
            if not call_name:
                continue
            if model.path == target.path:
                lines.append("    _TARGET_CALLED = True")
            call_args = []
            if model.arg_count:
                call_args.append("*%s" % args_name)
            call_args.extend(
                "%s=%s[%r]" % (name, kwargs_name, name)
                for name in model.kw_arg_names
            )
            args = ", ".join(call_args)
            lines.append(
                "    _result_ok_%d, _result_%d = _invoke(%d, lambda: %s(%s), list(%s) + list(%s.values()))"
                % (index, index, index, call_name, args, args_name, kwargs_name)
            )
            result_names[index] = True

        lines.append("")
        return "\n".join(lines) + "\n"


class CorrectnessSelector(object):
    """Compile/probe candidates and choose coverage-increasing sequences."""

    def __init__(self, module_name, probe=True):
        self.probe = ProbeRunner(module_name, enabled=probe)

    def select(self, candidates, output_dir, writer_factory, count):
        temporary = []
        try:
            for index, candidate in enumerate(candidates):
                path = os.path.join(output_dir, ".snake-probe-%d.py" % index)
                writer_factory(candidate).render_to(path)
                try:
                    with open(path, "rb") as handle:
                        compile(handle.read(), path, "exec")
                except (SyntaxError, ValueError, TypeError) as error:
                    candidate.probe_status = "invalid"
                    candidate.probe_lines = set()
                    candidate.probe_error = str(error)
                    temporary.append(path)
                    continue
                result = self.probe.run(path)
                candidate.probe_status = result.get("status", "unknown")
                candidate.probe_lines = set(tuple(item) for item in result.get("lines", []))
                candidate.coverage_variation = bool(result.get("coverage_variation", False))
                candidate.observed_types = list(result.get("types", []))
                candidate.observed_call_types = dict(result.get("call_types", {}))
                candidate.observed_arg_types = dict(result.get("arg_types", {}))
                candidate.observed_exceptions = list(result.get("exceptions", []))
                candidate.flow_used = list(result.get("flow_used", []))
                candidate.target_called = bool(result.get("target_called", False))
                candidate.probe_error = result.get("error", "")
                if candidate.probe_status == "ok" and not candidate.target_called:
                    candidate.probe_status = "target-not-reached"
                elif candidate.probe_status == "ok" and not candidate.coverage_variation:
                    candidate.probe_status = "no-coverage-variation"
                elif candidate.probe_status == "ok":
                    unexpected = {
                        "TypeError", "AttributeError", "NameError",
                        "SyntaxError", "ImportError", "ModuleNotFoundError",
                    }
                    if unexpected.intersection(getattr(candidate, "observed_exceptions", [])):
                        candidate.probe_status = "unexpected-exception"
                    if candidate.probe_status == "ok":
                        required_flows = [call.flow.kind for call in candidate.calls if call.flow is not None]
                        if required_flows and not all(
                            all(flow in per_input for per_input in candidate.flow_used)
                            for flow in required_flows
                        ):
                            candidate.probe_status = "unresolved-flow"
                elif candidate.probe_status in ("expected-error", "interesting-crash"):
                    # A probe that terminates with an exception has not
                    # demonstrated a valid multi-call harness.  Expected
                    # library errors are recorded for later exception-model
                    # refinement, but are not sufficient for selection.
                    candidate.probe_status = "probe-exception"
                temporary.append(path)

            valid = [
                item
                for item in candidates
                if item.probe_status not in (
                    "invalid", "probe-error", "target-not-reached",
                    "no-coverage-variation", "unresolved-flow",
                    "unexpected-exception",
                    "probe-exception",
                )
            ]
            if not valid:
                # Correctness filtering is a hard gate when probing is
                # enabled.  Falling back to an invalid/target-not-reached
                # sequence defeats the purpose of the probe and can make the
                # fuzzer stop before it exercises any valid diversity app.
                return []
            selected = []
            covered = set()
            remaining = list(valid)
            while remaining and len(selected) < count:
                best = max(
                    remaining,
                    key=lambda item: (
                        len(item.probe_lines - covered),
                        item.score,
                        -item.variant,
                    ),
                )
                selected.append(best)
                covered.update(best.probe_lines)
                remaining.remove(best)
            return selected
        finally:
            for path in temporary:
                try:
                    os.remove(path)
                except OSError:
                    pass


class _WriterAdapter(object):
    def __init__(self, spec):
        self.spec = spec

    def render_to(self, path):
        content = SourceWriter(self.spec).render()
        with open(path, "w") as handle:
            handle.write(content)


class SnakeDiversityGenerator(object):
    """Generate selected SnakeCharmer-style variants for a ``Core`` catalog."""

    def __init__(self, core, module_name=None, probe=None):
        self.core = core
        self.module_name = module_name
        requested_prefix = module_name or ""
        requested_root = requested_prefix.split(".", 1)[0]
        self.models = [
            ApiModel(path, info)
            for path, info in core.ApiList.items()
            if not requested_prefix
            or path == requested_prefix
            or path.startswith(requested_prefix + ".")
        ]
        self.model_by_path = {model.path: model for model in self.models}
        self.graph = DependencyGraph(self.models)
        if probe is None:
            probe = os.environ.get("PYRTF_SNAKE_PROBE") in ("1", "true", "TRUE")
        no_probe = os.environ.get("PYRTF_SNAKE_NO_PROBE", "").lower() in ("1", "true", "yes")
        self.probe = bool(probe) and not no_probe
        self.selector = CorrectnessSelector(requested_root, probe=self.probe)

    def _incorporate_observations(self, candidates):
        """Feed validated runtime return/argument types back into the graph.

        SnakeCharmer uses successful probe executions to refine missing return
        annotations before constructing later sequences.  Keep this update
        deliberately conservative: only candidates that passed the probe may
        add a concrete type, and an observed type never replaces a static
        annotation.
        """
        changed = False
        for candidate in candidates:
            if candidate.probe_status not in ("ok", "disabled"):
                continue
            for index, type_name in getattr(candidate, "observed_call_types", {}).items():
                try:
                    call = candidate.calls[int(index)]
                except (ValueError, IndexError):
                    continue
                inferred = _base_type(type_name)
                if inferred != "NoneType" and inferred not in call.model.return_types:
                    call.model.return_types.append(inferred)
                    changed = True
            for index, type_names in getattr(candidate, "observed_arg_types", {}).items():
                try:
                    call = candidate.calls[int(index)]
                except (ValueError, IndexError):
                    continue
                for position, type_name in enumerate(type_names):
                    if position >= len(call.model.arguments):
                        continue
                    inferred = _base_type(type_name)
                    name, current, is_keyword = call.model.arguments[position]
                    if inferred == "NoneType" or _base_type(current) != "NoneType":
                        continue
                    call.model.arguments[position] = (name, inferred, is_keyword)
                    if is_keyword and name in call.model.kw_arg_names:
                        call.model.kw_arg_types[call.model.kw_arg_names.index(name)] = inferred
                    elif not is_keyword and name in call.model.arg_names:
                        call.model.arg_types[call.model.arg_names.index(name)] = inferred
                    changed = True
        if changed:
            self.graph = DependencyGraph(self.models)

    def _manifest(self, output_dir, target, candidates, selected, generated=None):
        data = {
            "target": target.path,
            "module": target.module,
            "graph_edges": [
                edge for edge in self.graph.describe() if edge["consumer"] == target.path
            ],
            "candidates": [
                {
                    "variant": item.variant,
                    "sequence": [call.model.path for call in item.calls],
                    "flow_kinds": [call.flow.kind if call.flow is not None else None for call in item.calls],
                    "relations": list(item.relation_names),
                    "status": item.probe_status,
                    "coverage_lines": len(item.probe_lines),
                    "coverage_variation": bool(getattr(item, "coverage_variation", False)),
                    "observed_types": item.observed_types,
                    "observed_call_types": getattr(item, "observed_call_types", {}),
                    "observed_arg_types": getattr(item, "observed_arg_types", {}),
                    "observed_exceptions": getattr(item, "observed_exceptions", []),
                    "flow_used": getattr(item, "flow_used", []),
                    "target_called": item.target_called,
                    "unit_test_seeds": getattr(item, "seed_values", []),
                }
                for item in candidates
            ],
            "selected_variants": [item.variant for item in selected],
            "generated_apps": [],
        }
        for path in generated or []:
            try:
                with open(path, "rb") as handle:
                    digest = hashlib.sha256(handle.read()).hexdigest()
                data["generated_apps"].append({
                    "path": path,
                    "sha256": digest,
                })
            except OSError:
                data["generated_apps"].append({"path": path, "sha256": None})
        path = os.path.join(output_dir, "snake-manifest.json")
        try:
            with open(path, "w") as handle:
                json.dump(data, handle, indent=2, sort_keys=True)
        except OSError:
            pass

    def generate_variants(self, api_path, output_dir, count):
        count = int(count)
        if count <= 0:
            return []
        target = self.model_by_path[api_path]
        builder = SequenceBuilder(self.graph)
        candidates = builder.build_candidates(target, count)
        unit_seeds = extract_unit_test_seeds(
            os.environ.get("PYRTF_SNAKE_TEST_ROOT", ""), target.call_name
        )
        for candidate in candidates:
            if unit_seeds:
                candidate.seed_values = unit_seeds[candidate.variant % len(unit_seeds)]
        selected = self.selector.select(
            candidates,
            output_dir,
            lambda item: _WriterAdapter(item),
            count,
        )
        self._incorporate_observations(selected)
        generated = []
        for ordinal, candidate in enumerate(selected, 1):
            path = os.path.join(
                output_dir,
                "%d#snake#%s.py" % (ordinal, api_path.replace(".", "#")),
            )
            with open(path, "w") as handle:
                handle.write(SourceWriter(candidate).render())
            generated.append(path)
        self._manifest(output_dir, target, candidates, selected, generated)
        return generated

