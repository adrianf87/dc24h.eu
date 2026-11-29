#!/usr/bin/env python3
"""Process fixture orchestration for native C++ integration assertions.

The real hub/Apache/DB/TLS scenarios are retained as fixture drivers.  Their
observations are streamed to a private file for the C++20 test executable,
which owns the pass/fail comparisons and per-scenario accounting.
"""
import ast
import contextlib
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import re
import sys
import traceback
import types
import unittest


class Trace:
    def __init__(self, path):
        self.output = open(path, "w", encoding="utf-8", buffering=1)
        os.chmod(path, 0o600)
        self.case = ""

    def emit(self, command, *items):
        parts = [command, self.case]
        parts.extend(str(item).encode("utf-8", errors="backslashreplace").hex() for item in items)
        self.output.write("\t".join(parts) + "\n")

    def start(self, name):
        self.case = name
        self.emit("BEGIN")

    def finish(self, status):
        self.emit(status)
        self.case = ""

    def check(self, outcome, label):
        self.emit("BOOL", "1" if bool(outcome) else "0", label)
        if not outcome:
            raise AssertionError(f"Native assertion {label} failed")


TRACE = None


def native_assert(condition, message=None):
    TRACE.check(bool(condition), "assert")


class MoveAssertions(ast.NodeTransformer):
    def visit_Assert(self, node):
        return ast.copy_location(ast.Expr(value=ast.Call(
            func=ast.Name(id="_native_record_assert", ctx=ast.Load()),
            # Python only evaluates an assertion message on failure.  Do not
            # evaluate it eagerly while collecting an observation trace.
            args=[self.visit(node.test)],
            keywords=[])), node)


def normalize(value):
    if isinstance(value, dict):
        return {str(key): normalize(item) for key, item in sorted(value.items(), key=lambda pair: str(pair[0]))}
    if isinstance(value, (set, frozenset)):
        return sorted((normalize(item) for item in value), key=repr)
    if isinstance(value, (tuple, list)):
        return [normalize(item) for item in value]
    if isinstance(value, (bytes, bytearray, memoryview)):
        return {"bytes_hex": bytes(value).hex()}
    if isinstance(value, (int, float, bool, str)) or value is None:
        return value
    return {"type": type(value).__name__, "representation": repr(value)}


def digest(value):
    canonical = json.dumps(normalize(value), sort_keys=True, ensure_ascii=False, default=str)
    return hashlib.sha256(canonical.encode()).hexdigest()


def record_bool(label, value):
    TRACE.check(value, label)


def assert_equal(self, lhs, rhs, message=None):
    # The operands are canonicalized and hashed to keep fixture secrets out of
    # diagnostic traces.  C++ independently compares the two digests.
    TRACE.emit("EQUAL", digest(lhs), digest(rhs))
    if lhs != rhs:
        raise AssertionError("Native EQUAL assertion failed")


def assert_count_equal(self, lhs, rhs, message=None):
    """Record order-independent multisets, retaining duplicate multiplicity."""
    from collections import Counter
    left, right = list(lhs), list(rhs)
    TRACE.emit("EQUAL", digest(sorted(map(digest, left))), digest(sorted(map(digest, right))))
    try:
        matched = Counter(left) == Counter(right)
    except TypeError:
        matched = sorted(map(digest, left)) == sorted(map(digest, right))
    if not matched:
        raise AssertionError("Native COUNT EQUAL assertion failed")


def assert_not_equal(self, lhs, rhs, message=None):
    TRACE.emit("DIFFERENT", digest(lhs), digest(rhs))
    if lhs == rhs:
        raise AssertionError("Native DIFFERENT assertion failed")


def assert_true(self, value, message=None):
    record_bool("assertTrue", bool(value))


def assert_false(self, value, message=None):
    record_bool("assertFalse", not bool(value))


def assert_in(self, member, container, message=None):
    record_bool("assertIn", member in container)


def assert_not_in(self, member, container, message=None):
    record_bool("assertNotIn", member not in container)


def assert_greater(self, lhs, rhs, message=None):
    TRACE.emit("GREATER", repr(lhs), repr(rhs))
    if not lhs > rhs:
        raise AssertionError("Native GREATER assertion failed")


def assert_greater_equal(self, lhs, rhs, message=None):
    TRACE.emit("GE", repr(lhs), repr(rhs))
    if not lhs >= rhs:
        raise AssertionError("Native GE assertion failed")


def assert_less(self, lhs, rhs, message=None):
    TRACE.emit("LESS", repr(lhs), repr(rhs))
    if not lhs < rhs:
        raise AssertionError("Native LESS assertion failed")


def assert_less_equal(self, lhs, rhs, message=None):
    TRACE.emit("LE", repr(lhs), repr(rhs))
    if not lhs <= rhs:
        raise AssertionError("Native LE assertion failed")


def assert_is(self, lhs, rhs, message=None):
    record_bool("assertIs", lhs is rhs)


def assert_is_not_none(self, value, message=None):
    record_bool("assertIsNotNone", value is not None)


def assert_is_none(self, value, message=None):
    record_bool("assertIsNone", value is None)


def assert_is_instance(self, value, expected, message=None):
    record_bool("assertIsInstance", isinstance(value, expected))


def assert_regex(self, value, pattern, message=None):
    record_bool("assertRegex", re.search(pattern, value) is not None)


class ExpectException:
    def __init__(self, expected, pattern=None):
        self.expected = expected if isinstance(expected, tuple) else (expected,)
        self.pattern = pattern
        self.exception = None

    def __enter__(self):
        return self

    def __exit__(self, actual, exception, tb):
        self.exception = exception
        expected_names = ",".join(item.__name__ for item in self.expected)
        actual_names = ",".join(item.__name__ for item in actual.__mro__) if actual else ""
        TRACE.emit("RAISE", expected_names, actual_names)
        matched = bool(actual and issubclass(actual, self.expected))
        if self.pattern is not None:
            matched = matched and re.search(self.pattern, str(exception)) is not None
            TRACE.emit("BOOL", "1" if matched else "0", "exception_regex")
        if not matched:
            raise AssertionError("Native expected exception was not observed") from exception
        return True


def assert_raises(self, expected, *args, **kwargs):
    manager = ExpectException(expected)
    if args:
        with manager:
            args[0](*args[1:], **kwargs)
        return None
    return manager


def assert_raises_regex(self, expected, pattern, *args, **kwargs):
    manager = ExpectException(expected, pattern)
    if args:
        with manager:
            args[0](*args[1:], **kwargs)
        return None
    return manager


def fail(self, message=""):
    record_bool("fail", False)


def install_assertions():
    updates = {
        "assertEqual": assert_equal,
        "assertCountEqual": assert_count_equal,
        "assertNotEqual": assert_not_equal,
        "assertTrue": assert_true,
        "assertFalse": assert_false,
        "assertIn": assert_in,
        "assertNotIn": assert_not_in,
        "assertGreater": assert_greater,
        "assertGreaterEqual": assert_greater_equal,
        "assertLess": assert_less,
        "assertLessEqual": assert_less_equal,
        "assertIs": assert_is,
        "assertIsNotNone": assert_is_not_none,
        "assertIsNone": assert_is_none,
        "assertIsInstance": assert_is_instance,
        "assertRegex": assert_regex,
        "assertRaises": assert_raises,
        "assertRaisesRegex": assert_raises_regex,
        "fail": fail,
    }
    for name, action in updates.items():
        setattr(unittest.TestCase, name, action)


class RecordedResult(unittest.TestResult):
    @staticmethod
    def diagnostic(error):
        # Test fixtures may contain private paths/credentials: report only the
        # exception class and the failing source location, never its message.
        kind, _, tb = error
        frames = traceback.extract_tb(tb)
        where = frames[-1] if frames else None
        location = f"{Path(where.filename).name}:{where.lineno}" if where else "unknown"
        print(f"Process fixture exception: {kind.__name__} at {location}", file=sys.stderr)

    def startTest(self, test):
        super().startTest(test)
        TRACE.start(test._testMethodName)

    def addSuccess(self, test):
        TRACE.finish("PASS")
        super().addSuccess(test)

    def addFailure(self, test, error):
        self.diagnostic(error)
        TRACE.finish("FAIL")
        super().addFailure(test, error)

    def addError(self, test, error):
        self.diagnostic(error)
        TRACE.finish("FAIL")
        super().addError(test, error)

    def addSkip(self, test, reason):
        TRACE.finish("SKIP")
        super().addSkip(test, reason)


def import_scenario(root, suite):
    source = root / "tests/native_process_fixtures" / (suite + "_fixture.py")
    if not source.is_file():
        raise FileNotFoundError(f"Missing process fixture {suite}")
    mod = types.ModuleType(suite)
    mod.__file__ = str(source)
    mod.__package__ = ""
    mod.__dict__["_native_record_assert"] = native_assert
    sys.modules[suite] = mod
    tree = ast.parse(source.read_text(encoding="utf-8"), filename=str(source))
    compiled = compile(ast.fix_missing_locations(MoveAssertions().visit(tree)), str(source), "exec")
    exec(compiled, mod.__dict__)
    return mod


def run_tests(mod):
    suite = unittest.TestSuite()
    selected = sys.argv[1:] if mod.__name__ == "adc_authentication_process_tests" else []
    if selected:
        if len(selected) != 1 or not selected[0].startswith("AuthenticationTests.test_"):
            raise RuntimeError("Unexpected ADC authentication case selection")
        suite.addTests(unittest.defaultTestLoader.loadTestsFromName(selected[0], module=mod))
    else:
        for item in mod.__dict__.values():
            if (isinstance(item, type) and issubclass(item, unittest.TestCase)
                    and item.__module__ == mod.__name__):
                suite.addTests(unittest.defaultTestLoader.loadTestsFromTestCase(item))
    if suite.countTestCases() == 0:
        raise RuntimeError(f"No runnable process scenarios in {mod.__name__}")
    result = RecordedResult()
    suite.run(result)
    return result


def main():
    global TRACE
    if len(sys.argv) < 4:
        raise SystemExit("Usage: bridge ROOT SUITE OUTPUT [HUB/ARGS...]")
    root, suite, trace = Path(sys.argv[1]).resolve(), sys.argv[2], sys.argv[3]
    extra = sys.argv[4:]
    TRACE = Trace(trace)
    sys.path.insert(0, str(root / "tests/native_process_fixtures"))
    sys.path.insert(0, str(root / "tests"))
    sys.path.insert(0, str(root / "scripts"))
    sys.argv = [str(root / "tests" / (suite + ".py")), *extra]
    install_assertions()
    mod = import_scenario(root, suite)
    if suite in ("account_webadmin_process_tests", "bans_process_tests"):
        TRACE.start("exercise")
        try:
            mod.exercise(*extra)
            TRACE.finish("PASS")
        except Exception:
            TRACE.finish("FAIL")
            traceback.print_exc()
    elif suite in ("beta06_authenticated_api_process_tests", "beta07_dpkg_process_tests"):
        TRACE.start("run")
        try:
            if suite.startswith("beta06_"):
                mod.run(*[str(Path(item).resolve()) for item in extra])
            else:
                # The source's historical argument parsing is preserved in
                # the fixture; this branch is invoked only on Ubuntu CI.
                if len(extra) not in (3, 6):
                    raise ValueError("Unexpected dpkg fixture argument count")
                kwargs = dict(zip(("current_admin", "historical_admin", "seeder"),
                                  (Path(value).resolve(strict=True) for value in extra[3:])))
                mod.run(*(Path(item).resolve(strict=True) for item in extra[:3]), **kwargs)
            TRACE.emit("BOOL", "1", "hosted_process_completed")
            TRACE.finish("PASS")
        except Exception:
            TRACE.finish("FAIL")
            traceback.print_exc()
    else:
        run_tests(mod)
    TRACE.output.close()


def run_inline(root, suite, trace_path, *arguments):
    """Use a Python-owned DB fixture connection while C++ owns its assertions.

    Some process scenarios intentionally share an in-memory SQL callback with
    the disposable MariaDB supervisor and cannot cross a process boundary.
    """
    global TRACE
    root = Path(root).resolve()
    TRACE = Trace(str(trace_path))
    install_assertions()
    sys.path.insert(0, str(root / "tests/native_process_fixtures"))
    sys.path.insert(0, str(root / "scripts"))
    module = import_scenario(root, suite)
    TRACE.start("exercise")
    try:
        module.exercise(*arguments)
        TRACE.finish("PASS")
    except Exception:
        TRACE.finish("FAIL")
        raise
    finally:
        TRACE.output.close()


if __name__ == "__main__":
    main()
