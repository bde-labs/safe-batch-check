import json
import sys

MAX_BYTES = 5_000_000
MAX_DIGITS = 100
# Python 3.9 and 3.11 spend Python stack frames inside json.loads.
# PY39_RECURSION_BUDGET is the frame allowance for that call.
# It keeps the same failure depth from a short script and from unittest.
# Python 3.12 parses in C and ignores the budget. The caps below cover 3.12.
# Measured with these hooks: 993 arrays, 992 objects, and an integer at depth 991.
# One level past each of those is rejected.
PY39_RECURSION_BUDGET = 995
MAX_ARRAY_DEPTH = 993
MAX_OBJECT_DEPTH = 992
MAX_INT_DEPTH = 991


class InputError(Exception):
    def __init__(self, message):
        super().__init__(message)
        self.message = message


def _deeper_than_py39(value):
    stack = [(value, 0)]
    while stack:
        node, depth = stack.pop()
        if isinstance(node, bool) or node is None or isinstance(node, (str, float)):
            continue
        if isinstance(node, int):
            if depth > MAX_INT_DEPTH:
                return True
            continue
        if isinstance(node, dict):
            own = depth + 1
            if own > MAX_OBJECT_DEPTH:
                return True
            for child in node.values():
                stack.append((child, own))
            continue
        if isinstance(node, list):
            own = depth + 1
            if own > MAX_ARRAY_DEPTH:
                return True
            for child in node:
                stack.append((child, own))
    return False


def _used_frames():
    # Lowest recursion limit this depth accepts.
    # A too-low trial raises RecursionError at once.
    # This does not recurse and does not grow the native stack.
    old = sys.getrecursionlimit()
    lo = 1
    hi = old
    try:
        while lo < hi:
            mid = (lo + hi) // 2
            try:
                sys.setrecursionlimit(mid)
            except RecursionError:
                lo = mid + 1
                continue
            hi = mid
        return lo
    finally:
        sys.setrecursionlimit(old)


def _loads(text, pairs, constant, integer):
    old = sys.getrecursionlimit()
    try:
        # Same allowance as 10000 - remaining + PY39_RECURSION_BUDGET.
        # The measured floor is one under that allowance.
        sys.setrecursionlimit(_used_frames() + PY39_RECURSION_BUDGET - 1)
        return json.loads(
            text,
            object_pairs_hook=pairs,
            parse_constant=constant,
            parse_int=integer,
        )
    finally:
        sys.setrecursionlimit(old)


def show(value):
    if isinstance(value, dict):
        return '{...}'
    if isinstance(value, list):
        return '[...]'
    if isinstance(value, str):
        return json.dumps(value[:70])
    return json.dumps(value)[:40]


def parse_bytes(data: bytes):
    if len(data) > MAX_BYTES:
        raise InputError('larger than 5000000 bytes')
    try:
        text = data.decode('utf-8')
    except UnicodeDecodeError:
        raise InputError('not UTF-8')
    if text.startswith('\ufeff'):
        raise InputError('starts with a byte order mark')

    def pairs(items):
        result = {}
        for key, value in items:
            if key in result:
                raise InputError('the key ' + show(key) + ' appears twice in one object')
            result[key] = value
        return result

    def constant(name):
        raise InputError(name + ' is not valid JSON')

    def integer(value):
        if len(value.lstrip('-')) > MAX_DIGITS:
            raise InputError('an integer has more than 100 digits')
        return int(value)

    try:
        result = _loads(text, pairs, constant, integer)
    except json.JSONDecodeError as exc:
        raise InputError('not valid JSON at line %d column %d' % (exc.lineno, exc.colno))
    except RecursionError:
        raise InputError('nested too deeply')
    if _deeper_than_py39(result):
        raise InputError('nested too deeply')
    stack = [result]
    while stack:
        value = stack.pop()
        if isinstance(value, str) and any('\ud800' <= c <= '\udfff' for c in value):
            raise InputError('a string holds a lone surrogate')
        if isinstance(value, dict):
            stack.extend(value.keys())
            stack.extend(value.values())
        elif isinstance(value, list):
            stack.extend(value)
    return result
