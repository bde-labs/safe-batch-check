import json

MAX_BYTES = 5_000_000
MAX_DIGITS = 100


class InputError(Exception):
    def __init__(self, message):
        super().__init__(message)
        self.message = message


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
        result = json.loads(text, object_pairs_hook=pairs, parse_constant=constant, parse_int=integer)
    except json.JSONDecodeError as exc:
        raise InputError('not valid JSON at line %d column %d' % (exc.lineno, exc.colno))
    except RecursionError:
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
