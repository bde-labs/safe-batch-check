import json
from decimal import Decimal
from .keccak import keccak256


def js_number(value: float) -> str:
    if value != value or value in (float('inf'), float('-inf')):
        return 'null'
    if value == 0:
        return '0'
    sign = '-' if value < 0 else ''
    parts = Decimal(repr(abs(value))).normalize().as_tuple()
    digits = ''.join(str(d) for d in parts.digits)
    k = len(digits)
    n = parts.exponent + k
    if k <= n <= 21:
        result = digits + '0' * (n - k)
    elif 0 < n <= 21:
        result = digits[:n] + '.' + digits[n:]
    elif -6 < n <= 0:
        result = '0.' + '0' * (-n) + digits
    else:
        exponent = n - 1
        result = digits[0] + ('.' + digits[1:] if k > 1 else '') + 'e' + ('+' if exponent >= 0 else '-') + str(abs(exponent))
    return sign + result


def serialize(value):
    parts = []
    stack = [(False, value)]
    while stack:
        literal, item = stack.pop()
        if literal:
            parts.append(item)
        elif isinstance(item, dict):
            keys = sorted(item, key=lambda key: key.encode('utf-16-be'))
            parts.append('{[' + ','.join(json.dumps(key, ensure_ascii=False) for key in keys) + ']')
            stack.append((True, '}'))
            for key in reversed(keys):
                stack.append((True, ','))
                stack.append((False, item[key]))
        elif isinstance(item, list):
            parts.append('[')
            stack.append((True, ']'))
            for index in range(len(item) - 1, -1, -1):
                stack.append((False, item[index]))
                if index:
                    stack.append((True, ','))
        elif isinstance(item, str):
            parts.append(json.dumps(item, ensure_ascii=False))
        elif item is True:
            parts.append('true')
        elif item is False:
            parts.append('false')
        elif item is None:
            parts.append('null')
        else:
            parts.append(js_number(float(item)))
    return ''.join(parts)


def compute_checksum(doc: dict) -> str:
    copy = dict(doc)
    meta = dict(doc['meta'])
    meta.pop('checksum', None)
    meta['name'] = None
    copy['meta'] = meta
    return '0x' + keccak256(serialize(copy).encode('utf-8')).hex()
