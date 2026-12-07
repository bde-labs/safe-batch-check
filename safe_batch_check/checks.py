import re
from .keccak import eip55, keccak256
from .load import show
from .model import Report
from .serialize import compute_checksum


def canonical(item):
    if not isinstance(item, dict) or not isinstance(item.get('type'), str):
        return None
    typ = item['type']
    if typ.startswith('tuple'):
        suffix = typ[5:]
        components = item.get('components')
        if not re.fullmatch(r'(?:\[(?:[1-9][0-9]*)?\])*', suffix) or not isinstance(components, list):
            return None
        parts = [canonical(component) for component in components]
        if any(part is None for part in parts):
            return None
        return '(' + ','.join(parts) + ')' + suffix
    widths = '|'.join(str(i) for i in range(256, 0, -8))
    match = re.fullmatch(r'(address|bool|string|function|bytes(?:[1-9]|[12][0-9]|3[0-2])?|u?int(?:' + widths + r')?)((?:\[(?:[1-9][0-9]*)?\])*)', typ)
    if not match:
        return None
    base, suffix = match.groups()
    return (base + '256' if base in ('int', 'uint') else base) + suffix


def address(report, location, field, value):
    if not isinstance(value, str) or not re.fullmatch(r'0x[0-9a-fA-F]{40}', value):
        report.add(location, 'address', 'error', field + ' ' + show(value) + ' is not 0x and 40 hex digits')
        return
    body = value[2:]
    expected = eip55(body)
    if body == expected:
        return
    if body == body.lower():
        report.add(location, 'address-lower', 'warning', field + ' ' + value + ' is all lower case; EIP-55 form is 0x' + expected)
    elif body == body.upper():
        report.add(location, 'address-upper', 'warning', field + ' ' + value + ' is all upper case; EIP-55 form is 0x' + expected)
    else:
        report.add(location, 'checksum-case', 'error', field + ' ' + value + ' does not match EIP-55 form 0x' + expected)


def check_file(doc: object) -> Report:
    report = Report()
    if not isinstance(doc, dict):
        report.add('-', 'layout', 'error', 'the file is not a JSON object')
        return report
    for key, typ, label in [('version', str, 'a string'), ('meta', dict, 'an object'), ('transactions', list, 'an array')]:
        if key not in doc:
            report.add('-', 'layout', 'error', 'missing field ' + show(key))
        elif not isinstance(doc[key], typ):
            report.add('-', 'layout', 'error', key + ' ' + show(doc[key]) + ' is not ' + label)
    txs = doc.get('transactions')
    if isinstance(txs, list):
        report.transactions = len(txs)
        if not txs:
            report.add('-', 'layout', 'error', 'transactions is empty')
        for i, tx in enumerate(txs):
            if not isinstance(tx, dict):
                report.add(str(i), 'layout', 'error', 'the transaction is not a JSON object')
            elif 'to' not in tx:
                report.add(str(i), 'layout', 'error', 'missing field "to"')
    if 'chainId' not in doc:
        report.add('-', 'chain-id', 'warning', 'chainId is missing')
    elif not isinstance(doc['chainId'], str) or not re.fullmatch(r'[0-9]+', doc['chainId']):
        report.add('-', 'chain-id', 'warning', 'chainId ' + show(doc['chainId']) + ' is not a string of digits')
    if 'createdAt' not in doc:
        report.add('-', 'created-at', 'warning', 'createdAt is missing')
    elif type(doc['createdAt']) not in (int, float):
        report.add('-', 'created-at', 'warning', 'createdAt ' + show(doc['createdAt']) + ' is not a number')
    meta = doc.get('meta')
    if isinstance(doc.get('version'), str):
        builder = show(meta['txBuilderVersion']) if isinstance(meta, dict) and 'txBuilderVersion' in meta else '-'
        report.add('-', 'version', 'info', 'version ' + show(doc['version']) + ', txBuilderVersion ' + builder)
    if report.has_error:
        return report
    stored = meta.get('checksum')
    if stored is None:
        report.add('meta', 'checksum-absent', 'warning', 'meta.checksum is missing or null')
    elif stored == '':
        report.add('meta', 'checksum-empty', 'warning', 'meta.checksum is empty')
    elif not isinstance(stored, str):
        report.add('meta', 'checksum-mismatch', 'error', 'meta.checksum ' + show(stored) + ' is not a string')
    else:
        computed = compute_checksum(doc)
        if stored == computed:
            report.add('meta', 'checksum-ok', 'info', 'meta.checksum matches ' + computed)
        elif stored.lower() == computed.lower():
            report.add('meta', 'checksum-mismatch', 'error', 'meta.checksum ' + show(stored) + ' differs from ' + computed + ' only in letter case; Safe compares exactly')
        else:
            report.add('meta', 'checksum-mismatch', 'error', 'meta.checksum ' + show(stored) + ' differs from computed ' + computed)
    for key in ('createdFromSafeAddress', 'createdFromOwnerAddress'):
        value = meta.get(key)
        field = 'meta.' + key
        if value is None:
            continue
        if value == '':
            if key == 'createdFromOwnerAddress':
                report.add('meta', 'owner-empty', 'info', field + ' is empty')
        else:
            address(report, 'meta', field, value)
    for i, tx in enumerate(txs):
        location = str(i)
        address(report, location, 'to', tx['to'])
        if 'value' not in tx:
            report.add(location, 'value-format', 'warning', 'value is missing')
        elif not isinstance(tx['value'], str) or not re.fullmatch(r'[0-9]+', tx['value']):
            report.add(location, 'value-format', 'warning', 'value ' + show(tx['value']) + ' is not a decimal string')
        data = tx.get('data')
        valid_data = isinstance(data, str) and re.fullmatch(r'0x(?:[0-9a-fA-F]{2})*', data) is not None
        if data == '':
            report.add(location, 'data-empty', 'warning', 'data is an empty string')
        elif data is not None and not valid_data:
            report.add(location, 'data-hex', 'error', 'data ' + show(data) + ' is not 0x and an even number of hex digits')
        method = tx.get('contractMethod')
        if method is None:
            continue
        if not isinstance(method, dict) or not isinstance(method.get('name'), str) or not isinstance(method.get('inputs'), list) or any(not isinstance(item, dict) or not isinstance(item.get('name'), str) or not isinstance(item.get('type'), str) for item in method.get('inputs', [])):
            report.add(location, 'method-shape', 'warning', 'contractMethod ' + show(method) + ' is not an object with a string name and a list of inputs')
            continue
        inputs = method['inputs']
        names = [item['name'] for item in inputs]
        values = tx.get('contractInputsValues')
        if values is None:
            report.add(location, 'inputs-missing', 'info', 'contractInputsValues is missing or null')
        elif not isinstance(values, dict):
            report.add(location, 'inputs-keys', 'warning', 'contractInputsValues ' + show(values) + ' is not an object')
        elif set(values) != set(names):
            fmt = lambda items: '[' + ', '.join(show(item) for item in items) + ']'
            report.add(location, 'inputs-keys', 'warning', 'contractInputsValues keys ' + fmt(sorted(values)) + ' differ from input names ' + fmt(names))
        if not valid_data:
            continue
        name = method['name']
        if name in ('fallback', 'receive'):
            report.add(location, 'fallback-method', 'info', 'contractMethod ' + show(name) + ' has no selector to test')
        elif not re.fullmatch(r'[A-Za-z_$][A-Za-z0-9_$]*', name):
            report.add(location, 'selector-skipped', 'info', 'method name ' + show(name) + ' is not an identifier; selector not tested')
        else:
            types = []
            for item in inputs:
                typ = canonical(item)
                if typ is None:
                    report.add(location, 'selector-skipped', 'info', 'input type ' + show(item['type']) + ' is not a known ABI type; selector not tested')
                    break
                types.append(typ)
            else:
                signature = name + '(' + ','.join(types) + ')'
                selector = keccak256(signature.encode('ascii')).hex()[:8]
                start = data[2:10].lower()
                if start == selector:
                    report.add(location, 'selector-ok', 'info', signature + ' selector 0x' + selector + ' matches data')
                else:
                    report.add(location, 'selector', 'warning', 'data starts 0x' + start + ' but ' + signature + ' has selector 0x' + selector)
    return report
