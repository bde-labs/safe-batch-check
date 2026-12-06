import json
import sys
from .checks import check_file
from .load import InputError, MAX_BYTES, parse_bytes

USAGE = 'usage: python3 -B -m safe_batch_check [--json] FILE.json [FILE.json ...]'
FOOTER = 'not checked: whether the transactions are safe or wise; anything on chain; ABI encoding of contractInputsValues; Safe transaction hashes. A matching checksum only shows the file is unchanged since someone computed it.'


def read_file(path):
    try:
        with open(path, 'rb') as file:
            return file.read(MAX_BYTES + 1)
    except OSError:
        raise InputError('cannot read the file')


def render(name, report):
    lines = [name + ' ' + f.location + ' ' + f.check_id + ' ' + f.severity + ': ' + f.message for f in report.findings]
    lines.append(name + ' result transactions=%d errors=%d warnings=%d infos=%d' % (report.transactions, report.count('error'), report.count('warning'), report.count('info')))
    return '\n'.join(lines) + '\n'


def to_json(name, report):
    return {'file': name, 'transactions': report.transactions,
            'findings': [{'location': f.location, 'check': f.check_id, 'severity': f.severity, 'message': f.message} for f in report.findings],
            'errors': report.count('error'), 'warnings': report.count('warning'), 'infos': report.count('info')}


def main(argv, stdout, stderr, reader=read_file):
    json_mode = False
    names = []
    problem = None
    for arg in argv:
        if arg == '--json':
            if json_mode:
                problem = '--json given twice'
                break
            json_mode = True
        elif arg.startswith('-'):
            problem = 'unknown option ' + arg
            break
        else:
            names.append(arg)
    if problem is None and not names:
        problem = 'give at least one FILE.json'
    if problem is not None:
        stderr.write('error: ' + problem + '\n' + USAGE + '\n')
        return 2
    files = []
    has_input_error = False
    has_error = False
    for name in names:
        try:
            report = check_file(parse_bytes(reader(name)))
        except InputError as exc:
            stderr.write(name + ': input error: ' + exc.message + '\n')
            has_input_error = True
            files.append({'file': name, 'input_error': exc.message})
            continue
        has_error = has_error or report.has_error
        if json_mode:
            files.append(to_json(name, report))
        else:
            stdout.write(render(name, report))
    if json_mode:
        stdout.write(json.dumps({'files': files, 'not_checked': FOOTER}, indent=2) + '\n')
    else:
        stdout.write(FOOTER + '\n')
    return 2 if has_input_error else 1 if has_error else 0


def main_cli() -> int:
    """Console-script entry point: run main() on the process arguments and streams."""
    return main(sys.argv[1:], sys.stdout, sys.stderr)
