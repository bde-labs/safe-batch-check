# safe-batch-check

Catch an edited checksum, a bad address or mismatched calldata in a saved Safe Transaction Builder batch file before anyone signs it.

[![Checks](https://github.com/bde-labs/safe-batch-check/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/safe-batch-check/actions/workflows/checks.yml) ![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue) ![Zero Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen) ![MIT License](https://img.shields.io/badge/license-MIT-green)

## Quickstart

Run directly with `uvx` or install with `pipx` (Python 3.9+, zero dependencies):

```sh
# Run without installing
uvx --from git+https://github.com/bde-labs/safe-batch-check safe-batch-check batch.json

# Or install as a CLI command
pipx install git+https://github.com/bde-labs/safe-batch-check
safe-batch-check batch.json

# Or clone the repository and run the module on the bundled synthetic samples
git clone https://github.com/bde-labs/safe-batch-check.git && cd safe-batch-check
python3 -B -m safe_batch_check samples/clean.json
python3 -B -m safe_batch_check samples/edited.json
bash check
```

Output of `python3 -B -m safe_batch_check samples/edited.json` (exit code 1):

```text
samples/edited.json - version info: version "1.0", txBuilderVersion "1.18.0"
samples/edited.json meta checksum-mismatch error: meta.checksum "0xeec49a5bc3aaebf9b855ffc6db93dbfc46fc7dd6ffcc1d71224d0fd9234d3a8c" differs from computed 0xb9cf5bcc947cd2cbdef009ffd4500f767fe086b3025139fb0fb905f0e5807a3b
samples/edited.json meta owner-empty info: meta.createdFromOwnerAddress is empty
samples/edited.json 1 selector-ok info: transfer(address,uint256) selector 0xa9059cbb matches data
samples/edited.json 2 address-lower warning: to 0xd1220a0cf47c7b9be7a2e6ba89f429762e7b9adb is all lower case; EIP-55 form is 0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb
samples/edited.json result transactions=3 errors=1 warnings=1 infos=3
not checked: whether the transactions are safe or wise; anything on chain; ABI encoding of contractInputsValues; Safe transaction hashes. A matching checksum only shows the file is unchanged since someone computed it.
```

An offline checker for saved Safe Transaction Builder batch files (the JSON a
Safe multisig user exports or imports to run several transactions together).
It tells you whether a file is intact and well formed before anyone signs it.

Engineering demo. It checks that a file is intact and well formed, not that its
transactions are safe or wise. A matching checksum has no key behind it: anyone
who edits a file can compute a new one. Safe's app and documentation win over
this tool.

## Run

    python3 -B -m safe_batch_check [--json] FILE.json [FILE.json ...]

Python 3.9 or later, standard library only. It reads the files you name, never
writes a file, never opens a network connection, and never signs, sends or
simulates anything.

Output: one line per finding, `<file> <location> <check-id> <severity>: <message>`,
where the location is `-` (the file), `meta`, or the 0-based transaction index.
Then one `<file> result ...` line per file and a `not checked:` line. `--json`
prints the same as one JSON object.

Exit codes: 0 no error, 1 at least one error, 2 a usage error or a file that
could not be read (the other files are still checked).

## Checks

| Check id | Severity | When |
|---|---|---|
| `layout` | error | not an object; `version` not a string; `meta` not an object; `transactions` missing, not an array or empty; a transaction not an object or without `to`. Other checks are skipped. |
| `chain-id` | warning | `chainId` missing or not a string of digits |
| `created-at` | warning | `createdAt` missing or not a number |
| `version` | info | `version` and `meta.txBuilderVersion` |
| `checksum-ok` | info | `meta.checksum` equals the recomputed checksum |
| `checksum-mismatch` | error | it differs (also when it differs only in letter case, because Safe compares exactly), or it is not a string |
| `checksum-empty` | warning | `meta.checksum` is `""` |
| `checksum-absent` | warning | `meta.checksum` is missing or `null` |
| `address` | error | `to` (or a non-empty creator address) is not `0x` and 40 hex digits |
| `checksum-case` | error | mixed-case address that differs from its EIP-55 form |
| `address-lower` / `address-upper` | warning | one-case address whose EIP-55 form is mixed case |
| `owner-empty` | info | `meta.createdFromOwnerAddress` is `""` |
| `value-format` | warning | `value` missing or not a decimal string (for example `"0x0"`) |
| `data-hex` | error | `data` is not `0x` and an even number of hex digits (`null` is normal) |
| `data-empty` | warning | `data` is `""` |
| `method-shape` | warning | `contractMethod` is not an object with a string `name` and a list of inputs that each have a string `name` and `type` |
| `inputs-missing` | info | a method object but `contractInputsValues` is missing or `null` |
| `inputs-keys` | warning | `contractInputsValues` is not an object, or its keys differ from the input names |
| `selector-ok` / `selector` | info / warning | the first 4 bytes of `data` match / differ from the Keccak-256 selector of `name(types)` |
| `fallback-method` | info | the method is `fallback` or `receive`; no selector to test |
| `selector-skipped` | info | the name is not an identifier or an input type is not a known ABI type |

## The checksum rule

Safe's Transaction Builder computes the checksum like this, and so does this
tool: take the whole file, set `meta.name` to `null` (so renaming a file keeps
its checksum) and remove `meta.checksum`. Serialize it: an array is `[`, the
items joined by `,`, then `]`; an object is `{`, the compact JSON array of its
keys sorted by UTF-16 code units, each value's serialization followed by `,`,
then `}`; any other value is compact JSON as JavaScript writes it (numbers in
JavaScript's format). The checksum is `0x` plus the Keccak-256 (not NIST
SHA3-256) of the UTF-8 bytes, in lower-case hex.

## Reading is fail closed

A file is refused (exit 2) when it is larger than 5,000,000 bytes, not UTF-8,
starts with a byte order mark, is not valid JSON, repeats a key in one object,
uses `NaN` or `Infinity`, nests too deeply, has an integer with more than 100
digits, or holds a lone surrogate. In each case a reader could see a different
document than the one that was hashed.

## Test

    bash check

The tests build small made-up batch files in memory. One test also uses the
public example file from Safe's own checksum tests, to pin the rule to Safe's
published values. No real batch file is included: `samples/clean.json` and
`samples/edited.json` are made up from the same test data.

## Contributing

Bug reports and rule corrections are welcome. Open an issue at https://github.com/bde-labs/safe-batch-check/issues, or start a
thread at https://github.com/bde-labs/safe-batch-check/discussions. Run `bash check` before you send a change; it must exit 0.
