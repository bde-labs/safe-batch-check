"""Tests for safe-batch-check. Every batch file here is made up in memory."""

import copy
import io
import json
import unittest

from safe_batch_check.checks import check_file
from safe_batch_check.cli import FOOTER, USAGE, main
from safe_batch_check.keccak import eip55, keccak256
from safe_batch_check.load import MAX_BYTES, InputError, parse_bytes
from safe_batch_check.serialize import compute_checksum, js_number, serialize

SAFE = "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed"
TO_0 = "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359"
TO_1 = "0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB"
TO_2 = "0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb"
TRANSFER_DATA = "0xa9059cbb" + "00" * 12 + TO_2[2:].lower() + "%064x" % 5
TRANSFER = {"name": "transfer", "payable": False, "inputs": [
    {"name": "to", "type": "address", "internalType": "address"},
    {"name": "amount", "type": "uint256", "internalType": "uint256"}]}

# The test file from Safe's own checksum tests (archived MIT repository).
SAFE_TEST_FILE = {
    "version": "1.0", "chainId": "4", "createdAt": 1646321521061,
    "meta": {"name": "test batch file", "txBuilderVersion": "1.4.0", "checksum": "",
             "createdFromSafeAddress": "0xDF8a1Ce35c9a6ACE153B4e0767942f1E2291a1Aa",
             "createdFromOwnerAddress": "0x49d4450977E2c95362C13D3a31a09311E0Ea26A6"},
    "transactions": [
        {"to": "0x49d4450977E2c95362C13D3a31a09311E0Ea26A6", "value": "0",
         "contractMethod": {"inputs": [{"internalType": "address", "name": "paramAddress",
                                        "type": "address"}],
                            "name": "testAddress", "payable": False},
         "contractInputsValues": {"paramAddress": "0x49d4450977E2c95362C13D3a31a09311E0Ea26A6"}},
        {"to": "0x49d4450977E2c95362C13D3a31a09311E0Ea26A6", "value": "0",
         "contractMethod": {"inputs": [{"internalType": "bool", "name": "paramBool",
                                        "type": "bool"}],
                            "name": "testBool", "payable": False},
         "contractInputsValues": {"paramAddress": "", "paramBool": "false"}},
        {"to": "0x49d4450977E2c95362C13D3a31a09311E0Ea26A6", "value": "2000000000000000000",
         "data": "0x42f4579000000000000000000000000049d4450977e2c95362c13d3a31a09311e0ea26a6"},
    ],
}


def base() -> dict:
    """Three made-up transactions with the EIP-55 test addresses, no checksum yet."""
    return {
        "version": "1.0", "chainId": "1", "createdAt": 1700000000000,
        "meta": {"name": "demo", "description": "", "txBuilderVersion": "1.18.0",
                 "createdFromSafeAddress": SAFE, "createdFromOwnerAddress": ""},
        "transactions": [
            {"to": TO_0, "value": "1000", "data": None, "contractMethod": None,
             "contractInputsValues": None},
            {"to": TO_1, "value": "0", "data": TRANSFER_DATA,
             "contractMethod": copy.deepcopy(TRANSFER),
             "contractInputsValues": {"to": TO_2, "amount": "5"}},
            {"to": TO_2, "value": "0", "data": None,
             "contractMethod": {"name": "pause", "inputs": [], "payable": False},
             "contractInputsValues": {}},
        ],
    }


def signed(doc: dict) -> dict:
    doc["meta"]["checksum"] = compute_checksum(doc)
    return doc


def rows(doc: object) -> list:
    return [(f.location, f.check_id, f.severity, f.message) for f in check_file(doc).findings]


def picked(doc: object, *ids: str) -> list:
    return [row for row in rows(doc) if row[1] in ids]


def run(argv: list, files: dict) -> tuple:
    def reader(path: str) -> bytes:
        if path not in files:
            raise InputError("cannot read the file")
        return files[path]
    out, err = io.StringIO(), io.StringIO()
    code = main(argv, out, err, reader=reader)
    return code, out.getvalue(), err.getvalue()


class KeccakTests(unittest.TestCase):
    def test_keccak_vectors(self) -> None:
        self.assertEqual(keccak256(b"").hex(),
                         "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470")
        self.assertEqual(keccak256(b"abc").hex(),
                         "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45")
        self.assertEqual(keccak256(b"a" * 200).hex(),
                         "96ea54061def936c4be90b518992fdc6f12f535068a256229aca54267b4d084d")
        self.assertEqual(keccak256(b"transfer(address,uint256)")[:4].hex(), "a9059cbb")

    def test_eip55_vectors(self) -> None:
        for address in ("0x52908400098527886E0F7030069857D2E4169EE7",
                        "0x8617E340B3D01FA5F11F306F4090FD50E238070D",
                        "0xde709f2102306220921060314715629080e2fb77",
                        "0x27b1fdb04752bbc536007a920d24acb045561c26",
                        SAFE, TO_0, TO_1, TO_2):
            self.assertEqual(eip55(address[2:].lower()), address[2:])


class SerializeTests(unittest.TestCase):
    def test_safe_published_values(self) -> None:
        kept = copy.deepcopy(SAFE_TEST_FILE)
        kept["meta"]["name"] = None
        self.assertEqual("0x" + keccak256(serialize(kept).encode("utf-8")).hex(),
                         "0x4ecbfd364aa6759983915644e73f8bd411e85a2dc306f252a387c2728c4db64c")
        self.assertEqual(compute_checksum(SAFE_TEST_FILE),
                         "0x86c81826dbf7e8a37612153294cc85fdf5c81998dd0a44b86d945502a7eace7c")
        renamed = copy.deepcopy(SAFE_TEST_FILE)
        renamed["meta"]["name"] = "another name"
        del renamed["meta"]["checksum"]
        self.assertEqual(compute_checksum(renamed), compute_checksum(SAFE_TEST_FILE))
        self.assertEqual(serialize({"b": [1, True, None], "a": {"x": "y"}}),
                         '{["a","b"]{["x"]"y",},[1,true,null],}')

    def test_js_number_format(self) -> None:
        cases = [(0.0, "0"), (-0.0, "0"), (5.0, "5"), (1.5, "1.5"), (-2.25, "-2.25"),
                 (1e21, "1e+21"), (1e20, "100000000000000000000"), (1e-7, "1e-7"),
                 (1.5e-6, "0.0000015"), (123e-20, "1.23e-18"), (0.1, "0.1"),
                 (2.0 ** 53 + 2, "9007199254740994"), (5e-324, "5e-324"),
                 (1.7976931348623157e308, "1.7976931348623157e+308"),
                 (float("inf"), "null"), (1646321521061.0, "1646321521061")]
        for value, text in cases:
            self.assertEqual(js_number(value), text, value)
        self.assertEqual(serialize(10 ** 22), "1e+22")
        self.assertEqual(serialize(12345678901234567890), "12345678901234567000")

    def test_utf16_key_order(self) -> None:
        doc = {"\U0001d11e": 1, "\uffff": 2, "B": 3, "a": 4, "\u00e9": 5}
        self.assertEqual(serialize(doc),
                         '{["B","a","\u00e9","\U0001d11e","\uffff"]3,4,5,1,2,}')
        text = chr(1) + "\n\"\\" + chr(0x2028) + chr(0x7f)
        escaped = "\\" + "u0001\\n\\\"\\\\" + chr(0x2028) + chr(0x7f)
        self.assertEqual(serialize({"k": text}), '{["k"]"' + escaped + '",}')


class LoadTests(unittest.TestCase):
    def test_input_errors(self) -> None:
        cases = [
            (b" " * (MAX_BYTES + 1), "larger than 5000000 bytes"),
            (b"\xff{}", "not UTF-8"),
            ("\ufeff{}".encode("utf-8"), "starts with a byte order mark"),
            (b'{"a": 1, "a": 2}', 'the key "a" appears twice in one object'),
            (b"[NaN]", "NaN is not valid JSON"),
            (b"[-Infinity]", "-Infinity is not valid JSON"),
            (b'{"a": Infinity}', "Infinity is not valid JSON"),
            (b"[" + b"1" * 101 + b"]", "an integer has more than 100 digits"),
            (b"{\n  oops", "not valid JSON at line 2 column 3"),
            (b"[" * 100000 + b"]" * 100000, "nested too deeply"),
            (b"[" * 2000 + b"]" * 2000, "nested too deeply"),
            (b'["\\ud800"]', "a string holds a lone surrogate"),
            (b'{"\\udc00": 1}', "a string holds a lone surrogate"),
        ]
        for data, message in cases:
            with self.assertRaises(InputError) as caught:
                parse_bytes(data)
            self.assertEqual(caught.exception.message, message)
        self.assertEqual(parse_bytes(b'["\\ud834\\udd1e", -' + b"9" * 100 + b"]"),
                         ["\U0001d11e", -int("9" * 100)])
        self.assertEqual(parse_bytes(b'["' + (b"[" * 2000) + b'"]'), ["[" * 2000])

    def test_py39_depth_limits(self) -> None:
        def list_leaf(value):
            depth = 0
            node = value
            while isinstance(node, list):
                depth += 1
                if not node:
                    return depth, None
                self.assertEqual(len(node), 1)
                node = node[0]
            return depth, node

        def object_leaf(value):
            depth = 0
            node = value
            while isinstance(node, dict):
                depth += 1
                if not node:
                    return depth, None
                self.assertEqual(list(node), ["a"])
                node = node["a"]
            return depth, node

        self.assertEqual(list_leaf(parse_bytes(b"[" * 991 + b"0" + b"]" * 991)), (991, 0))
        self.assertEqual(list_leaf(parse_bytes(b"[" * 993 + b"]" * 993)), (993, None))
        self.assertEqual(object_leaf(parse_bytes(b'{"a":' * 991 + b"{}" + b"}" * 991)), (992, None))
        for data in (
            b"[" * 992 + b"0" + b"]" * 992,
            b"[" * 993 + b"0" + b"]" * 993,
            b"[" * 994 + b"]" * 994,
            b'{"a":' * 992 + b"{}" + b"}" * 992,
        ):
            with self.assertRaises(InputError) as caught:
                parse_bytes(data)
            self.assertEqual(caught.exception.message, "nested too deeply")


class CheckTests(unittest.TestCase):
    def test_clean_file(self) -> None:
        doc = signed(base())
        self.assertEqual(rows(doc), [
            ("-", "version", "info", 'version "1.0", txBuilderVersion "1.18.0"'),
            ("meta", "checksum-ok", "info", "meta.checksum matches " + doc["meta"]["checksum"]),
            ("meta", "owner-empty", "info", "meta.createdFromOwnerAddress is empty"),
            ("1", "selector-ok", "info",
             "transfer(address,uint256) selector 0xa9059cbb matches data"),
        ])
        self.assertFalse(check_file(doc).has_error)
        self.assertEqual(check_file(doc).transactions, 3)

    def test_checksum_branches(self) -> None:
        good = signed(base())
        stored = good["meta"]["checksum"]
        changed = copy.deepcopy(good)
        changed["transactions"][0]["value"] = "1001"
        computed = compute_checksum(changed)
        self.assertEqual(picked(changed, "checksum-ok", "checksum-mismatch"), [
            ("meta", "checksum-mismatch", "error",
             "meta.checksum " + json.dumps(stored) + " differs from computed " + computed)])
        renamed = copy.deepcopy(good)
        renamed["meta"]["name"] = "renamed batch"
        self.assertEqual(picked(renamed, "checksum-ok")[0][1], "checksum-ok")
        upper = copy.deepcopy(good)
        upper["meta"]["checksum"] = "0x" + stored[2:].upper()
        self.assertEqual(picked(upper, "checksum-mismatch"), [
            ("meta", "checksum-mismatch", "error",
             "meta.checksum " + json.dumps(upper["meta"]["checksum"]) + " differs from "
             + stored + " only in letter case; Safe compares exactly")])
        cases = [("", "checksum-empty", "warning", "meta.checksum is empty"),
                 (None, "checksum-absent", "warning", "meta.checksum is missing or null"),
                 (7, "checksum-mismatch", "error", "meta.checksum 7 is not a string")]
        for value, check_id, severity, message in cases:
            doc = signed(base())
            doc["meta"]["checksum"] = value
            self.assertEqual(picked(doc, check_id), [("meta", check_id, severity, message)])
        missing = base()
        self.assertEqual(picked(missing, "checksum-absent"), [
            ("meta", "checksum-absent", "warning", "meta.checksum is missing or null")])

    def test_layout_errors(self) -> None:
        self.assertEqual(rows([]), [("-", "layout", "error", "the file is not a JSON object")])
        self.assertEqual(rows({}), [
            ("-", "layout", "error", 'missing field "version"'),
            ("-", "layout", "error", 'missing field "meta"'),
            ("-", "layout", "error", 'missing field "transactions"'),
            ("-", "chain-id", "warning", "chainId is missing"),
            ("-", "created-at", "warning", "createdAt is missing"),
        ])
        doc = base()
        doc["version"] = 1
        doc["meta"] = "x"
        doc["transactions"] = {}
        self.assertEqual(picked(doc, "layout"), [
            ("-", "layout", "error", "version 1 is not a string"),
            ("-", "layout", "error", 'meta "x" is not an object'),
            ("-", "layout", "error", "transactions {...} is not an array"),
        ])
        doc = base()
        doc["transactions"] = []
        self.assertEqual(rows(doc), [
            ("-", "layout", "error", "transactions is empty"),
            ("-", "version", "info", 'version "1.0", txBuilderVersion "1.18.0"'),
        ])
        doc = base()
        doc["transactions"] = [[], {"value": "0"}]
        self.assertEqual(rows(doc), [
            ("0", "layout", "error", "the transaction is not a JSON object"),
            ("1", "layout", "error", 'missing field "to"'),
            ("-", "version", "info", 'version "1.0", txBuilderVersion "1.18.0"'),
        ])
        self.assertEqual(check_file(doc).transactions, 2)

    def test_chain_id_and_created_at(self) -> None:
        doc = signed(base())
        doc["chainId"] = 1
        doc["createdAt"] = "1700000000000"
        del doc["meta"]["txBuilderVersion"]
        self.assertEqual(picked(doc, "chain-id", "created-at", "version"), [
            ("-", "chain-id", "warning", "chainId 1 is not a string of digits"),
            ("-", "created-at", "warning", 'createdAt "1700000000000" is not a number'),
            ("-", "version", "info", 'version "1.0", txBuilderVersion -'),
        ])
        for value in ("0x1", "", None):
            doc["chainId"] = value
            self.assertEqual(picked(doc, "chain-id")[0][3],
                             "chainId " + json.dumps(value) + " is not a string of digits")
        doc["createdAt"] = 1.5
        self.assertEqual(picked(doc, "created-at"), [])
        doc["createdAt"] = True
        self.assertEqual(picked(doc, "created-at")[0][3], "createdAt true is not a number")

    def test_address_branches(self) -> None:
        flipped = "0x" + TO_0[2].upper() + TO_0[3:]
        doc = base()
        doc["meta"]["createdFromSafeAddress"] = SAFE.lower()
        doc["meta"]["createdFromOwnerAddress"] = "0x123"
        doc["transactions"][0]["to"] = TO_0.lower()
        doc["transactions"][1]["to"] = "0x" + TO_1[2:].upper()
        doc["transactions"][2]["to"] = flipped
        self.assertEqual(picked(doc, "address", "address-lower", "address-upper",
                                "checksum-case", "owner-empty"), [
            ("meta", "address-lower", "warning", "meta.createdFromSafeAddress "
             + SAFE.lower() + " is all lower case; EIP-55 form is " + SAFE),
            ("meta", "address", "error",
             'meta.createdFromOwnerAddress "0x123" is not 0x and 40 hex digits'),
            ("0", "address-lower", "warning",
             "to " + TO_0.lower() + " is all lower case; EIP-55 form is " + TO_0),
            ("1", "address-upper", "warning", "to 0x" + TO_1[2:].upper()
             + " is all upper case; EIP-55 form is " + TO_1),
            ("2", "checksum-case", "error",
             "to " + flipped + " does not match EIP-55 form " + TO_0),
        ])
        doc = base()
        doc["meta"]["createdFromSafeAddress"] = ""
        doc["meta"]["createdFromOwnerAddress"] = None
        doc["transactions"][0]["to"] = ""
        doc["transactions"][1]["to"] = None
        doc["transactions"][2]["to"] = "0x52908400098527886E0F7030069857D2E4169EE7"
        self.assertEqual(picked(doc, "address", "address-lower", "address-upper",
                                "checksum-case", "owner-empty"), [
            ("0", "address", "error", 'to "" is not 0x and 40 hex digits'),
            ("1", "address", "error", "to null is not 0x and 40 hex digits"),
        ])
        doc["transactions"][0]["to"] = "0x" + "1" * 40
        doc["transactions"][1]["to"] = "0X" + TO_1[2:]
        doc["transactions"][2]["to"] = 5
        self.assertEqual(picked(doc, "address"), [
            ("1", "address", "error", 'to "0X' + TO_1[2:] + '" is not 0x and 40 hex digits'),
            ("2", "address", "error", "to 5 is not 0x and 40 hex digits"),
        ])
        doc = base()
        doc["meta"]["createdFromSafeAddress"] = 7
        doc["meta"]["createdFromOwnerAddress"] = "0x" + TO_2[2:].upper()
        self.assertEqual(picked(doc, "address", "address-upper", "owner-empty"), [
            ("meta", "address", "error",
             "meta.createdFromSafeAddress 7 is not 0x and 40 hex digits"),
            ("meta", "address-upper", "warning", "meta.createdFromOwnerAddress 0x"
             + TO_2[2:].upper() + " is all upper case; EIP-55 form is " + TO_2),
        ])
        del doc["meta"]["createdFromSafeAddress"]
        doc["meta"]["createdFromOwnerAddress"] = "0x" + TO_2[2:3].lower() + TO_2[3:]
        self.assertEqual(picked(doc, "address", "checksum-case"), [
            ("meta", "checksum-case", "error", "meta.createdFromOwnerAddress 0x"
             + TO_2[2:3].lower() + TO_2[3:] + " does not match EIP-55 form " + TO_2),
        ])

    def test_value_and_data(self) -> None:
        doc = base()
        txs = doc["transactions"]
        txs[0]["value"] = "0x10"
        txs[0]["data"] = "0x123"
        txs[1]["value"] = ""
        txs[2]["value"] = 5
        txs[2]["data"] = ""
        self.assertEqual(picked(doc, "value-format", "data-hex", "data-empty", "selector",
                                "selector-ok"), [
            ("0", "value-format", "warning", 'value "0x10" is not a decimal string'),
            ("0", "data-hex", "error", 'data "0x123" is not 0x and an even number of hex digits'),
            ("1", "value-format", "warning", 'value "" is not a decimal string'),
            ("1", "selector-ok", "info",
             "transfer(address,uint256) selector 0xa9059cbb matches data"),
            ("2", "value-format", "warning", "value 5 is not a decimal string"),
            ("2", "data-empty", "warning", "data is an empty string"),
        ])
        doc = base()
        del doc["transactions"][0]["value"]
        doc["transactions"][0]["data"] = 12
        doc["transactions"][1]["data"] = "0xa9059cbb0"
        self.assertEqual(picked(doc, "value-format", "data-hex", "data-empty", "selector",
                                "selector-ok"), [
            ("0", "value-format", "warning", "value is missing"),
            ("0", "data-hex", "error", "data 12 is not 0x and an even number of hex digits"),
            ("1", "data-hex", "error",
             'data "0xa9059cbb0" is not 0x and an even number of hex digits'),
        ])

    def test_method_and_inputs(self) -> None:
        doc = base()
        txs = doc["transactions"]
        txs[0]["contractMethod"] = "transfer(address,uint256)"
        txs[1]["contractInputsValues"] = {"to": TO_2, "value": "5"}
        txs[2]["contractInputsValues"] = None
        self.assertEqual(picked(doc, "method-shape", "inputs-keys", "inputs-missing"), [
            ("0", "method-shape", "warning", 'contractMethod "transfer(address,uint256)" is '
             "not an object with a string name and a list of inputs"),
            ("1", "inputs-keys", "warning", 'contractInputsValues keys ["to", "value"] '
             'differ from input names ["to", "amount"]'),
            ("2", "inputs-missing", "info", "contractInputsValues is missing or null"),
        ])
        bad_shapes = [{"inputs": []}, {"name": "f", "inputs": {}},
                      {"name": "f", "inputs": [{"name": "a"}]}, ["f"],
                      {"name": "f", "inputs": ["address"]},
                      {"name": "f", "inputs": [{"name": 1, "type": "address"}]}]
        for shape in bad_shapes:
            doc = base()
            doc["transactions"][2]["contractMethod"] = shape
            self.assertEqual([r[1] for r in picked(doc, "method-shape")], ["method-shape"])
        doc = base()
        del doc["transactions"][2]["contractInputsValues"]
        doc["transactions"][1]["contractInputsValues"] = ["x"]
        self.assertEqual(picked(doc, "inputs-keys", "inputs-missing"), [
            ("1", "inputs-keys", "warning", "contractInputsValues [...] is not an object"),
            ("2", "inputs-missing", "info", "contractInputsValues is missing or null"),
        ])

    def test_selector_branches(self) -> None:
        doc = base()
        txs = doc["transactions"]
        txs[1]["data"] = "0x12345678" + TRANSFER_DATA[10:]
        txs[2]["data"] = "0x"
        self.assertEqual(picked(doc, "selector", "selector-ok"), [
            ("1", "selector", "warning", "data starts 0x12345678 but "
             "transfer(address,uint256) has selector 0xa9059cbb"),
            ("2", "selector", "warning", "data starts 0x but pause() has selector 0x8456cb59"),
        ])
        tuple_input = {"name": "orders", "type": "tuple[]", "components": [
            {"name": "maker", "type": "address"}, {"name": "amount", "type": "uint"},
            {"name": "legs", "type": "tuple[2]", "components": [
                {"name": "id", "type": "int"}, {"name": "tag", "type": "bytes32"}]},
            {"name": "note", "type": "string"}, {"name": "blob", "type": "bytes"},
            {"name": "hook", "type": "function"}, {"name": "small", "type": "int8[3][]"}]}
        signature = ("fill((address,uint256,(int256,bytes32)[2],string,bytes,function,"
                     "int8[3][])[],bool[])")
        selector = keccak256(signature.encode("ascii"))[:4].hex()
        txs[2]["contractMethod"] = {"name": "fill", "inputs": [
            tuple_input, {"name": "flags", "type": "bool[]"}]}
        txs[2]["contractInputsValues"] = {"orders": "[]", "flags": "[]"}
        txs[2]["data"] = "0x" + selector.upper()
        self.assertEqual(picked(doc, "selector-ok")[-1], (
            "2", "selector-ok", "info",
            signature + " selector 0x" + selector + " matches data"))
        cases = [({"name": "fallback", "inputs": []}, ("fallback-method", 'contractMethod '
                  '"fallback" has no selector to test')),
                 ({"name": "receive", "inputs": []}, ("fallback-method", 'contractMethod '
                  '"receive" has no selector to test')),
                 ({"name": "bad name", "inputs": []}, ("selector-skipped", 'method name '
                  '"bad name" is not an identifier; selector not tested')),
                 ({"name": "f", "inputs": [{"name": "a", "type": "uint7"}]},
                  ("selector-skipped", 'input type "uint7" is not a known ABI type; '
                   "selector not tested")),
                 ({"name": "f", "inputs": [{"name": "a", "type": "tuple"}]},
                  ("selector-skipped", 'input type "tuple" is not a known ABI type; '
                   "selector not tested")),
                 ({"name": "f", "inputs": [{"name": "a", "type": "bytes33"}]},
                  ("selector-skipped", 'input type "bytes33" is not a known ABI type; '
                   "selector not tested"))]
        for method, (check_id, message) in cases:
            doc = base()
            doc["transactions"][2]["contractMethod"] = method
            doc["transactions"][2]["contractInputsValues"] = {
                item["name"]: "" for item in method["inputs"]}
            doc["transactions"][2]["data"] = "0xabcdef01"
            self.assertEqual(picked(doc, "fallback-method", "selector-skipped", "selector",
                                    "selector-ok")[-1], ("2", check_id, "info", message))
        doc = base()
        doc["transactions"][1]["data"] = "0x12"
        doc["transactions"][1]["contractMethod"] = {"name": "f", "inputs": []}
        doc["transactions"][1]["contractInputsValues"] = {}
        self.assertEqual(picked(doc, "selector")[0][3],
                         "data starts 0x12 but f() has selector 0x26121ff0")

    def test_safe_test_file(self) -> None:
        self.assertEqual(rows(SAFE_TEST_FILE), [
            ("-", "version", "info", 'version "1.0", txBuilderVersion "1.4.0"'),
            ("meta", "checksum-empty", "warning", "meta.checksum is empty"),
            ("1", "inputs-keys", "warning", 'contractInputsValues keys ["paramAddress", '
             '"paramBool"] differ from input names ["paramBool"]'),
        ])

    def test_order_of_findings(self) -> None:
        doc = base()
        doc["chainId"] = 1
        doc["meta"]["checksum"] = "0x00"
        doc["meta"]["createdFromSafeAddress"] = SAFE.lower()
        txs = doc["transactions"]
        txs[0].update({"to": TO_0.lower(), "value": "0x1", "data": "0x1",
                       "contractMethod": "f()"})
        txs[1].update({"contractInputsValues": None, "data": "0x00000000"})
        order = [(r[0], r[1]) for r in rows(doc)]
        self.assertEqual(order, [
            ("-", "chain-id"), ("-", "version"), ("meta", "checksum-mismatch"),
            ("meta", "address-lower"), ("meta", "owner-empty"),
            ("0", "address-lower"), ("0", "value-format"), ("0", "data-hex"),
            ("0", "method-shape"), ("1", "inputs-missing"), ("1", "selector"),
        ])


class CliTests(unittest.TestCase):
    def test_text_output_and_exit_codes(self) -> None:
        good = json.dumps(signed(base())).encode("utf-8")
        bad = base()
        bad["transactions"][0]["data"] = "0x1"
        code, out, err = run(["a.json"], {"a.json": good})
        self.assertEqual((code, err), (0, ""))
        lines = out.splitlines()
        self.assertEqual(lines[0], 'a.json - version info: version "1.0", '
                                   'txBuilderVersion "1.18.0"')
        self.assertEqual(lines[-2], "a.json result transactions=3 errors=0 warnings=0 infos=4")
        self.assertEqual(lines[-1], FOOTER)
        code, out, err = run(["a.json", "b.json"],
                             {"a.json": good, "b.json": json.dumps(bad).encode("utf-8")})
        self.assertEqual((code, err), (1, ""))
        self.assertIn('b.json 0 data-hex error: data "0x1" is not 0x and an even number '
                      "of hex digits", out.splitlines())
        self.assertIn("b.json result transactions=3 errors=1 warnings=1 infos=3",
                      out.splitlines())
        self.assertEqual(out.count(FOOTER), 1)

    def test_usage_errors(self) -> None:
        cases = [([], "give at least one FILE.json"),
                 (["--json"], "give at least one FILE.json"),
                 (["--json", "--json", "a.json"], "--json given twice"),
                 (["a.json", "-"], "unknown option -"),
                 (["--help"], "unknown option --help")]
        for argv, problem in cases:
            code, out, err = run(argv, {"a.json": b"{}"})
            self.assertEqual((code, out, err), (2, "", "error: " + problem + "\n" + USAGE + "\n"))

    def test_read_errors(self) -> None:
        good = json.dumps(signed(base())).encode("utf-8")
        code, out, err = run(["missing.json", "a.json", "c.json"],
                             {"a.json": good, "c.json": b"{\n  oops"})
        self.assertEqual(code, 2)
        self.assertEqual(err, "missing.json: input error: cannot read the file\n"
                              "c.json: input error: not valid JSON at line 2 column 3\n")
        self.assertIn("a.json result transactions=3 errors=0 warnings=0 infos=4",
                      out.splitlines())
        self.assertNotIn("missing.json", out)

    def test_json_output(self) -> None:
        bad = base()
        bad["chainId"] = 1
        code, out, err = run(["--json", "b.json", "x.json"],
                             {"b.json": json.dumps(bad).encode("utf-8"), "x.json": b"[NaN]"})
        self.assertEqual((code, err), (2, "x.json: input error: NaN is not valid JSON\n"))
        doc = json.loads(out)
        self.assertEqual(list(doc), ["files", "not_checked"])
        self.assertEqual(doc["not_checked"], FOOTER)
        first, second = doc["files"]
        self.assertEqual(list(first), ["file", "transactions", "findings", "errors",
                                       "warnings", "infos"])
        self.assertEqual((first["file"], first["transactions"], first["errors"],
                          first["warnings"], first["infos"]), ("b.json", 3, 0, 2, 3))
        self.assertEqual(first["findings"][0], {
            "location": "-", "check": "chain-id", "severity": "warning",
            "message": "chainId 1 is not a string of digits"})
        self.assertEqual(second, {"file": "x.json", "input_error": "NaN is not valid JSON"})
        code, out, err = run(["--json", "b.json"], {"b.json": json.dumps(bad).encode("utf-8")})
        self.assertEqual((code, err), (0, ""))


if __name__ == "__main__":
    unittest.main()
