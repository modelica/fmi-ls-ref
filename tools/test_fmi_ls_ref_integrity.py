#!/usr/bin/env python3
# Copyright(c) 2023-2025 Modelica Association Project "FMI". All rights reserved.
# Licensed under the 2-Clause BSD License, see LICENSE.txt.
"""Checks the examples of the specification and the behaviour the text promises.

Run:  python tools/test_fmi_ls_ref_integrity.py [--fmi-schema-dir DIR]
"""
import contextlib
import hashlib
import io
import os
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import fmi_ls_ref_integrity as tool  # noqa: E402

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXAMPLE = os.path.join(REPO, "docs", "examples", "signed-fmu")
REL = os.path.join("extra", "org.fmi-standard.fmi-ls-ref")
SCHEMA_ARGS = []


def run(*args):
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        code = tool.main(list(args))
    return code, out.getvalue()


def check(fmu, *extra):
    return run("check", os.path.join(fmu, REL, "fmi-ls-manifest.xml"), "--allow-untrusted", *SCHEMA_ARGS, *extra)


@contextlib.contextmanager
def copy_of_example():
    with tempfile.TemporaryDirectory() as tmp:
        fmu = os.path.join(tmp, "fmu")
        shutil.copytree(EXAMPLE, fmu)
        yield fmu


def edit(path, old, new):
    with open(path, "rb") as f:
        data = f.read()
    assert old in data, (path, old)
    with open(path, "wb") as f:
        f.write(data.replace(old, new, 1))


def test_examples_are_valid():
    code, out = check(EXAMPLE)
    assert code == 0 and "ERROR" not in out, out
    assert out.count("VALID-UNTRUSTED") == 3, out
    code, out = run("check", os.path.join(REPO, "docs", "examples", "fmi_ls_ref_manifest_example.xml"), *SCHEMA_ARGS)
    assert code == 0, out


def test_signature_needs_a_trust_anchor():
    code, out = run("check", os.path.join(EXAMPLE, REL, "fmi-ls-manifest.xml"), *SCHEMA_ARGS)
    assert code == 1 and out.count("no trust anchor") == 3, out


def test_strict_file_changed_is_an_error():
    with copy_of_example() as fmu:
        edit(os.path.join(fmu, "binaries", "x86_64-linux", "Example.so"), b"not executable", b"NOT executable")
        code, out = check(fmu)
        assert code == 1 and "ERROR  Core ../../binaries/: MISMATCH" in out, out
        assert out.count("INVALID") == 0, out  # the signatures themselves still verify


def test_lenient_file_changed_is_a_warning():
    with copy_of_example() as fmu:
        edit(os.path.join(fmu, REL, "baseline-params.ssv"), b'value="1.0"', b'value="1.5"')
        code, out = check(fmu)
        assert code == 0 and "WARN   Related baseline-params.ssv: MISMATCH" in out, out


def test_xml_canonicalization_ignores_formatting():
    with copy_of_example() as fmu:
        md = os.path.join(fmu, "modelDescription.xml")
        edit(md, b"\n", b"\r\n")
        edit(md, b'fmiVersion="3.0" modelName="Example"', b"modelName='Example'   fmiVersion='3.0'")
        code, out = check(fmu)
        assert code == 0 and "OK     Core ../../modelDescription.xml: OK" in out, out
        edit(md, b'start="1.0"', b'start="2.0"')
        code, out = check(fmu)
        assert code == 1 and "ERROR  Core ../../modelDescription.xml: MISMATCH" in out, out


def test_changing_a_signed_entry_breaks_only_its_signatures():
    with copy_of_example() as fmu:
        manifest = os.path.join(fmu, REL, "fmi-ls-manifest.xml")
        edit(os.path.join(fmu, REL, "baseline-params.ssv"), b'value="1.0"', b'value="1.5"')
        code, out = run("update", manifest)
        assert "WARNING: signature sig-parameters" in out, out
        code, out = check(fmu)
        assert code == 1, out
        assert "Related baseline-params.ssv: OK; not signed" in out, out  # no valid signature covers it any more
        assert "signature sig-developer: VALID-UNTRUSTED" in out, out
        assert "ERROR  signature sig-parameters: INVALID" in out, out
        # sig-release covers the Signature elements, which did not change
        assert "signature sig-release: VALID-UNTRUSTED" in out, out


def test_resigning_after_a_change():
    with copy_of_example() as fmu, tempfile.TemporaryDirectory() as keys:
        manifest = os.path.join(fmu, REL, "fmi-ls-manifest.xml")
        edit(os.path.join(fmu, REL, "baseline-params.ssv"), b'value="1.0"', b'value="1.5"')
        code, out = run("update", manifest, "--remove-stale-signatures")
        assert "removed stale signature sig-parameters" in out and "removed stale signature sig-release" in out, out
        prefix = os.path.join(keys, "new")
        run("dev-cert", prefix, "--name", "EXAMPLE ONLY - second parameter engineer")
        run("sign", manifest, "--key", prefix + ".key.pem", "--cert", prefix + ".cert.pem",
            "--signature-id", "sig-parameters-2", "--ids", "rel-base", "rel-high")
        code, out = check(fmu)
        assert code == 0 and out.count("VALID-UNTRUSTED") == 2, out
        assert "Related baseline-params.ssv: OK; signed by sig-parameters-2" in out, out
        code, out = run("check", manifest, "--trusted-cert", prefix + ".cert.pem", "--allow-untrusted", *SCHEMA_ARGS)
        assert "signature sig-parameters-2: VALID," in out, out


def test_adding_an_entry_keeps_earlier_signatures():
    with copy_of_example() as fmu:
        manifest = os.path.join(fmu, REL, "fmi-ls-manifest.xml")
        with open(os.path.join(fmu, REL, "notes.txt"), "w") as f:
            f.write("added later\n")
        edit(manifest, b"<Related type=\"text/plain\"",
             b"<Related id=\"rel-notes\" source=\"notes.txt\" role=\"document\"/>\n\t<Related type=\"text/plain\"")
        code, out = check(fmu)
        assert code == 0 and out.count("VALID-UNTRUSTED") == 3, out
        assert "Related notes.txt: NONE (no checksum); not signed" in out, out
        code, out = check(fmu, "--require-signatures")
        assert code == 1, out


def test_schema_and_rules_reject_bad_checksums():
    with copy_of_example() as fmu:
        manifest = os.path.join(fmu, REL, "fmi-ls-manifest.xml")
        edit(manifest, b'<Related type="text/plain"', b'<Related checksum="" type="text/plain"')
        code, out = check(fmu)
        assert code == 1 and "schema:" in out, out
    with copy_of_example() as fmu:
        manifest = os.path.join(fmu, REL, "fmi-ls-manifest.xml")
        edit(manifest, b'<Related type="text/plain"', b'<Related checksum="%s" type="text/plain"' % (b"ab" * 32))
        code, out = check(fmu)
        assert code == 1 and "REF-INT-001" in out, out


def test_tree_digest_known_answer():
    with tempfile.TemporaryDirectory() as tmp:
        os.makedirs(os.path.join(tmp, "sub", "empty"))
        os.makedirs(os.path.join(tmp, "void"))
        for name, data in (("b.txt", b"B"), ("a.txt", b"A"), (os.path.join("sub", "c.txt"), b"C")):
            with open(os.path.join(tmp, name), "wb") as f:
                f.write(data)
        h = lambda data: hashlib.sha256(data).digest()  # noqa: E731
        sub = h(b"file c.txt\x00" + h(b"C"))
        expected = h(b"file a.txt\x00" + h(b"A") + b"file b.txt\x00" + h(b"B") + b"dir sub\x00" + sub)
        assert tool.tree_digest(tmp, "SHA-256") == expected
        # leaving out the manifest: same digest as if a.txt were not there
        without_a = h(b"file b.txt\x00" + h(b"B") + b"dir sub\x00" + sub)
        assert tool.tree_digest(tmp, "SHA-256", os.path.realpath(os.path.join(tmp, "a.txt"))) == without_a
        os.rename(os.path.join(tmp, "b.txt"), os.path.join(tmp, "d.txt"))
        assert tool.tree_digest(tmp, "SHA-256") != expected


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--fmi-schema-dir":
        SCHEMA_ARGS = ["--fmi-schema-dir", sys.argv[2]]
    tests = [f for name, f in sorted(globals().items()) if name.startswith("test_")]
    for test in tests:
        test()
        print("passed", test.__name__)
    print("%d tests passed" % len(tests))
