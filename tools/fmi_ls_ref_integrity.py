#!/usr/bin/env python3
# Copyright(c) 2023-2025 Modelica Association Project "FMI". All rights reserved.
# Licensed under the 2-Clause BSD License, see LICENSE.txt.
"""Reference checker for the integrity information of an FMI-LS-REF manifest.

This tool is not normative. It exists to pin down the checksum, tree digest and
signature rules of the layered standard with running code, and to check the
examples of the specification.

Commands (see --help of each command):
  digest    print the digest of a file or directory
  update    recalculate the checksum attributes of a manifest
  sign      add an XAdES signature over selected entries of a manifest
  check     validate a manifest, compare checksums and verify signatures
  dev-cert  create a self-signed key and certificate for tests

Requires lxml; sign and check of signatures additionally require signxml.
"""
import argparse
import datetime
import hashlib
import os
import shutil
import sys
import tempfile
import unicodedata
import urllib.parse
import urllib.request

from lxml import etree

HASHES = {
    "SHA-256": hashlib.sha256, "SHA-384": hashlib.sha384, "SHA-512": hashlib.sha512,
    "SHA3-256": hashlib.sha3_256, "SHA3-384": hashlib.sha3_384, "SHA3-512": hashlib.sha3_512,
}
DS = "http://www.w3.org/2000/09/xmldsig#"
XADES = "http://uri.etsi.org/01903/v1.3.2#"
FMI_SCHEMA_URL = "https://raw.githubusercontent.com/modelica/fmi-standard/main/schema/"
FMI_SCHEMAS = ("fmi3LayeredStandardManifest.xsd", "fmi3Annotation.xsd")
HERE = os.path.dirname(os.path.abspath(__file__))
SCHEMA_DIR = os.path.join(os.path.dirname(HERE), "schema")


def parser():
    # Never resolve external entities or touch the network for the files we check.
    return etree.XMLParser(resolve_entities=False, no_network=True, load_dtd=False)


# --------------------------------------------------------------------------- digests

def file_digest(path, algorithm, canonicalization="none"):
    """Digest of one file: over its octets, or over its Canonical XML form."""
    h = HASHES[algorithm]()
    if canonicalization == "xml-c14n11":
        # For a complete document Canonical XML 1.0 and 1.1 give the same octets;
        # they only differ for document subsets.
        doc = etree.parse(path, parser())
        h.update(etree.tostring(doc, method="c14n", exclusive=False, with_comments=False))
    elif canonicalization == "none":
        with open(path, "rb") as f:
            for block in iter(lambda: f.read(1 << 20), b""):
                h.update(block)
    else:
        raise ValueError("unknown canonicalization %r" % canonicalization)
    return h.digest()


def tree_digest(directory, algorithm, exclude=None):
    """Tree digest of a directory, or None if it contains no file at all.

    digest(dir) = H( entry_1 || ... || entry_n ), entries sorted by the UTF-8
    octets of their names, entry = kind SP name NUL digest, kind = "file" | "dir".
    Directories without any file, and the manifest itself (exclude), are skipped.
    """
    entries = []
    for name in os.listdir(directory):
        path = os.path.join(directory, name)
        if os.path.islink(path):
            raise ValueError("symbolic link in tree: %s" % path)
        key = unicodedata.normalize("NFC", name).encode("utf-8")
        if os.path.isdir(path):
            d = tree_digest(path, algorithm, exclude)
            if d is not None:
                entries.append((key, b"dir", d))
        elif os.path.isfile(path):
            if exclude and os.path.realpath(path) == exclude:
                continue
            entries.append((key, b"file", file_digest(path, algorithm)))
        else:
            raise ValueError("unsupported file type in tree: %s" % path)
    if not entries:
        return None
    h = HASHES[algorithm]()
    for key, kind, d in sorted(entries):
        h.update(kind + b" " + key + b"\x00" + d)
    return h.digest()


def resource_digest(path, algorithm, canonicalization="none", exclude=None):
    if os.path.isdir(path):
        if canonicalization != "none":
            raise ValueError("canonicalization is not defined for directories")
        d = tree_digest(path, algorithm, exclude)
        return d if d is not None else HASHES[algorithm]().digest()
    return file_digest(path, algorithm, canonicalization)


# --------------------------------------------------------------------------- manifest

def entries(root):
    return [e for e in root if e.tag in ("Core", "Related")]


def resolve(manifest_path, source):
    """Local path of a source URI, or None for a URI that is not relative."""
    parts = urllib.parse.urlsplit(source)
    if parts.scheme or parts.netloc:
        return None
    rel = urllib.parse.unquote(parts.path)
    return os.path.normpath(os.path.join(os.path.dirname(os.path.abspath(manifest_path)), rel))


def is_strict(e):
    v = e.get("strict")
    if v is None:
        return e.tag == "Core"
    return v in ("true", "1")


def entry_status(manifest_path, e):
    """Returns (status, detail); status: OK, MISMATCH, MISSING, EXTERNAL, NONE, INVALID."""
    if e.get("checksum") is None:
        return "NONE", "no checksum"
    alg = e.get("checksumType")
    if alg not in HASHES:
        return "INVALID", "checksumType missing or unknown"
    source = e.get("source")
    path = resolve(manifest_path, source)
    if path is None:
        return "EXTERNAL", "not a relative URI, not checked"
    if not os.path.exists(path):
        return "MISSING", "resource not found"
    if os.path.isdir(path) != source.endswith("/"):
        return "INVALID", "a directory must be given with a trailing slash, a file without"
    try:
        actual = resource_digest(path, alg, e.get("checksumCanonicalization", "none"),
                                 os.path.realpath(manifest_path))
    except (ValueError, etree.XMLSyntaxError) as err:
        return "INVALID", str(err)
    if actual.hex() == e.get("checksum").lower():
        return "OK", ""
    return "MISMATCH", "resource differs from the recorded checksum"


def write(doc, path):
    doc.getroot().tail = "\n"
    doc.write(path, xml_declaration=True, encoding="UTF-8")


# --------------------------------------------------------------------------- schema

def fmi_schema_dir(given):
    if given:
        return given
    cache = os.path.join(tempfile.gettempdir(), "fmi-ls-ref-fmi-schemas")
    os.makedirs(cache, exist_ok=True)
    for name in FMI_SCHEMAS:
        target = os.path.join(cache, name)
        if not os.path.exists(target):
            with urllib.request.urlopen(FMI_SCHEMA_URL + name, timeout=30) as r, open(target, "wb") as f:
                f.write(r.read())
    return cache


def validate_structure(doc, fmi_dir):
    """XML Schema and Schematron validation; returns a list of messages."""
    from lxml import isoschematron
    messages = []
    with tempfile.TemporaryDirectory() as tmp:
        for name in FMI_SCHEMAS:
            shutil.copy(os.path.join(fmi_dir, name), tmp)
        for name in ("fmi3LayeredStandardReferenceManifest.xsd", "fmi3LayeredStandardIntegrity.xsd"):
            with open(os.path.join(SCHEMA_DIR, name), encoding="utf-8") as f:
                text = f.read().replace(FMI_SCHEMA_URL, "")
            with open(os.path.join(tmp, name), "w", encoding="utf-8") as f:
                f.write(text)
        schema = etree.XMLSchema(etree.parse(os.path.join(tmp, "fmi3LayeredStandardReferenceManifest.xsd")))
        if not schema.validate(doc):
            messages += ["schema: line %d: %s" % (e.line, e.message) for e in schema.error_log]
    sch = isoschematron.Schematron(etree.parse(os.path.join(SCHEMA_DIR, "fmi-ls-ref-integrity.sch")),
                                   store_report=True)
    if not sch.validate(doc):
        for failed in sch.validation_report.iter("{http://purl.oclc.org/dsdl/svrl}failed-assert"):
            messages.append("rule: " + " ".join("".join(failed.itertext()).split()))
    return messages


# --------------------------------------------------------------------------- signatures

def signature_info(sig_element):
    """Covered ids and the signed properties of an inline XML Signature."""
    ds_sig = sig_element.find("Content/{%s}Signature" % DS)
    info = {"ids": [], "refs": 0, "signer": None, "time": None, "roles": [], "cert": None}
    if ds_sig is None:
        return None, info
    targets = {e.get("id") for e in sig_element.getparent() if e.tag in ("Core", "Related", "Signature")}
    for ref in ds_sig.findall("{%s}SignedInfo/{%s}Reference" % (DS, DS)):
        info["refs"] += 1
        uri = ref.get("URI", "")
        if uri.startswith("#") and uri[1:] in targets:
            info["ids"].append(uri[1:])
    t = ds_sig.find(".//{%s}SigningTime" % XADES)
    info["time"] = t.text if t is not None else None
    info["roles"] = [r.text for r in ds_sig.iter("{%s}ClaimedRole" % XADES)]
    cert = ds_sig.find("{%s}KeyInfo/{%s}X509Data/{%s}X509Certificate" % (DS, DS, DS))
    if cert is not None and cert.text:
        from cryptography import x509
        import base64
        info["cert"] = x509.load_der_x509_certificate(base64.b64decode(cert.text))
        info["signer"] = info["cert"].subject.rfc4514_string()
    return ds_sig, info


def verify_signature(root, index, info, trusted_certs, ca_file, allow_untrusted):
    """Returns (state, detail); state: VALID, VALID-UNTRUSTED, INVALID."""
    from cryptography.hazmat.primitives import serialization
    from signxml.xades import XAdESVerifier, XAdESSignatureConfiguration
    config = XAdESSignatureConfiguration(expect_references=info["refs"],
                                         location="Signature[%d]/Content/" % index)
    attempts = [("VALID", {"x509_cert": c}) for c in trusted_certs]
    if ca_file:
        attempts.append(("VALID", {"ca_pem_file": ca_file}))
    if allow_untrusted and info["cert"] is not None:
        pem = info["cert"].public_bytes(serialization.Encoding.PEM).decode()
        attempts.append(("VALID-UNTRUSTED", {"x509_cert": pem}))
    if not attempts:
        return "INVALID", "no trust anchor given (use --trusted-cert, --ca-file or --allow-untrusted)"
    detail = ""
    for state, kwargs in attempts:
        try:
            XAdESVerifier().verify(root, expect_config=config, **kwargs)
            return state, ""
        except Exception as err:  # signxml and cryptography raise several types
            detail = "%s: %s" % (type(err).__name__, err)
    return "INVALID", detail


# --------------------------------------------------------------------------- commands

def cmd_digest(a):
    exclude = os.path.realpath(a.exclude) if a.exclude else None
    print(resource_digest(a.path, a.type, a.canonicalization, exclude).hex())
    return 0


def cmd_update(a):
    doc = etree.parse(a.manifest, parser())
    root = doc.getroot()
    changed = set()
    for e in entries(root):
        if e.get("checksumType") is None:
            if not a.type:
                continue
            e.set("checksumType", a.type)
        path = resolve(a.manifest, e.get("source"))
        if path is None or not os.path.exists(path):
            print("skipped %s (not found or not relative)" % e.get("source"))
            continue
        new = resource_digest(path, e.get("checksumType"), e.get("checksumCanonicalization", "none"),
                              os.path.realpath(a.manifest)).hex()
        if (e.get("checksum") or "").lower() != new:
            e.set("checksum", new)
            changed.add(e.get("id"))
            print("updated %s" % e.get("source"))
    # A signature over a changed entry, or over a removed signature, is stale.
    covers = {s: set(signature_info(s)[1]["ids"]) for s in root.findall("Signature")}
    while True:
        stale = [s for s in root.findall("Signature") if changed & covers[s]]
        for s in stale:
            if a.remove_stale_signatures:
                changed.add(s.get("id"))
                root.remove(s)
                print("removed stale signature %s" % s.get("id"))
            else:
                print("WARNING: signature %s covers a changed entry and is now invalid" % s.get("id"))
        if not stale or not a.remove_stale_signatures:
            break
    write(doc, a.manifest)
    return 0


def cmd_sign(a):
    from signxml import methods, CanonicalizationMethod, DigestAlgorithm, SignatureMethod
    from signxml.xades import XAdESSigner
    doc = etree.parse(a.manifest, parser())
    root = doc.getroot()
    by_id = {e.get("id"): e for e in root if e.get("id")}
    ids = a.ids or [e.get("id") for e in entries(root) if e.get("id") and e.get("checksum")]
    for i in ids:
        if i not in by_id:
            sys.exit("no element with id %r" % i)
        if by_id[i].tag in ("Core", "Related") and not by_id[i].get("checksum"):
            sys.exit("element %r has no checksum, signing it would not cover its resource" % i)
    if a.signature_id in by_id:
        sys.exit("id %r is already in use" % a.signature_id)
    with open(a.key, "rb") as f:
        key = f.read()
    with open(a.cert) as f:
        cert = f.read()
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.serialization import load_pem_private_key
    is_ec = isinstance(load_pem_private_key(key, None), ec.EllipticCurvePrivateKey)
    signer = XAdESSigner(method=methods.detached,
                         signature_algorithm=SignatureMethod.ECDSA_SHA256 if is_ec else SignatureMethod.RSA_SHA256,
                         digest_algorithm=DigestAlgorithm[a.digest.replace("SHA3-", "SHA3_").replace("-", "")],
                         c14n_algorithm=CanonicalizationMethod.EXCLUSIVE_XML_CANONICALIZATION_1_0,
                         claimed_roles=[a.claimed_role] if a.claimed_role else None)
    ds_sig = signer.sign(root, key=key, cert=cert, reference_uri=["#" + i for i in ids])
    last = root[-1]
    indent = "\n" + (a.indent or "\t")
    sig = etree.SubElement(root, "Signature", id=a.signature_id, role=a.role, type="application/xml")
    if a.description:
        sig.set("description", a.description)
    etree.SubElement(sig, "Content").append(ds_sig)
    last.tail, sig.tail = indent, "\n"
    write(doc, a.manifest)
    print("added signature %s over %s" % (a.signature_id, ", ".join(ids)))
    return 0


def cmd_check(a):
    doc = etree.parse(a.manifest, parser())
    root = doc.getroot()
    errors = warnings = 0
    if not a.no_schema:
        for m in validate_structure(doc, fmi_schema_dir(a.fmi_schema_dir)):
            print("ERROR  " + m)
            errors += 1
    trusted = []
    for path in a.trusted_cert or []:
        with open(path) as f:
            trusted.append(f.read())
    covered = {}
    sig_states = {}
    for index, s in enumerate(root.findall("Signature"), start=1):
        ds_sig, info = signature_info(s)
        name = s.get("id") or "#%d" % index
        if ds_sig is None:
            print("INFO   signature %s: not an inline XML Signature (%s), not verified" % (name, s.get("type")))
            continue
        state, detail = verify_signature(root, index, info, trusted, a.ca_file, a.allow_untrusted)
        sig_states[s.get("id")] = state
        line = "signature %s: %s, signer '%s', time %s, role %s/%s, covers %s" % (
            name, state, info["signer"], info["time"], s.get("role"),
            ",".join(info["roles"]) or "-", ",".join(info["ids"]))
        if state == "INVALID":
            print("ERROR  %s (%s)" % (line, detail))
            errors += 1
        else:
            print("%s %s" % ("WARN  " if state == "VALID-UNTRUSTED" else "OK    ", line))
            warnings += state == "VALID-UNTRUSTED"
            for i in info["ids"]:
                covered.setdefault(i, []).append(name)
    for e in entries(root):
        status, detail = entry_status(a.manifest, e)
        signed = covered.get(e.get("id"), [])
        text = "%s %s: %s%s; %s" % (e.tag, e.get("source"), status, " (%s)" % detail if detail else "",
                                    "signed by " + ",".join(signed) if signed else "not signed")
        if status == "INVALID" or (status in ("MISMATCH", "MISSING") and is_strict(e)):
            print("ERROR  " + text)
            errors += 1
        elif status in ("MISMATCH", "MISSING"):
            print("WARN   " + text + " [not strict]")
            warnings += 1
        elif (a.require_checksums and status == "NONE") or (a.require_signatures and not signed):
            print("ERROR  " + text)
            errors += 1
        else:
            print("OK     " + text)
    print("%d error(s), %d warning(s)" % (errors, warnings))
    return 1 if errors else 0


def cmd_dev_cert(a):
    from cryptography import x509
    from cryptography.x509.oid import NameOID
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, a.name)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - datetime.timedelta(days=1))
            .not_valid_after(now + datetime.timedelta(days=a.days))
            .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
            .sign(key, hashes.SHA256()))
    with open(a.out + ".key.pem", "wb") as f:
        f.write(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                  serialization.NoEncryption()))
    with open(a.out + ".cert.pem", "wb") as f:
        f.write(cert.public_bytes(serialization.Encoding.PEM))
    print("wrote %s.key.pem and %s.cert.pem (self-signed, for tests only)" % (a.out, a.out))
    return 0


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="command", required=True)

    d = sub.add_parser("digest", help="print the digest of a file or directory")
    d.add_argument("path")
    d.add_argument("--type", default="SHA-256", choices=sorted(HASHES))
    d.add_argument("--canonicalization", default="none", choices=["none", "xml-c14n11"])
    d.add_argument("--exclude", help="manifest file to leave out of a tree digest")
    d.set_defaults(func=cmd_digest)

    u = sub.add_parser("update", help="recalculate the checksum attributes of a manifest")
    u.add_argument("manifest")
    u.add_argument("--type", choices=sorted(HASHES),
                   help="also add checksums of this type to entries that have none")
    u.add_argument("--remove-stale-signatures", action="store_true",
                   help="remove signatures that cover a changed entry")
    u.set_defaults(func=cmd_update)

    s = sub.add_parser("sign", help="add an XAdES signature over selected entries")
    s.add_argument("manifest")
    s.add_argument("--key", required=True, help="private key, PEM")
    s.add_argument("--cert", required=True, help="certificate (chain), PEM")
    s.add_argument("--signature-id", required=True)
    s.add_argument("--ids", nargs="+", help="ids to cover (default: every entry with id and checksum)")
    s.add_argument("--role", default="authenticity", choices=["authenticity", "suitability"])
    s.add_argument("--claimed-role", help="role of the signer, recorded in the signed XAdES properties")
    s.add_argument("--description")
    s.add_argument("--digest", default="SHA-256", choices=sorted(HASHES))
    s.add_argument("--indent", help="indentation in front of the new element (default: one tab)")
    s.set_defaults(func=cmd_sign)

    c = sub.add_parser("check", help="validate a manifest, compare checksums, verify signatures")
    c.add_argument("manifest")
    c.add_argument("--trusted-cert", action="append", help="trusted signer certificate, PEM (repeatable)")
    c.add_argument("--ca-file", help="trusted CA certificates, PEM")
    c.add_argument("--allow-untrusted", action="store_true",
                   help="accept the certificate embedded in a signature; proves integrity, not identity")
    c.add_argument("--require-checksums", action="store_true", help="profile: every entry needs a checksum")
    c.add_argument("--require-signatures", action="store_true", help="profile: every entry must be signed")
    c.add_argument("--fmi-schema-dir", help="directory with the FMI schemas (default: download once)")
    c.add_argument("--no-schema", action="store_true", help="skip XML Schema and Schematron validation")
    c.set_defaults(func=cmd_check)

    k = sub.add_parser("dev-cert", help="create a self-signed key and certificate for tests")
    k.add_argument("out", help="output path prefix")
    k.add_argument("--name", default="EXAMPLE ONLY - development certificate")
    k.add_argument("--days", type=int, default=3650)
    k.set_defaults(func=cmd_dev_cert)

    a = p.parse_args(argv)
    return a.func(a)


if __name__ == "__main__":
    sys.exit(main())
