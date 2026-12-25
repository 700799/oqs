"""Turns a scan report into a cryptographic bill of materials: CycloneDX 1.6 (ECMA-424), as JSON.

Every scanned target becomes a service. The protocols it accepts, the algorithms they use and the
certificates it sends become "cryptographic-asset" components. public/cbom.js writes the same document.
"""

import re
import uuid
from datetime import datetime, timezone

from . import __version__

ML_KEM = {"512": 1, "768": 3, "1024": 5}      # NIST security categories, FIPS 203 and 204
ML_DSA = {"44": 2, "65": 3, "87": 5}
HASHES = {"MD5": ("MD5", 0), "SHA": ("SHA-1", 0), "SHA256": ("SHA-256", 2), "SHA384": ("SHA-384", 4)}


def _unique(refs):
    return list(dict.fromkeys(refs))


class _Bom:
    def __init__(self):
        self.components, self.dependencies = {}, []

    def add(self, ref, name, properties, weak="", **extra):
        if ref not in self.components:
            component = {"type": "cryptographic-asset", "bom-ref": ref, "name": name}
            component.update(extra, cryptoProperties=properties)
            if weak:
                component["properties"] = [{"name": "qguard:weak", "value": weak}]
            self.components[ref] = component
        return ref

    def algorithm(self, primitive, name, level=None, parameter=None, weak=""):
        """`level` is the NIST category: 0 for none, None when NIST has not rated the algorithm."""
        properties = {"primitive": primitive}
        if parameter:
            properties["parameterSetIdentifier"] = parameter
        if level is not None:
            properties["nistQuantumSecurityLevel"] = level
        return self.add("algorithm/%s/%s" % (primitive, name), name,
                        {"assetType": "algorithm", "algorithmProperties": properties}, weak)

    def key_exchange(self, name, kind, weak=""):
        if kind == "classical":
            return self.algorithm("key-agree", name, 0, weak=weak)
        found = re.search(r"ml-?kem-?(512|768|1024)", name, re.I)
        size = found.group(1) if found else None
        return self.algorithm("kem" if kind == "pq" else "combiner", name, ML_KEM.get(size), size, weak)

    def signature(self, name, post_quantum, weak=""):
        found = re.search(r"ml-?dsa-?(44|65|87)", name, re.I)
        size = found.group(1) if found else None
        return self.algorithm("signature", name, ML_DSA.get(size) if post_quantum else 0, size, weak)

    def cipher(self, name, bits, weak=""):
        authenticated = re.search(r"gcm|ccm|poly1305", name, re.I)
        stream = re.search(r"rc4|arcfour|chacha", name, re.I)
        level = 0 if weak else 5 if bits >= 256 else 3 if bits >= 192 else 1 if bits >= 128 else 0
        return self.algorithm("ae" if authenticated else "stream-cipher" if stream else "block-cipher", name, level, weak=weak)

    def suite(self, cipher, version):
        refs = []
        if version != "TLS 1.3":
            refs.append(self.algorithm("pke" if cipher["kex"].startswith("RSA") else "key-agree", cipher["kex"], 0))
        refs.append(self.cipher(cipher["encryption"].replace("_", "-"), cipher["key_bits"], ", ".join(cipher["weak"])))
        found = re.search(r"_(MD5|SHA\d*)$", cipher["name"])
        if found and found.group(1) in HASHES:
            refs.append(self.algorithm("hash", *HASHES[found.group(1)]))
        return {"name": cipher["name"], "algorithms": refs, "identifiers": ["0x" + cipher["id"][2:4], "0x" + cipher["id"][4:6]]}

    def certificate(self, cert):
        name = cert["subject_cn"] or cert["subject"] or "certificate"
        kind = cert["key_type"] + ("-%d" % cert["key_bits"] if cert["key_type"] == "RSA" and cert["key_bits"] else "")
        key = {"type": "public-key", "algorithmRef": self.signature(kind, cert["key_post_quantum"])}
        if cert["key_bits"]:
            key["size"] = cert["key_bits"]
        key_ref = self.add("key/" + cert["sha256"], name + " public key",
                           {"assetType": "related-crypto-material", "relatedCryptoMaterialProperties": key})
        signed = self.signature(cert["signature_algorithm"], cert["signature_post_quantum"])
        ref = "certificate/" + cert["sha256"]
        if ref not in self.components:
            self.depends(ref, [signed, key_ref])
            self.depends(key_ref, [key["algorithmRef"]])
        return self.add(ref, name, {"assetType": "certificate", "certificateProperties": {
            "subjectName": cert["subject"], "issuerName": cert["issuer"],
            "notValidBefore": cert["not_before"], "notValidAfter": cert["not_after"],
            "signatureAlgorithmRef": signed, "subjectPublicKeyRef": key_ref, "certificateFormat": "X.509",
        }}, hashes=[{"alg": "SHA-256", "content": cert["sha256"]}])

    def protocol(self, target, name, kind, version, refs, **extra):
        refs = _unique(refs)
        properties = {"type": kind, "version": version}
        properties.update(extra)
        if refs:
            properties["cryptoRefArray"] = refs
        ref = self.add("protocol/%s/%s" % (target, name), name, {"assetType": "protocol", "protocolProperties": properties})
        used = [r for suite in extra.get("cipherSuites", []) for r in suite["algorithms"]]
        self.depends(ref, refs + used)
        return ref

    def depends(self, ref, on):
        self.dependencies.append({"ref": ref, "dependsOn": _unique(on)})


def _tls(bom, target, result):
    out = []
    tls13, tls12 = result.get("tls13") or {}, result.get("tls12") or {}
    for protocol in result["protocols"]:
        if not protocol["supported"]:
            continue
        name, refs, suites = protocol["id"], [], []
        if name == "TLS 1.3":
            refs = [bom.key_exchange(g["name"], g["kind"]) for g in tls13.get("groups", []) if g["supported"]]
            suites = tls13.get("ciphers", [])
        elif name == tls12.get("version"):
            refs = [bom.key_exchange(curve, "classical") for curve in tls12["curves"]]
            if tls12.get("kex_signature"):
                refs.append(bom.signature(tls12["kex_signature"], False))
            suites = tls12["ciphers"]
        extra = {"cipherSuites": [bom.suite(c, name) for c in suites]} if suites else {}
        out.append(bom.protocol(target, name, "tls", name.replace("TLS ", ""), refs, **extra))
    http3 = result.get("http3") or {}
    if http3.get("group"):
        out.append(bom.protocol(target, "HTTP/3", "other", "3", [bom.key_exchange(http3["group"], http3["kind"])]))
    chain = (result.get("certificate") or {}).get("chain") or []
    return out + [bom.certificate(c) for c in chain if not c.get("error")]


def _ssh(bom, target, ssh):
    refs = [bom.key_exchange(k["name"], k["kind"], k["weak"]) for k in ssh.get("kex", [])]
    refs += [bom.signature(k["name"], k["kind"] == "pq", k["weak"]) for k in ssh.get("host_keys", [])]
    refs += [bom.cipher(c["name"], c["key_bits"], c["weak"]) for c in ssh.get("ciphers", [])]
    refs += [bom.algorithm("mac", m["name"], 0 if m["weak"] else None, weak=m["weak"]) for m in ssh.get("macs", [])]
    return [bom.protocol(target, "SSH " + ssh["protocol_version"], "ssh", ssh["protocol_version"], refs)]


def _ike(bom, target, ike):
    chosen = ike.get("negotiated") or {}
    types = {}
    if chosen.get("encryption"):
        types["encr"] = [bom.cipher(chosen["encryption"], chosen.get("encryption_bits") or 0)]
    if ike.get("accepts_3des") and chosen.get("encryption") != "3DES":
        types.setdefault("encr", []).append(bom.cipher("3DES", 112, "3DES"))
    if chosen.get("prf"):
        types["prf"] = [bom.algorithm("kdf", chosen["prf"])]
    if chosen.get("integrity") and chosen["integrity"] != "built into AEAD":
        types["integ"] = [bom.algorithm("mac", chosen["integrity"])]
    exchanges = [bom.key_exchange(m["name"], "pq") for m in ike["mlkem"] if m["supported"]]
    exchanges += [bom.key_exchange(g["name"], "classical", "weak group" if g["weak"] else "") for g in ike["groups"] if g["supported"]]
    if exchanges:
        types["ke"] = exchanges
    extra = {"ikev2TransformTypes": types} if types else {}
    name = ike["ike_version"]
    return [bom.protocol(target, name, "ike", name.replace("IKEv", ""), [r for refs in types.values() for r in refs], **extra)]


def cbom(report, serial=None):
    """`report` is what `qguard --json` prints, or just {"results": [scan("example.com")]}.
    Targets that could not be scanned are left out."""
    bom, services = _Bom(), []
    for result in report["results"]:
        if result.get("status") != "ok":
            continue
        target, grade = result["target"], result["assessment"]
        if result.get("ssh"):
            refs = _ssh(bom, target, result["ssh"])
        elif result.get("ike"):
            refs = _ike(bom, target, result["ike"])
        else:
            refs = _tls(bom, target, result)
        scheme = "" if "://" in target else "https://" if result.get("http") else "tls://"
        ref = "service/" + target
        services.append({"bom-ref": ref, "name": target, "endpoints": [scheme + target], "properties": [
            {"name": "qguard:" + key, "value": str(value)} for key, value in (
                ("grade", grade["grade"]), ("verdict", grade["verdict"]), ("key-exchange", grade.get("default_group")),
                ("scanned-at", result.get("scanned_at"))) if value]})
        bom.depends(ref, refs)
    return {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json", "bomFormat": "CycloneDX", "specVersion": "1.6",
        "serialNumber": "urn:uuid:" + str(serial or uuid.uuid4()), "version": 1,
        "metadata": {"timestamp": report.get("generated_at") or datetime.now(timezone.utc).isoformat(timespec="seconds"),
                     "tools": {"components": [{"type": "application", "name": "qguard",
                                               "version": report.get("scanner_version") or __version__}]}},
        "components": list(bom.components.values()), "services": services, "dependencies": bom.dependencies,
    }
