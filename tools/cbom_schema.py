"""Checks CycloneDX files against the official 1.6 schema (https://github.com/CycloneDX/specification, Apache-2.0).

    pip install jsonschema
    qguard --cbom inventory.cdx.json example.com
    python3 tools/cbom_schema.py inventory.cdx.json        # also accepts a file with a JSON list of documents

The schema files are downloaded from one pinned commit and checked by hash. Beyond the schema, every
reference inside a document must point at something in that document.
"""

import hashlib
import json
import sys
import urllib.request

from jsonschema import Draft7Validator
from referencing import Registry, Resource
from referencing.jsonschema import DRAFT7

COMMIT = "52dc6af1178c975df9b4e880ed34fee682daa7de"
FILES = {
    "bom-1.6.schema.json": "18f57f7482593bad9f21b4feed09084640cbeff419d62ad5090c5ceccca5b37d",
    "spdx.schema.json": "4b345e2329f209f34e960ae2a8e7cb46a166907e6a45e94978565925dc47b359",
    "jsf-0.82.schema.json": "8bae002c25e723db7ee1f26afde680ae1a2b1a8f6b4b4b0fd65dc3becb090aae",
}


def schema():
    registry, documents = Registry(), {}
    for name, expected in FILES.items():
        url = "https://raw.githubusercontent.com/CycloneDX/specification/%s/schema/%s" % (COMMIT, name)
        with urllib.request.urlopen(url, timeout=60) as resp:
            data = resp.read()
        if hashlib.sha256(data).hexdigest() != expected:
            sys.exit("%s is not the pinned version" % name)
        documents[name] = json.loads(data)
        registry = registry.with_resource("http://cyclonedx.org/schema/" + name, Resource(documents[name], DRAFT7))
    return Draft7Validator(documents["bom-1.6.schema.json"], registry=registry)


def references(node):
    """Every bom-ref a document mentions outside the place that defines it."""
    if isinstance(node, dict):
        for key, value in node.items():
            if key in ("signatureAlgorithmRef", "subjectPublicKeyRef", "algorithmRef", "ref"):
                yield value
            elif key in ("cryptoRefArray", "algorithms", "dependsOn", "encr", "prf", "integ", "ke"):
                yield from value
            else:
                yield from references(value)
    elif isinstance(node, list):
        for value in node:
            yield from references(value)


def problems(validator, document):
    for error in validator.iter_errors(document):
        yield "%s: %s" % ("/".join(map(str, error.absolute_path)), error.message[:200])
    defined = [x["bom-ref"] for x in document["components"] + document["services"]]
    if len(defined) != len(set(defined)):
        yield "a bom-ref is defined twice"
    listed = [d["ref"] for d in document["dependencies"]]
    if len(listed) != len(set(listed)):
        yield "the dependencies of something are listed twice"
    for missing in sorted(set(references(document)) - set(defined)):
        yield "reference to %s, which is not in the document" % missing


def main(paths):
    validator, count, bad = schema(), 0, 0
    for path in paths:
        with open(path, encoding="utf-8") as handle:
            data = json.load(handle)
        for number, document in enumerate(data if isinstance(data, list) else [data]):
            count += 1
            found = list(problems(validator, document))
            bad += bool(found)
            for problem in found[:3] if bad <= 5 else []:
                print("%s #%d %s" % (path, number, problem))
    print("CycloneDX 1.6: %d documents, %d not valid" % (count, bad))
    return 1 if bad or not count else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
