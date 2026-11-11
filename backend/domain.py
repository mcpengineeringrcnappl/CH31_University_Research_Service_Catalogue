"""Chapter 31 domain computation; owned by this backend."""
import hashlib
import ipaddress
import json
import re
import statistics
import time
from collections import deque
from datetime import datetime, timezone
from urllib.parse import urlsplit
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from jsonschema import Draft202012Validator

def result(summary, facts, allowed=True, patch=None):
    return {'allowed': bool(allowed), 'summary': summary, 'facts': facts, 'proposed_patch': patch or {}}

def evaluate(record, parameters):
    data = record['data']
    complete = all((data.get(key) for key in ('service', 'owner', 'classification', 'schema_version'))) and data['lifecycle'] != 'retired'
    return result('Service metadata, owner attestation and lifecycle discoverability checked.', {'service': data['service'], 'owner': data['owner'], 'classification': data['classification'], 'lifecycle': data['lifecycle'], 'discoverable': complete, 'schema_version': data['schema_version']}, complete, {'attestation': 'reviewed'})
