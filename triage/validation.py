"""Strict, reusable validation at untrusted JSON boundaries."""
import json
import math


def json_document(content):
    def constant(value):
        raise ValueError('JSON must not contain NaN or infinity: ' + value)

    def finite_float(value):
        number = float(value)
        if not math.isfinite(number):
            raise ValueError('JSON numbers must be finite')
        return number

    try:
        return json.loads(content, parse_constant=constant, parse_float=finite_float)
    except RecursionError as error:
        raise ValueError('JSON nesting is too deep') from error


def object_fields(document, required=()):
    if not isinstance(document, dict):
        raise ValueError('Expected a JSON object')
    missing = [key for key in required if key not in document]
    if missing:
        raise ValueError('Missing required field: ' + ', '.join(missing))
    return document
