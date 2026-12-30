"""IPFIX cases, one module for each RFC; those of RFC 7011 are in four, by
section."""

from case import Case

from ipfix import (
    rfc5471,
    rfc5473,
    rfc5610,
    rfc6313,
    rfc7011_errors,
    rfc7011_format,
    rfc7011_templates,
    rfc7011_values,
    rfc7012,
    rfc7373,
)


def cases() -> list[Case]:
    return [
        *rfc7011_format.cases(),
        *rfc7011_values.cases(),
        *rfc7011_templates.cases(),
        *rfc7011_errors.cases(),
        *rfc7012.cases(),
        *rfc7373.cases(),
        *rfc6313.cases(),
        *rfc5610.cases(),
        *rfc5471.cases(),
        *rfc5473.cases(),
    ]
