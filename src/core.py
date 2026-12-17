"""Pure classification of why an API returned HTTP 403.

A 403 is a shape, not a diagnosis. The same status code is used for a
client-identifier version gate (client version below a server minimum),
an account-binding restriction, and a plain permission denial. This
module decides from probe evidence instead of guessing: retry with only
the version identifier bumped, and retry with another account, are the
two one-variable probes that separate the causes. No IO, no network.
"""

_VERSION_HINTS = ("version", "upgrade", "client")
_BINDING_HINTS = ("bind", "linked account", "link your account",
                  "account verification", "verify your account")
_PERMISSION_HINTS = ("permission", "scope", "forbidden role",
                     "insufficient rights", "access denied for role")


def parse_version(text):
    """Parse a dotted version into a tuple of ints; () if unparseable."""
    if not text:
        return ()
    text = str(text).strip()
    if text[:1] in ("v", "V"):
        text = text[1:]
    parts = []
    for chunk in text.split("."):
        digits = ""
        for ch in chunk:
            if ch.isdigit():
                digits += ch
            else:
                break
        if not digits:
            return ()
        parts.append(int(digits))
    return tuple(parts)


def version_below(version, minimum):
    """True if version < minimum, zero-padded; False if either unparseable."""
    v = parse_version(version)
    m = parse_version(minimum)
    if not v or not m:
        return False
    width = max(len(v), len(m))
    v = v + (0,) * (width - len(v))
    m = m + (0,) * (width - len(m))
    return v < m


def _result(verdict, confidence, reasons, next_probes=None):
    return {
        "verdict": verdict,
        "confidence": confidence,
        "reasons": reasons,
        "next_probes": next_probes or [],
    }


def classify_403(evidence):
    """Classify a 403 from probe evidence. See module docstring.

    evidence keys: status_code, error_message, client_version,
    min_version, retry_with_newer_version ("ok"/"still_403"/"not_tried"),
    retry_with_other_account (same values).
    """
    status = evidence.get("status_code")
    if status != 403:
        return _result("not_403", "high",
                       [f"status_code is {status!r}, not 403"])

    retry_newer = evidence.get("retry_with_newer_version", "not_tried")
    retry_other = evidence.get("retry_with_other_account", "not_tried")
    message = (evidence.get("error_message") or "").lower()

    if retry_newer == "ok":
        return _result(
            "version_gate", "high",
            ["same account passed after only the client version "
             "identifier was bumped"])
    if retry_other == "ok" and retry_newer == "still_403":
        return _result(
            "account_binding", "high",
            ["another account passed at the same client version while a "
             "newer version did not help this account"])
    if version_below(evidence.get("client_version"),
                     evidence.get("min_version")) and any(
                         hint in message for hint in _VERSION_HINTS):
        return _result(
            "version_gate", "medium",
            ["client version is below the stated minimum and the error "
             "message points at the client/version"])
    if any(hint in message for hint in _BINDING_HINTS):
        return _result(
            "account_binding", "medium",
            ["error message points at account binding/verification"])
    if any(hint in message for hint in _PERMISSION_HINTS):
        return _result(
            "permission_denied", "medium",
            ["error message points at permission/scope"])

    probes = []
    if retry_newer == "not_tried":
        probes.append("bump only the client version identifier and retry "
                      "the same account")
    if retry_other == "not_tried":
        probes.append("retry the same client version with another account")
    if not message:
        probes.append("record the exact error message")
    if not probes:
        probes.append("collect the exact error message and the server's "
                      "stated minimum client version")
    return _result("inconclusive", "low",
                   ["evidence does not separate version gate, binding, "
                    "and permission causes"], probes)


def summarize(result):
    return "verdict={} confidence={}".format(result["verdict"],
                                             result["confidence"])
