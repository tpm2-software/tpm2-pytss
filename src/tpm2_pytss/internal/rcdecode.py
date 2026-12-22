# SPDX-License-Identifier: BSD-2
"""Pure Python TSS2 return-code decoding."""

from dataclasses import dataclass
from typing import Callable

from ..constants import TPM2_RC, TSS2_RC


_TPM_FMT0_ERROR_MESSAGES = {
    TPM2_RC.INITIALIZE: "TPM not initialized by TPM2_Startup or already initialized",
    TPM2_RC.FAILURE: "commands not being accepted because of a TPM failure",
    TPM2_RC.SEQUENCE: "improper use of a sequence handle",
    TPM2_RC.PRIVATE: "not currently used",
    TPM2_RC.HMAC: "not currently used",
    TPM2_RC.DISABLED: "the command is disabled",
    TPM2_RC.EXCLUSIVE: "command failed because audit sequence required exclusivity",
    TPM2_RC.AUTH_TYPE: "authorization handle is not correct for command",
    TPM2_RC.AUTH_MISSING: "command requires an authorization session for handle and it is not present",
    TPM2_RC.POLICY: "policy failure in math operation or an invalid authPolicy value",
    TPM2_RC.PCR: "PCR check fail",
    TPM2_RC.PCR_CHANGED: "PCR have changed since checked",
    TPM2_RC.UPGRADE: "For all commands, other than TPM2_FieldUpgradeData, this code indicates "
    "that the TPM is in field upgrade mode. For TPM2_FieldUpgradeData, this code indicates that "
    "the TPM is not in field upgrade mode",
    TPM2_RC.TOO_MANY_CONTEXTS: "context ID counter is at maximum",
    TPM2_RC.AUTH_UNAVAILABLE: "authValue or authPolicy is not available for selected entity",
    TPM2_RC.REBOOT: "a _TPM_Init and StartupCLEAR is required before the TPM can resume operation",
    TPM2_RC.UNBALANCED: "the protection algorithms hash and symmetric are not reasonably balanced. "
    "The digest size of the hash must be larger than the key size of the symmetric algorithm.",
    TPM2_RC.COMMAND_SIZE: "command commandSize value is inconsistent with contents of the command "
    "buffer. Either the size is not the same as the octets loaded by the hardware interface "
    "layer or the value is not large enough to hold a command header",
    TPM2_RC.COMMAND_CODE: "command code not supported",
    TPM2_RC.AUTHSIZE: "the value of authorizationSize is out of range or the number of octets in "
    "the Authorization Area is greater than required",
    TPM2_RC.AUTH_CONTEXT: "use of an authorization session with a context command or another command "
    "that cannot have an authorization session",
    TPM2_RC.NV_RANGE: "NV offset+size is out of range",
    TPM2_RC.NV_SIZE: "Requested allocation size is larger than allowed",
    TPM2_RC.NV_LOCKED: "NV access locked",
    TPM2_RC.NV_AUTHORIZATION: "NV access authorization fails in command actions",
    TPM2_RC.NV_UNINITIALIZED: "an NV Index is used before being initialized or the state saved by "
    "TPM2_ShutdownSTATE could not be restored",
    TPM2_RC.NV_SPACE: "insufficient space for NV allocation",
    TPM2_RC.NV_DEFINED: "NV Index or persistent object already defined",
    TPM2_RC.BAD_CONTEXT: "context in TPM2_ContextLoad is not valid",
    TPM2_RC.CPHASH: "cpHash value already set or not correct for use",
    TPM2_RC.PARENT: "handle for parent is not a valid parent",
    TPM2_RC.NEEDS_TEST: "some function needs testing",
    TPM2_RC.NO_RESULT: "returned when an internal function cannot process a request due to an "
    "unspecified problem. This code is usually related to invalid parameters that are not "
    "properly filtered by the input unmarshaling code",
    TPM2_RC.SENSITIVE: "the sensitive area did not unmarshal correctly after decryption",
}

_TPM_FMT0_WARNING_MESSAGES = {
    TPM2_RC.CONTEXT_GAP: "gap for context ID is too large",
    TPM2_RC.OBJECT_MEMORY: "out of memory for object contexts",
    TPM2_RC.SESSION_MEMORY: "out of memory for session contexts",
    TPM2_RC.MEMORY: "out of shared objectsession memory or need space for internal operations",
    TPM2_RC.SESSION_HANDLES: "out of session handles",
    TPM2_RC.OBJECT_HANDLES: "out of object handles",
    TPM2_RC.LOCALITY: "bad locality",
    TPM2_RC.YIELDED: "the TPM has suspended operation on the command forward progress was made "
    "and the command may be retried",
    TPM2_RC.CANCELED: "the command was canceled",
    TPM2_RC.TESTING: "TPM is performing selftests",
    TPM2_RC.REFERENCE_H0: "the 1st handle in the handle area references a transient object or session "
    "that is not loaded",
    TPM2_RC.REFERENCE_H1: "the 2nd handle in the handle area references a transient object or session "
    "that is not loaded",
    TPM2_RC.REFERENCE_H2: "the 3rd handle in the handle area references a transient object or session "
    "that is not loaded",
    TPM2_RC.REFERENCE_H3: "the 4th handle in the handle area references a transient object or session "
    "that is not loaded",
    TPM2_RC.REFERENCE_H4: "the 5th handle in the handle area references a transient object or session "
    "that is not loaded",
    TPM2_RC.REFERENCE_H5: "the 6th handle in the handle area references a transient object or session "
    "that is not loaded",
    TPM2_RC.REFERENCE_H6: "the 7th handle in the handle area references a transient object or session "
    "that is not loaded",
    TPM2_RC.REFERENCE_S0: "the 1st authorization session handle references a session that is not loaded",
    TPM2_RC.REFERENCE_S1: "the 2nd authorization session handle references a session that is not loaded",
    TPM2_RC.REFERENCE_S2: "the 3rd authorization session handle references a session that is not loaded",
    TPM2_RC.REFERENCE_S3: "the 4th authorization session handle references a session that is not loaded",
    TPM2_RC.REFERENCE_S4: "the 5th session handle references a session that is not loaded",
    TPM2_RC.REFERENCE_S5: "the 6th session handle references a session that is not loaded",
    TPM2_RC.REFERENCE_S6: "the 7th authorization session handle references a session that is not loaded",
    TPM2_RC.NV_RATE: "the TPM is rate limiting accesses to prevent wearout of NV",
    TPM2_RC.LOCKOUT: "authorizations for objects subject to DA protection are not allowed at this "
    "time because the TPM is in DA lockout mode",
    TPM2_RC.RETRY: "the TPM was not able to start the command",
    TPM2_RC.NV_UNAVAILABLE: "the command may require writing of NV and NV is not current accessible",
}

_TPM_FMT1_MESSAGES = {
    TPM2_RC.ASYMMETRIC: "asymmetric algorithm not supported or not correct",
    TPM2_RC.ATTRIBUTES: "inconsistent attributes",
    TPM2_RC.HASH: "hash algorithm not supported or not appropriate",
    TPM2_RC.VALUE: "value is out of range or is not correct for the context",
    TPM2_RC.HIERARCHY: "hierarchy is not enabled or is not correct for the use",
    TPM2_RC.KEY_SIZE: "key size is not supported",
    TPM2_RC.MGF: "mask generation function not supported",
    TPM2_RC.MODE: "mode of operation not supported",
    TPM2_RC.TYPE: "the type of the value is not appropriate for the use",
    TPM2_RC.HANDLE: "the handle is not correct for the use",
    TPM2_RC.KDF: "unsupported key derivation function or function not appropriate for use",
    TPM2_RC.RANGE: "value was out of allowed range",
    TPM2_RC.AUTH_FAIL: "the authorization HMAC check failed and DA counter incremented",
    TPM2_RC.NONCE: "invalid nonce size or nonce value mismatch",
    TPM2_RC.PP: "authorization requires assertion of PP",
    TPM2_RC.SCHEME: "unsupported or incompatible scheme",
    TPM2_RC.SIZE: "structure is the wrong size",
    TPM2_RC.SYMMETRIC: "unsupported symmetric algorithm or key size or not appropriate for instance",
    TPM2_RC.TAG: "incorrect structure tag",
    TPM2_RC.SELECTOR: "union selector is incorrect",
    TPM2_RC.INSUFFICIENT: "the TPM was unable to unmarshal a value because there were not enough octets in the input "
    "buffer",
    TPM2_RC.SIGNATURE: "the signature is not valid",
    TPM2_RC.KEY: "key fields are not compatible with the selected use",
    TPM2_RC.POLICY_FAIL: "a policy check failed",
    TPM2_RC.INTEGRITY: "integrity check failed",
    TPM2_RC.TICKET: "invalid ticket",
    TPM2_RC.RESERVED_BITS: "reserved bits not set to zero as required",
    TPM2_RC.BAD_AUTH: "authorization failure without DA implications",
    TPM2_RC.EXPIRED: "the policy has expired",
    TPM2_RC.POLICY_CC: "the commandCode in the policy is not the commandCode of the command or the command code in a "
    "policy command references a command that is not implemented",
    TPM2_RC.BINDING: "public and sensitive portions of an object are not cryptographically bound",
    TPM2_RC.CURVE: "curve not supported",
    TPM2_RC.ECC_POINT: "point is not on the required curve",
    TPM2_RC.FW_LIMITED: "the command requires the firmware secret but the firmware secret is unavailable",
    TPM2_RC.SVN_LIMITED: "the command requires the firmware SVN secret but the firmware SVN secret is unavailable",
}

_TSS_MESSAGES = {
    TSS2_RC.BASE_RC_GENERAL_FAILURE: "Catch all for all errors not otherwise specified",
    TSS2_RC.BASE_RC_NOT_IMPLEMENTED: "If called functionality isn't implemented",
    TSS2_RC.BASE_RC_BAD_CONTEXT: "A context structure is bad",
    TSS2_RC.BASE_RC_ABI_MISMATCH: "Passed in ABI version doesn't match called module's ABI version",
    TSS2_RC.BASE_RC_BAD_REFERENCE: "A pointer is NULL that isn't allowed to be NULL.",
    TSS2_RC.BASE_RC_INSUFFICIENT_BUFFER: "A buffer isn't large enough",
    TSS2_RC.BASE_RC_BAD_SEQUENCE: "Function called in the wrong order",
    TSS2_RC.BASE_RC_NO_CONNECTION: "Fails to connect to next lower layer",
    TSS2_RC.BASE_RC_TRY_AGAIN: "Operation timed out; function must be called again to be completed",
    TSS2_RC.BASE_RC_IO_ERROR: "IO failure",
    TSS2_RC.BASE_RC_BAD_VALUE: "A parameter has a bad value",
    TSS2_RC.BASE_RC_NOT_PERMITTED: "Operation not permitted.",
    TSS2_RC.BASE_RC_INVALID_SESSIONS: "Session structures were sent, but command doesn't use them or doesn't use the specified "
    "number of them",
    TSS2_RC.BASE_RC_NO_DECRYPT_PARAM: "If function called that uses decrypt parameter, but command doesn't support decrypt "
    "parameter.",
    TSS2_RC.BASE_RC_NO_ENCRYPT_PARAM: "If function called that uses encrypt parameter, but command doesn't support decrypt "
    "parameter.",
    TSS2_RC.BASE_RC_BAD_SIZE: "If size of a parameter is incorrect",
    TSS2_RC.BASE_RC_MALFORMED_RESPONSE: "Response is malformed",
    TSS2_RC.BASE_RC_INSUFFICIENT_CONTEXT: "Context not large enough",
    TSS2_RC.BASE_RC_INSUFFICIENT_RESPONSE: "Response is not long enough",
    TSS2_RC.BASE_RC_INCOMPATIBLE_TCTI: "Unknown or unusable TCTI version",
    TSS2_RC.BASE_RC_NOT_SUPPORTED: "Functionality not supported",
    TSS2_RC.BASE_RC_BAD_TCTI_STRUCTURE: "TCTI context is bad",
    TSS2_RC.BASE_RC_MEMORY: "Failed to allocate memory",
    TSS2_RC.BASE_RC_BAD_TR: "The ESYS_TR resource object is bad",
    TSS2_RC.BASE_RC_MULTIPLE_DECRYPT_SESSIONS: "Multiple sessions were marked with attribute decrypt",
    TSS2_RC.BASE_RC_MULTIPLE_ENCRYPT_SESSIONS: "Multiple sessions were marked with attribute encrypt",
    TSS2_RC.BASE_RC_RSP_AUTH_FAILED: "Authorizing the TPM response failed",
    TSS2_RC.BASE_RC_NO_CONFIG: "No config is available",
    TSS2_RC.BASE_RC_BAD_PATH: "The provided path is bad",
    TSS2_RC.BASE_RC_NOT_DELETABLE: "The object is not deletable",
    TSS2_RC.BASE_RC_PATH_ALREADY_EXISTS: "The provided path already exists",
    TSS2_RC.BASE_RC_KEY_NOT_FOUND: "The key was not found",
    TSS2_RC.BASE_RC_SIGNATURE_VERIFICATION_FAILED: "Signature verification failed",
    TSS2_RC.BASE_RC_HASH_MISMATCH: "Hashes mismatch",
    TSS2_RC.BASE_RC_KEY_NOT_DUPLICABLE: "Key is not duplicatable",
    TSS2_RC.BASE_RC_PATH_NOT_FOUND: "The path was not found",
    TSS2_RC.BASE_RC_NO_CERT: "No certificate",
    TSS2_RC.BASE_RC_NO_PCR: "No PCR",
    TSS2_RC.BASE_RC_PCR_NOT_RESETTABLE: "PCR not resettable",
    TSS2_RC.BASE_RC_BAD_TEMPLATE: "The template is bad",
    TSS2_RC.BASE_RC_AUTHORIZATION_FAILED: "Authorization failed",
    TSS2_RC.BASE_RC_AUTHORIZATION_UNKNOWN: "Authorization is unknown",
    TSS2_RC.BASE_RC_NV_NOT_READABLE: "NV is not readable",
    TSS2_RC.BASE_RC_NV_TOO_SMALL: "NV is too small",
    TSS2_RC.BASE_RC_NV_NOT_WRITEABLE: "NV is not writable",
    TSS2_RC.BASE_RC_POLICY_UNKNOWN: "The policy is unknown",
    TSS2_RC.BASE_RC_NV_WRONG_TYPE: "The NV type is wrong",
    TSS2_RC.BASE_RC_NAME_ALREADY_EXISTS: "The name already exists",
    TSS2_RC.BASE_RC_NO_TPM: "No TPM available",
    TSS2_RC.BASE_RC_BAD_KEY: "The key is bad",
    TSS2_RC.BASE_RC_NO_HANDLE: "No handle provided",
    TSS2_RC.BASE_RC_NOT_PROVISIONED: "Provisioning was not executed.",
    TSS2_RC.BASE_RC_ALREADY_PROVISIONED: "Already provisioned",
}


def _decode_tpm_fmt0(rc: int) -> str | None:
    warning = bool(rc & TPM2_RC.S)
    kind = "warn" if warning else "error"
    if not rc & TPM2_RC.VER1:
        return f"{kind}(1.2): unknown version 1.2 error code"

    error_number = rc & (TPM2_RC.FMT1 - 1)
    if rc & TPM2_RC.RC4:
        return f"{kind}(2.0): Vendor specific error: 0x{error_number:X}"

    messages = _TPM_FMT0_WARNING_MESSAGES if warning else _TPM_FMT0_ERROR_MESSAGES
    base = TPM2_RC.WARN if warning else TPM2_RC.VER1
    message = messages.get(base | error_number)
    return f"{kind}(2.0): {message}" if message is not None else None


def _decode_tpm_fmt1(rc: int) -> str:
    code = rc & (TPM2_RC.P - 1)
    error = TPM2_RC.FMT1 | code
    message = _TPM_FMT1_MESSAGES.get(error, f"unknown error num: 0x{code:X}")
    number = int((rc & TPM2_RC.N_MASK) // TPM2_RC.RC1)
    index = number & (int(TPM2_RC.S // TPM2_RC.RC1) - 1)
    if rc & TPM2_RC.P:
        location = f"parameter({index})" if index else "parameter(unk)"
    elif rc & TPM2_RC.S:
        location = f"session({index})" if index else "session(unk)"
    else:
        location = f"handle({index})" if index else "handle(unk)"
    return f"{location}:{message}"


def _decode_tpm(rc: int) -> str | None:
    return _decode_tpm_fmt1(rc) if rc & TPM2_RC.FMT1 else _decode_tpm_fmt0(rc)


def _decode_tss(rc: int) -> str | None:
    return _TSS_MESSAGES.get(rc)


@dataclass(frozen=True)
class _Layer:
    name: str
    handler: Callable[[int], str | None] | None


_LAYERS = {
    TSS2_RC.TPM_RC_LAYER: _Layer("tpm", _decode_tpm),
    TSS2_RC.FEATURE_RC_LAYER: _Layer("fapi", _decode_tss),
    TSS2_RC.ESAPI_RC_LAYER: _Layer("esapi", _decode_tss),
    TSS2_RC.SYS_RC_LAYER: _Layer("sys", _decode_tss),
    TSS2_RC.MU_RC_LAYER: _Layer("mu", _decode_tss),
    TSS2_RC.TCTI_RC_LAYER: _Layer("tcti", _decode_tss),
    TSS2_RC.RESMGR_RC_LAYER: _Layer("rmt", _decode_tpm),
    TSS2_RC.RESMGR_TPM_RC_LAYER: _Layer("rm", None),
    TSS2_RC.POLICY_RC_LAYER: _Layer("policy", _decode_tss),
}


def decode_rc(return_code: int) -> str:
    """Decode a TPM or TSS2 return code without loading libtss2-rc."""

    rc = int(return_code)
    layer_code = rc & int(TSS2_RC.RC_LAYER_MASK)
    layer_number = layer_code >> int(TSS2_RC.RC_LAYER_SHIFT)
    layer = _LAYERS.get(layer_code)
    if layer is None:
        return f"{layer_number}:0x{rc:X}"

    if layer.handler is None:
        return f"{layer.name}:0x{rc:X}"

    error = rc & int(TSS2_RC.RC_ERROR_MASK)
    if error == TSS2_RC.RC_SUCCESS:
        return f"{layer.name}:success"

    message = layer.handler(error)
    return f"{layer.name}:{message if message is not None else f'0x{error:X}'}"
